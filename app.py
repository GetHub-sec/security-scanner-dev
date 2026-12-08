# app.py  ->  شغله بـ: streamlit run app.py
"""
API Security Scanner - dashboard
================================
Premium dark console for the OWASP API Top 10 (2023) scanner.

Presentation only: scanning still goes through core.pipeline.scan(),
storage through db.database, the PDF through report.pdf.
"""

import html
import http.client as _http
import json
import math
import os
import socket
import time
from collections import Counter
from urllib.parse import urlsplit

import streamlit as st
import streamlit.components.v1 as components

from core.pipeline import scan
from db import database as db
from report.pdf import make_pdf
from report.fixes import get_fix
from report.cvss import cvss_for
from report.sarif import make_sarif

db.init()

st.set_page_config(page_title="API Security Scanner", page_icon="🛡️", layout="wide")

SEV_ORDER = ["Critical", "High", "Medium", "Low"]
SEV_COLORS = {
    "Critical": "#ff4d6d",
    "High": "#ff8a3d",
    "Medium": "#ffd166",
    "Low": "#38bdf8",
}
OWASP_NAMES = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}

# Risk score: every finding adds points by severity, total is capped at 100.
SEV_WEIGHTS = {"Critical": 25, "High": 10, "Medium": 4, "Low": 1}
RISK_BANDS = [
    (70, "CRITICAL", "#ff4d6d"),
    (40, "HIGH RISK", "#ff8a3d"),
    (20, "MODERATE", "#ffd166"),
    (0, "LOW RISK", "#2ee6a8"),
]


# Demo targets: label -> OpenAPI spec file (the secure one is the fixed app on 5001)
TARGETS = {
    "Vulnerable demo (port 5000)": "openapi.json",
    "Secure demo - fixed (port 5001)": "openapi_secure.json",
}

# ---------------------------------------------------------------------------
# Target info + live HTTP tap
#
# Honesty rules for everything below:
#   * the endpoint and the IP come from the OpenAPI spec the scan really uses and
#     from a real DNS/TCP probe - never from a hard-coded value;
#   * every line of the request log is a request the scanner really sent and a
#     status code the target really returned, captured at the transport layer;
#   * if nothing is captured, the panel says so instead of showing invented traffic.
# ---------------------------------------------------------------------------
def _netloc(url):
    try:
        parts = urlsplit(str(url))
    except Exception:
        return ""
    if not parts.hostname:
        return ""
    return parts.hostname + ((":" + str(parts.port)) if parts.port else "")


def spec_info(spec_path):
    """Base URL + endpoint count, read from the spec file this scan will use."""
    out = {"base_url": "", "endpoints": 0, "spec": str(spec_path)}
    try:
        here = os.path.dirname(os.path.abspath(__file__))
    except NameError:               # لو اتنفذ من غير ملف (نادر) نستخدم فولدر التشغيل
        here = os.getcwd()
    for cand in (spec_path, os.path.join(here, spec_path)):
        try:
            with open(cand, "r", encoding="utf-8") as fh:
                spec = json.load(fh)
        except Exception:
            continue
        out["endpoints"] = len(spec.get("paths") or {})
        servers = spec.get("servers") or []
        if servers and isinstance(servers[0], dict) and servers[0].get("url"):
            out["base_url"] = str(servers[0]["url"])
        elif spec.get("host"):
            scheme = (spec.get("schemes") or ["http"])[0]
            out["base_url"] = (str(scheme) + "://" + str(spec["host"]) +
                               str(spec.get("basePath") or ""))
        return out
    return out


def probe_target(base_url):
    """One real TCP connect to the target: online or not, and how long it took."""
    out = {"url": base_url, "host": "", "port": "", "ip": "",
           "online": False, "ms": None, "error": ""}
    if not base_url:
        return out
    try:
        parts = urlsplit(str(base_url))
        out["host"] = parts.hostname or ""
        out["port"] = parts.port or (443 if parts.scheme == "https" else 80)
    except Exception as exc:
        out["error"] = str(exc)
        return out
    if not out["host"]:
        return out
    try:
        out["ip"] = socket.gethostbyname(out["host"])
    except Exception as exc:
        out["error"] = "DNS: " + str(exc)
        return out
    t0 = time.perf_counter()
    try:
        sock = socket.create_connection((out["ip"], out["port"]), timeout=0.8)
        sock.close()
        out["ms"] = (time.perf_counter() - t0) * 1000.0
        out["online"] = True
    except Exception as exc:
        out["error"] = str(exc)
    return out


def _fmt_ms(ms):
    if ms is None:
        return "-"
    ms = float(ms)
    return ("%.0f ms" % ms) if ms >= 10 else ("%.1f ms" % ms)


def _status_class(status, err):
    if err or not isinstance(status, int):
        return "bad"
    if 200 <= status < 300:
        return "ok"
    if 300 <= status < 400:
        return "info"
    if 400 <= status < 500:
        return "warn"
    return "bad"


class HttpTap:
    """Records the HTTP requests the scanner really sends, as they go out.

    The scanner modules reach the target through Python's http.client (directly,
    or through requests/urllib3), so wrapping putrequest / putheader /
    getresponse captures method, path, auth token, status code and wall-clock
    duration of every real request. Nothing is synthesised: if the pipeline
    sends no HTTP, the log stays empty and the dashboard says so.
    """

    def __init__(self, on_row=None, min_gap=0.12):
        self.rows = []
        self.on_row = on_row
        self.min_gap = min_gap
        self._last_draw = 0.0
        self._pending = {}
        self._orig_putrequest = None
        self._orig_putheader = None
        self._orig_getresponse = None

    # -- capture -----------------------------------------------------------
    def _record(self, info, status, err=None):
        if not info:
            return
        ms = (time.perf_counter() - info["t0"]) * 1000.0
        self.rows.append({
            "t": info["t"],
            "method": info["method"],
            "path": info["path"],
            "status": status,
            "err": err,
            "ms": ms,
            "host": info["host"] + ((":" + str(info["port"])) if info["port"] else ""),
            "auth": info["auth"],
        })
        self._maybe_draw()

    def _maybe_draw(self):
        if not self.on_row:
            return
        now = time.perf_counter()
        if now - self._last_draw < self.min_gap:
            return
        self._last_draw = now
        self.draw()

    def draw(self):
        if not self.on_row:
            return
        try:
            self.on_row(self.rows)
        except Exception:
            pass

    # -- context manager ---------------------------------------------------
    def __enter__(self):
        tap = self
        self._orig_putrequest = _http.HTTPConnection.putrequest
        self._orig_putheader = _http.HTTPConnection.putheader
        self._orig_getresponse = _http.HTTPConnection.getresponse
        orig_putrequest = self._orig_putrequest
        orig_putheader = self._orig_putheader
        orig_getresponse = self._orig_getresponse

        def putrequest(conn, method, url, *args, **kwargs):
            # http.client and urllib3 both pass through here: method + path + start time
            try:
                tap._pending[id(conn)] = {
                    "t": time.time(),
                    "t0": time.perf_counter(),
                    "method": str(method).upper(),
                    "path": str(url),
                    "host": str(getattr(conn, "host", "") or ""),
                    "port": getattr(conn, "port", "") or "",
                    "auth": "",
                }
            except Exception:
                pass
            return orig_putrequest(conn, method, url, *args, **kwargs)

        def putheader(conn, header, *values):
            try:
                info = tap._pending.get(id(conn))
                if info and values and str(header).lower() == "authorization":
                    info["auth"] = str(values[0]).replace("Bearer ", "").strip()[:28]
            except Exception:
                pass
            return orig_putheader(conn, header, *values)

        def getresponse(conn, *args, **kwargs):
            info = tap._pending.pop(id(conn), None)
            try:
                resp = orig_getresponse(conn, *args, **kwargs)
            except Exception as exc:
                tap._record(info, None, err=str(exc) or "connection error")
                raise
            tap._record(info, getattr(resp, "status", None))
            return resp

        _http.HTTPConnection.putrequest = putrequest
        _http.HTTPConnection.putheader = putheader
        _http.HTTPConnection.getresponse = getresponse
        return self

    def __exit__(self, *exc):
        if self._orig_putrequest is not None:
            _http.HTTPConnection.putrequest = self._orig_putrequest
        if self._orig_putheader is not None:
            _http.HTTPConnection.putheader = self._orig_putheader
        if self._orig_getresponse is not None:
            _http.HTTPConnection.getresponse = self._orig_getresponse
        self.draw()
        return False


TARGET_CSS = """
.tp-panel{margin:2px 0 16px;padding:16px 20px 15px;border-radius:14px;
  border:1px solid rgba(56,189,248,.24);
  background:linear-gradient(135deg,rgba(9,20,32,.96),rgba(6,12,20,.97));
  box-shadow:0 0 40px -18px rgba(56,189,248,.45);
  font-family:'Inter','Segoe UI',Roboto,Helvetica,Arial,sans-serif}
.tp-top{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:14px}
.tp-eye{font-size:9.5px;letter-spacing:.28em;color:#5f7d97;font-weight:700}
.tp-url{font-family:Consolas,'Courier New',monospace;font-size:17px;font-weight:700;
  color:#eafff8;letter-spacing:.02em}
.tp-spec{font-size:11px;color:#7d97b3;margin-top:4px;letter-spacing:.04em}
.tp-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.tp-cell{padding:9px 12px;border-radius:10px;background:rgba(6,13,22,.72);
  border:1px solid rgba(159,182,207,.14)}
.tp-cell span{display:block;font-size:9px;letter-spacing:.22em;color:#5f7d97;
  font-weight:700;margin-bottom:6px}
.tp-cell b{font-family:Consolas,'Courier New',monospace;font-size:13.5px;color:#dbe7f3;
  font-weight:700;display:flex;align-items:center;gap:7px}
.tp-ok{color:#2ee6a8 !important}
.tp-off{color:#ff4d6d !important}
.tp-dot{width:7px;height:7px;border-radius:50%;background:currentColor;
  box-shadow:0 0 10px currentColor;animation:tp-pulse 1.4s ease-in-out infinite}
@keyframes tp-pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.35;transform:scale(.6)}}
.tp-ms{display:block;font-family:Consolas,'Courier New',monospace;font-size:10.5px;
  color:#7d97b3;margin-top:6px;letter-spacing:.02em}
"""


def target_panel_html(info, probe):
    """Target address, resolved IP and live reachability - all measured, not typed."""
    url = info.get("base_url") or ""
    scheme = ""
    if url:
        try:
            scheme = (urlsplit(url).scheme or "").upper()
        except Exception:
            scheme = ""
    ip = probe.get("ip") or "unresolved"
    if probe.get("online"):
        state = '<b class="tp-ok"><span class="tp-dot"></span>ONLINE</b>'
        note = _fmt_ms(probe.get("ms")) + " TCP handshake"
    else:
        state = '<b class="tp-off"><span class="tp-dot"></span>OFFLINE</b>'
        note = html.escape(probe.get("error") or "target not reachable")
    spec_line = "OpenAPI spec &middot; " + html.escape(str(info.get("spec") or "?"))
    if info.get("endpoints"):
        spec_line += " &middot; " + str(info["endpoints"]) + " endpoints"
    return ("<style>" + TARGET_CSS + "</style>"
            '<div class="tp-panel">'
            '<div class="tp-top"><div>'
            '<div class="tp-eye">TARGET ENDPOINT</div>'
            '<div class="tp-url" dir="ltr">' + html.escape(url or "not resolved from the spec") + '</div>'
            '<div class="tp-spec">' + spec_line + '</div>'
            '</div></div>'
            '<div class="tp-grid">'
            '<div class="tp-cell"><span>IP ADDRESS</span><b dir="ltr">' + html.escape(ip) + '</b></div>'
            '<div class="tp-cell"><span>PORT</span><b dir="ltr">' + html.escape(str(probe.get("port") or "-")) + '</b></div>'
            '<div class="tp-cell"><span>PROTOCOL</span><b>' + html.escape(scheme or "-") + '</b></div>'
            '<div class="tp-cell"><span>STATUS</span>' + state +
            '<span class="tp-ms">' + note + '</span></div>'
            '</div></div>')


RQ_CSS = """
.rq-panel{margin:14px 0 4px;padding:16px 18px 12px;border-radius:14px;
  border:1px solid rgba(56,189,248,.26);
  background:linear-gradient(180deg,rgba(7,14,24,.96),rgba(5,9,16,.97));
  box-shadow:0 0 34px rgba(56,189,248,.07);
  font-family:'Inter','Segoe UI',Roboto,Helvetica,Arial,sans-serif}
.rq-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.rq-title{font-size:11.5px;letter-spacing:.26em;color:#9ddcff;font-weight:700;
  text-transform:uppercase}
.rq-live{display:inline-flex;align-items:center;gap:7px;font-size:9.5px;letter-spacing:.2em;
  font-weight:800;color:#ffd166;border:1px solid rgba(255,209,102,.45);
  background:rgba(255,209,102,.08);border-radius:999px;padding:3px 10px}
.rq-dot{width:6px;height:6px;border-radius:50%;background:#ffd166;
  box-shadow:0 0 9px #ffd166;animation:rq-pulse 1s ease-in-out infinite}
@keyframes rq-pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.3;transform:scale(.6)}}
.rq-target{font-size:10.5px;letter-spacing:.06em;color:#9fb6cf;
  border:1px solid rgba(159,182,207,.26);border-radius:999px;padding:3px 11px;
  font-family:Consolas,'Courier New',monospace}
.rq-stats{margin-left:auto;display:flex;gap:6px;flex-wrap:wrap}
.rq-stat{font-size:10.5px;color:#9fb6cf;border:1px solid rgba(159,182,207,.22);
  border-radius:999px;padding:3px 10px;font-family:Consolas,'Courier New',monospace}
.rq-stat b{color:#eafff8;font-weight:700}
.rq-2xx b{color:#2ee6a8}
.rq-4xx b{color:#ffd166}
.rq-5xx b{color:#ff4d6d}
.rq-note{font-size:10.5px;color:#6d87a1;letter-spacing:.03em;margin:0 0 8px 4px}
.rq-scroll{max-height:340px;overflow:auto}
.rq-grid{display:flex;align-items:center;gap:10px;padding:0 6px 7px;
  border-bottom:1px solid rgba(159,182,207,.16)}
.rq-h{font-size:9px;letter-spacing:.18em;color:#5f7d97;font-weight:700}
.rq-row{display:flex;align-items:center;gap:10px;padding:6px;
  border-bottom:1px solid rgba(159,182,207,.07);
  font-family:Consolas,'Courier New',monospace;font-size:11.5px;
  animation:rq-in .28s cubic-bezier(.2,.7,.2,1) both}
@keyframes rq-in{from{opacity:0;transform:translateX(-7px)}to{opacity:1;transform:none}}
.rq-t,.rq-h1{width:100px;flex:none}
.rq-m,.rq-h2{width:52px;flex:none}
.rq-p,.rq-h3{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap}
.rq-s,.rq-h4{width:54px;flex:none}
.rq-ms,.rq-h5{width:66px;flex:none;text-align:right}
.rq-a,.rq-h6{width:92px;flex:none;overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap}
.rq-t{color:#5f7d97}
.rq-m{color:#7ef0c0;font-weight:700;letter-spacing:.04em}
.rq-m.PUT{color:#ffd166}
.rq-m.POST{color:#5fc8ff}
.rq-m.DELETE{color:#ff4d6d}
.rq-p{color:#dbe7f3}
.rq-s{font-weight:800;text-align:center;border-radius:5px;padding:2px 0}
.rq-s.ok{color:#2ee6a8;background:rgba(46,230,168,.10)}
.rq-s.info{color:#38bdf8;background:rgba(56,189,248,.10)}
.rq-s.warn{color:#ffd166;background:rgba(255,209,102,.10)}
.rq-s.bad{color:#ff4d6d;background:rgba(255,77,109,.13)}
.rq-ms{color:#9fb6cf}
.rq-a{color:#8ba4bf}
.rq-empty{padding:16px 6px 6px;color:#7d97b3;font-size:12.5px;line-height:1.75}
.rq-empty b{color:#9ddcff}
"""


def request_log_html(rows, limit=18, newest_first=True, live=False, hidden=0,
                     title="HTTP request log", sub="", scroll=False):
    """Render captured requests. Empty rows render an explicit 'nothing captured' state."""
    rows = list(rows or [])
    total = len(rows)
    shown = rows[-limit:] if (limit and total > limit) else list(rows)
    if newest_first:
        shown = list(reversed(shown))
    n_ok = sum(1 for r in rows if isinstance(r.get("status"), int) and 200 <= r["status"] < 300)
    n_4 = sum(1 for r in rows if isinstance(r.get("status"), int) and 400 <= r["status"] < 500)
    n_5 = sum(1 for r in rows if r.get("err") or
               (isinstance(r.get("status"), int) and r["status"] >= 500))
    avg = (sum(float(r.get("ms") or 0.0) for r in rows) / total) if total else 0.0

    out = ["<style>" + RQ_CSS + "</style>", '<div class="rq-panel">', '<div class="rq-head">']
    out.append('<span class="rq-title">' + html.escape(title) + '</span>')
    if live:
        out.append('<span class="rq-live"><span class="rq-dot"></span>LIVE</span>')
    if sub:
        out.append('<span class="rq-target" dir="ltr">' + html.escape(str(sub)) + '</span>')
    out.append('<span class="rq-stats">'
               '<span class="rq-stat"><b>' + str(total) + '</b> req</span>'
               '<span class="rq-stat rq-2xx"><b>' + str(n_ok) + '</b> 2xx</span>'
               '<span class="rq-stat rq-4xx"><b>' + str(n_4) + '</b> 4xx</span>'
               '<span class="rq-stat rq-5xx"><b>' + str(n_5) + '</b> 5xx/err</span>'
               '<span class="rq-stat"><b>' + _fmt_ms(avg) + '</b> avg</span>'
               '</span></div>')

    if hidden:
        out.append('<div class="rq-note">' + str(hidden) +
                   ' request(s) to other hosts not shown (AI layer traffic).</div>')
    if total > len(shown):
        out.append('<div class="rq-note">showing ' + str(len(shown)) + ' of ' + str(total) +
                   ' requests &middot; ' + ("newest first" if newest_first else "oldest first") +
                   '</div>')

    if not total:
        out.append('<div class="rq-empty"><b>No HTTP requests captured yet.</b><br>'
                   'Lines appear here the moment the scanner sends a request to the target. '
                   'This panel is fed by the real HTTP transport, not by a mock log.</div>')
    else:
        out.append('<div class="rq-grid">'
                   '<span class="rq-h rq-h1">TIME</span><span class="rq-h rq-h2">METHOD</span>'
                   '<span class="rq-h rq-h3">PATH</span><span class="rq-h rq-h4">STATUS</span>'
                   '<span class="rq-h rq-h5">TIME</span><span class="rq-h rq-h6">TOKEN</span>'
                   '</div>')
        body = []
        for r in shown:
            stamp = time.strftime("%H:%M:%S", time.localtime(float(r.get("t") or 0)))
            frac = int(((float(r.get("t") or 0)) % 1) * 1000)
            path = str(r.get("path") or "")
            if len(path) > 46:
                path = path[:45] + "..."
            status = "ERR" if r.get("err") else str(r.get("status") or "-")
            body.append('<div class="rq-row">'
                        '<span class="rq-t">' + stamp + "." + ("%03d" % frac) + '</span>'
                        '<span class="rq-m ' + html.escape(str(r.get("method") or "")) + '">' +
                        html.escape(str(r.get("method") or "")) + '</span>'
                        '<span class="rq-p">' + html.escape(path) + '</span>'
                        '<span class="rq-s ' + _status_class(r.get("status"), r.get("err")) + '">' +
                        html.escape(status) + '</span>'
                        '<span class="rq-ms">' + _fmt_ms(r.get("ms")) + '</span>'
                        '<span class="rq-a">' + html.escape(str(r.get("auth") or "-")) + '</span>'
                        '</div>')
        out.append(('<div class="rq-scroll">' if scroll else '<div>') + "".join(body) + '</div>')
    out.append("</div>")
    return "".join(out)


# Live scan screen: friendly names for the scanner modules (keyed by module.__name__)
MODULE_META = {
    "modules.bola": ("BOLA - object authorization", "API1:2023"),
    "modules.auth": ("Broken Authentication", "API2:2023"),
    "modules.bopla": ("BOPLA - property authorization", "API3:2023"),
    "modules.roles": ("BFLA - role authorization", "API5:2023"),
    "modules.resources": ("Resource Consumption", "API4:2023"),
    "modules.misconfig": ("Security Misconfiguration", "API8:2023"),
}
AI_STEP = ("AI explanations + data masking", "AI layer")

# Seconds to hold each live-scan step on screen. Presentation pacing only:
# the scan itself is unchanged, this just lets the audience follow it live.
LIVE_PACE = 0.7


def live_scan_html(target_name, rows, done_steps, total_steps, findings_so_far, finished=False):
    """HTML for the live scan panel: progress bar + one row per test as it runs."""
    pct = int(done_steps * 100 / total_steps) if total_steps else 100
    if finished:
        pct = 100
    head_dot = "lv-dot done" if finished else "lv-dot"
    head_text = "SCAN COMPLETE" if finished else "LIVE SCAN"
    out = [
        "<style>",
        ".lv-panel{margin:14px 0 4px;padding:18px 22px 14px;border-radius:14px;",
        "border:1px solid rgba(46,230,168,.30);background:linear-gradient(180deg,rgba(7,16,25,.94),rgba(5,10,18,.96));",
        "box-shadow:0 0 34px rgba(46,230,168,.07);font-family:'Segoe UI',Roboto,Helvetica,Arial,sans-serif}",
        ".lv-head{display:flex;align-items:center;gap:10px;margin-bottom:12px}",
        ".lv-dot{width:9px;height:9px;border-radius:50%;background:#2ee6a8;box-shadow:0 0 12px #2ee6a8;",
        "animation:lv-pulse 1.1s ease-in-out infinite}",
        ".lv-dot.done{animation:none}",
        "@keyframes lv-pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.35;transform:scale(.6)}}",
        ".lv-title{font-size:12px;letter-spacing:.30em;color:#7ef0c0;font-weight:700}",
        ".lv-target{font-size:11px;letter-spacing:.08em;color:#9fb6cf;border:1px solid rgba(159,182,207,.30);",
        "border-radius:999px;padding:3px 12px;margin-left:2px}",
        ".lv-pct{margin-left:auto;font-size:13px;color:#eafff8;font-weight:700;",
        "font-family:Consolas,'Courier New',monospace}",
        ".lv-bar{height:8px;border-radius:99px;background:#0b1620;overflow:hidden;",
        "border:1px solid rgba(46,230,168,.18);margin-bottom:14px}",
        ".lv-fill{height:100%;border-radius:99px;",
        "background:linear-gradient(90deg,#2ee6a8,#5fc8ff);transition:width .45s cubic-bezier(.2,.7,.2,1);",
        "box-shadow:0 0 14px rgba(46,230,168,.45)}",
        ".lv-row{display:flex;align-items:center;gap:10px;padding:7px 4px;",
        "border-top:1px solid rgba(159,182,207,.10);animation:lv-in .4s ease both}",
        "@keyframes lv-in{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}",
        ".lv-ico{width:8px;height:8px;border-radius:50%;flex:none}",
        ".lv-ico.run{background:#ffd166;box-shadow:0 0 9px #ffd166;animation:lv-pulse 1s infinite}",
        ".lv-ico.ok{background:#2ee6a8;box-shadow:0 0 9px #2ee6a8}",
        ".lv-ico.bad{background:#ff8a3d;box-shadow:0 0 9px #ff8a3d}",
        ".lv-name{color:#e6f4ff;font-size:13.5px;font-weight:600}",
        ".lv-tag{color:#5f7d97;font-size:10.5px;letter-spacing:.12em;margin-left:8px;",
        "font-family:Consolas,'Courier New',monospace}",
        ".lv-chip{margin-left:auto;font-size:10px;letter-spacing:.18em;font-weight:700;",
        "padding:3px 11px;border-radius:999px;border:1px solid}",
        ".lv-run{color:#ffd166;border-color:rgba(255,209,102,.45);background:rgba(255,209,102,.08)}",
        ".lv-ok{color:#2ee6a8;border-color:rgba(46,230,168,.45);background:rgba(46,230,168,.08)}",
        ".lv-bad{color:#ff8a3d;border-color:rgba(255,138,61,.50);background:rgba(255,138,61,.10)}",
        ".lv-foot{margin-top:12px;color:#5f7d97;font-size:11px;letter-spacing:.14em;text-transform:uppercase}",
        ".lv-foot b{color:#eafff8}",
        "</style>",
        '<div class="lv-panel">',
        '<div class="lv-head"><span class="' + head_dot + '"></span>',
        '<span class="lv-title">' + head_text + '</span>',
        '<span class="lv-target">' + html.escape(str(target_name)) + '</span>',
        '<span class="lv-pct">' + str(pct) + '%</span></div>',
        '<div class="lv-bar"><div class="lv-fill" style="width:' + str(pct) + '%"></div></div>',
    ]
    for r in rows:
        if r["status"] == "running":
            ico, chip = "run", '<span class="lv-chip lv-run">RUNNING</span>'
        elif r["status"] == "clean":
            ico, chip = "ok", '<span class="lv-chip lv-ok">CLEAN</span>'
        elif r["status"] == "done":
            ico, chip = "ok", '<span class="lv-chip lv-ok">DONE</span>'
        else:
            ico = "bad"
            chip = ('<span class="lv-chip lv-bad">' + str(r["count"]) +
                    " FINDING" + ("S" if r["count"] != 1 else "") + "</span>")
        out.append('<div class="lv-row"><span class="lv-ico ' + ico + '"></span>'
                   '<span class="lv-name">' + html.escape(r["name"]) + '</span>'
                   '<span class="lv-tag">' + html.escape(r["tag"]) + '</span>' + chip + "</div>")
    word = "finding" + ("" if findings_so_far == 1 else "s")
    if finished:
        out.append('<div class="lv-foot">Finished &middot; <b>' + str(findings_so_far) +
                   "</b> " + word + " &middot; saving to history ...</div>")
    else:
        out.append('<div class="lv-foot"><b>' + str(findings_so_far) + "</b> " + word +
                   " so far</div>")
    out.append("</div>")
    return "".join(out)


def risk_score(counts):
    raw = sum(SEV_WEIGHTS[s] * counts.get(s, 0) for s in SEV_WEIGHTS)
    return min(100, raw)


def risk_band(score):
    for low, label, color in RISK_BANDS:
        if score >= low:
            return label, color
    return "LOW RISK", "#2ee6a8"

# ----------------------------------------------------------------------------
# 3D opening scene (Three.js from CDN, CSS-only fallback if the CDN is blocked)
# ----------------------------------------------------------------------------
HERO_HTML = r"""
<!DOCTYPE html>
<html><head><meta charset="utf-8">
<style>
 html,body{margin:0;padding:0;background:#050a12;overflow:hidden;
   font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif}
 #wrap{position:relative;width:100%;height:100vh;overflow:hidden;background:
   radial-gradient(900px 460px at 50% -12%, rgba(46,230,168,.20), transparent 70%),
   radial-gradient(760px 420px at 10% 112%, rgba(56,189,248,.16), transparent 70%),
   radial-gradient(620px 320px at 92% 104%, rgba(126,240,192,.10), transparent 70%),
   linear-gradient(180deg,#050a12 0%,#071019 55%,#04080e 100%)}
 #c{position:absolute;inset:0;display:block}
 .grid{position:absolute;inset:0;pointer-events:none;opacity:.30;
   background-image:linear-gradient(rgba(46,230,168,.07) 1px,transparent 1px),
                    linear-gradient(90deg,rgba(46,230,168,.07) 1px,transparent 1px);
   background-size:58px 58px;
   -webkit-mask-image:radial-gradient(circle at 50% 50%,#000 18%,transparent 76%);
   mask-image:radial-gradient(circle at 50% 50%,#000 18%,transparent 76%)}
 .scrim{position:absolute;left:50%;top:50%;width:820px;height:300px;margin:-150px 0 0 -410px;
   background:radial-gradient(ellipse at 50% 50%, rgba(4,9,15,.82) 0%, rgba(4,9,15,.55) 45%, transparent 72%);
   pointer-events:none}
 .hud{position:absolute;inset:0;pointer-events:none}
 .hud i{position:absolute;width:26px;height:26px;border:1px solid rgba(46,230,168,.42)}
 .hud i:nth-child(1){top:16px;left:16px;border-right:0;border-bottom:0}
 .hud i:nth-child(2){top:16px;right:16px;border-left:0;border-bottom:0}
 .hud i:nth-child(3){bottom:16px;left:16px;border-right:0;border-top:0}
 .hud i:nth-child(4){bottom:16px;right:16px;border-left:0;border-top:0}
 .center{position:absolute;left:0;right:0;top:50%;transform:translateY(-50%);
   text-align:center;padding:0 24px;pointer-events:none}
 .eyebrow{font-size:11px;letter-spacing:.34em;color:#5eead4;text-transform:uppercase;opacity:.9}
 h1{margin:12px 0 0;font-size:clamp(26px,3.1vw,46px);font-weight:800;letter-spacing:.10em;
   line-height:1.1;
   background:linear-gradient(92deg,#eafff8 0%,#7ef0c0 38%,#5fc8ff 72%,#eafff8 100%);
   -webkit-background-clip:text;background-clip:text;color:transparent;
   filter:drop-shadow(0 0 26px rgba(46,230,168,.30))}
 .sub{margin-top:12px;color:#9fb6cf;font-size:12px;letter-spacing:.26em;text-transform:uppercase}
 .pill{display:inline-flex;align-items:center;gap:9px;margin-top:20px;padding:7px 16px;
   border-radius:999px;border:1px solid rgba(46,230,168,.38);background:rgba(46,230,168,.07);
   color:#8ff3cd;font-size:10px;letter-spacing:.24em;text-transform:uppercase}
 .dot{width:6px;height:6px;border-radius:50%;background:#2ee6a8;box-shadow:0 0 10px #2ee6a8;
   animation:pulse 1.7s ease-in-out infinite}
 @keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.3;transform:scale(.65)}}
 .fade{animation:fade 1.4s cubic-bezier(.2,.7,.2,1) both}
 @keyframes fade{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:translateY(0)}}
 #fb{position:absolute;left:50%;top:50%;width:320px;height:320px;margin:-160px 0 0 -160px;display:none}
 #fb span{position:absolute;inset:0;border-radius:50%;border:1px solid rgba(46,230,168,.35);
   animation:spin 14s linear infinite}
 #fb span:nth-child(2){inset:34px;border-color:rgba(56,189,248,.35);animation-duration:10s;
   animation-direction:reverse}
 #fb span:nth-child(3){inset:70px;border-color:rgba(126,240,192,.45);animation-duration:7s}
 @keyframes spin{to{transform:rotate(360deg)}}
</style></head>
<body><div id="wrap">
<canvas id="c"></canvas>
<div class="grid"></div>
<div id="fb"><span></span><span></span><span></span></div>
<div class="scrim"></div>
<div class="hud"><i></i><i></i><i></i><i></i></div>
<div class="center fade">
  <div class="eyebrow">OWASP API Security Top 10 &middot; 2023</div>
  <h1>API SECURITY SCANNER</h1>
  <div class="sub">Automated Vulnerability Assessment Console</div>
  <div class="pill"><span class="dot"></span> System Online</div>
</div>
</div>
<script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
<script>
(function(){
 var wrap=document.getElementById('wrap'), canvas=document.getElementById('c');
 function fallback(){
   document.getElementById('fb').style.display='block';
   canvas.style.display='none';
 }
 if(!window.THREE){ fallback(); return; }
 var renderer;
 try{ renderer=new THREE.WebGLRenderer({canvas:canvas,antialias:true,alpha:true}); }
 catch(e){ fallback(); return; }
 renderer.setPixelRatio(Math.min(window.devicePixelRatio||1,2));
 var scene=new THREE.Scene();
 var camera=new THREE.PerspectiveCamera(52,1,0.1,100); camera.position.set(0,0,6.6);
 var group=new THREE.Group(); scene.add(group);
 var core=new THREE.Mesh(new THREE.IcosahedronGeometry(2.05,1),
   new THREE.MeshBasicMaterial({color:0x2ee6a8,wireframe:true,transparent:true,opacity:0.34}));
 group.add(core);
 group.add(new THREE.Mesh(new THREE.IcosahedronGeometry(1.86,0),
   new THREE.MeshBasicMaterial({color:0x0b3a31,transparent:true,opacity:0.32})));
 var shell=new THREE.Mesh(new THREE.IcosahedronGeometry(2.52,0),
   new THREE.MeshBasicMaterial({color:0x38bdf8,wireframe:true,transparent:true,opacity:0.16}));
 group.add(shell);
 function sprite(){
   var cv=document.createElement('canvas'); cv.width=cv.height=64;
   var x=cv.getContext('2d');
   var g=x.createRadialGradient(32,32,0,32,32,32);
   g.addColorStop(0,'rgba(150,255,220,1)');
   g.addColorStop(0.35,'rgba(126,240,192,0.55)');
   g.addColorStop(1,'rgba(126,240,192,0)');
   x.fillStyle=g; x.fillRect(0,0,64,64);
   var t=new THREE.Texture(cv); t.needsUpdate=true; return t;
 }
 var N=900, pos=new Float32Array(N*3);
 for(var i=0;i<N;i++){
   var r=3.0+Math.random()*2.9, th=Math.random()*Math.PI*2, ph=Math.acos(2*Math.random()-1);
   pos[i*3]=r*Math.sin(ph)*Math.cos(th);
   pos[i*3+1]=r*Math.sin(ph)*Math.sin(th);
   pos[i*3+2]=r*Math.cos(ph);
 }
 var pg=new THREE.BufferGeometry(); pg.setAttribute('position',new THREE.BufferAttribute(pos,3));
 var pts=new THREE.Points(pg,new THREE.PointsMaterial({color:0x9dfad3,size:0.13,map:sprite(),
   transparent:true,opacity:0.75,depthWrite:false,blending:THREE.AdditiveBlending}));
 scene.add(pts);
 function mkRing(rad,col,op,rx,ry){
   var t=new THREE.Mesh(new THREE.TorusGeometry(rad,0.006,8,180),
     new THREE.MeshBasicMaterial({color:col,transparent:true,opacity:op}));
   t.rotation.x=rx; t.rotation.y=ry; return t;
 }
 var r1=mkRing(2.86,0x2ee6a8,0.45,Math.PI/2.2,0);
 var r2=mkRing(3.22,0x38bdf8,0.30,Math.PI/1.7,Math.PI/6);
 group.add(r1); group.add(r2);
 var tx=0,ty=0,mx=0,my=0;
 window.addEventListener('mousemove',function(e){
   tx=e.clientX/window.innerWidth-0.5; ty=e.clientY/window.innerHeight-0.5;
 });
 function resize(){
   var w=wrap.clientWidth||window.innerWidth, h=wrap.clientHeight||window.innerHeight;
   renderer.setSize(w,h,false); camera.aspect=w/h; camera.updateProjectionMatrix();
 }
 window.addEventListener('resize',resize); resize();
 var t0=performance.now();
 function loop(){
   var t=(performance.now()-t0)/1000;
   mx+=(tx-mx)*0.05; my+=(ty-my)*0.05;
   group.rotation.y=t*0.17+mx*0.7;
   group.rotation.x=Math.sin(t*0.3)*0.10+my*0.40;
   shell.rotation.y=-t*0.33; shell.rotation.z=t*0.12; core.rotation.z=t*0.07;
   pts.rotation.y=-t*0.045; r1.rotation.z=t*0.22; r2.rotation.z=-t*0.16;
   camera.position.x=mx*0.7; camera.position.y=-my*0.6; camera.lookAt(0,0,0);
   renderer.render(scene,camera); requestAnimationFrame(loop);
 }
 loop();
})();
</script></body></html>
"""

# ----------------------------------------------------------------------------
# Theme
# ----------------------------------------------------------------------------
CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, .stApp, [data-testid="stAppViewContainer"]{background:#050a12 !important;color:#dbe7f3}
[data-testid="stAppViewContainer"]{background:
  radial-gradient(1100px 500px at 50% -20%, rgba(46,230,168,.10), transparent 70%),
  radial-gradient(900px 500px at 100% 0%, rgba(56,189,248,.08), transparent 70%),
  #050a12 !important}
[data-testid="stHeader"]{background:transparent !important}
[data-testid="stToolbar"], [data-testid="stDecoration"], #MainMenu, footer{display:none !important}
.block-container{padding:1.1rem 2rem 3rem !important;max-width:1500px}
html, body, .stApp, [data-testid="stMarkdownContainer"], input, button, textarea, select{
  font-family:'Inter',-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif}
[data-testid="stMarkdownContainer"]{color:#dbe7f3}
[data-testid="stIFrame"]{border-radius:18px !important;overflow:hidden;
  border:1px solid rgba(46,230,168,.18) !important;
  box-shadow:0 40px 90px -40px rgba(0,0,0,.95), 0 0 0 1px rgba(0,0,0,.4) inset}
[data-testid="stIFrame"] iframe{border:0 !important;display:block}
[data-testid="stVerticalBlockBorderWrapper"]{
  border:1px solid rgba(46,230,168,.14) !important;border-radius:16px !important;
  background:linear-gradient(160deg,rgba(13,23,36,.88),rgba(7,13,21,.92)) !important;
  box-shadow:0 24px 60px -40px #000}
[data-testid="stWidgetLabel"] p, [data-testid="stWidgetLabel"] label, label p{
  color:#93aac2 !important;font-size:12px !important;letter-spacing:.06em;
  text-transform:uppercase;font-weight:600 !important}
div[data-baseweb="input"], div[data-baseweb="base-input"]{
  background:#0a1420 !important;border-radius:10px !important;border-color:#1b2c42 !important}
[data-testid="stTextInput"] input, [data-testid="stNumberInput"] input{
  background:#0a1420 !important;color:#e8f4ff !important;border:1px solid #1b2c42 !important;
  border-radius:10px !important;font-size:13.5px !important}
[data-testid="stTextInput"] input:focus, [data-testid="stNumberInput"] input:focus{
  border-color:rgba(46,230,168,.6) !important;box-shadow:0 0 0 2px rgba(46,230,168,.14) !important}
[data-testid="stNumberInput"] button{background:#0f1c2b !important;border-color:#1b2c42 !important;
  color:#9fb6cf !important}
div[data-baseweb="select"] > div{background:#0a1420 !important;border:1px solid #1b2c42 !important;
  color:#e8f4ff !important;border-radius:10px !important;font-size:13.5px !important}
div[data-baseweb="select"] svg{color:#7ef0c0 !important}
div[data-baseweb="popover"] div[role="listbox"], div[data-baseweb="popover"] ul{
  background:#0a1420 !important;border:1px solid #1b2c42 !important}
div[data-baseweb="popover"] li{background:#0a1420 !important;color:#dbe7f3 !important;font-size:13.5px}
div[data-baseweb="popover"] li:hover{background:rgba(46,230,168,.12) !important}
[data-testid="stCheckbox"] label p{color:#c2d6e8 !important;text-transform:none;
  letter-spacing:0;font-weight:500 !important;font-size:13px !important}
[data-testid="stCheckbox"] div[role="checkbox"]{background:#0a1420 !important;
  border-color:#263a52 !important;border-radius:6px !important}
[data-testid="stCheckbox"] div[role="checkbox"][aria-checked="true"]{
  background:#2ee6a8 !important;border-color:#2ee6a8 !important}
[data-testid="stElementContainer"]:has(> [data-testid="stButton"]),
[data-testid="stElementContainer"]:has(> [data-testid="stDownloadButton"]),
[data-testid="stButton"], [data-testid="stDownloadButton"]{width:100% !important}
[data-testid="stButton"] button, [data-testid="stDownloadButton"] button{
  width:100% !important;display:flex !important;justify-content:center !important;
  align-items:center !important;min-height:42px;
  border-radius:12px !important;border:1px solid rgba(46,230,168,.40) !important;
  background:linear-gradient(135deg,rgba(46,230,168,.16),rgba(56,189,248,.12)) !important;
  color:#8ff3cd !important;font-weight:600 !important;font-size:13px !important;
  letter-spacing:.08em;padding:.62rem 1rem !important;transition:all .18s ease}
[data-testid="stButton"] button p, [data-testid="stDownloadButton"] button p{
  color:inherit !important;font-size:13px !important;font-weight:600 !important;
  letter-spacing:.08em !important}
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .box-marker){
  border:1px solid rgba(46,230,168,.16) !important;border-radius:16px !important;
  background:linear-gradient(160deg,rgba(13,23,36,.90),rgba(7,13,21,.94)) !important;
  padding:18px 20px 20px !important;box-shadow:0 26px 60px -42px #000}
[data-testid="stButton"] button:hover, [data-testid="stDownloadButton"] button:hover{
  border-color:rgba(46,230,168,.85) !important;color:#d8fff1 !important;
  box-shadow:0 0 26px -4px rgba(46,230,168,.45);transform:translateY(-1px)}
[data-testid="stButton"] button[kind="primary"]{
  background:linear-gradient(135deg,#2ee6a8,#4fc9f0) !important;color:#03151c !important;
  border:0 !important;font-weight:800 !important;
  box-shadow:0 12px 30px -12px rgba(46,230,168,.75)}
[data-testid="stTabs"] [data-baseweb="tab-list"]{gap:6px;
  border-bottom:1px solid rgba(46,230,168,.14);padding-bottom:0}
[data-testid="stTabs"] [data-baseweb="tab"]{background:transparent !important;color:#8ba4bf !important;
  border-radius:10px 10px 0 0;padding:9px 20px;font-size:13px;font-weight:600;letter-spacing:.06em}
[data-testid="stTabs"] [data-baseweb="tab"]:hover{color:#c8e6ff !important;
  background:rgba(56,189,248,.06) !important}
[data-testid="stTabs"] [aria-selected="true"]{color:#7ef0c0 !important;
  background:rgba(46,230,168,.10) !important}
[data-testid="stTabs"] [data-baseweb="tab-highlight"]{background:#2ee6a8 !important;height:2px}
[data-testid="stTabs"] [data-baseweb="tab-border"]{background:transparent !important}
[data-testid="stSpinner"] p{color:#7ef0c0 !important;font-size:13px !important}
[data-testid="stAlert"]{background:rgba(46,230,168,.07) !important;
  border:1px solid rgba(46,230,168,.30) !important;border-radius:12px !important}
[data-testid="stAlert"] p{color:#bff5df !important;font-size:13px !important}
[data-testid="stSelectbox"] div[role="group"]{background:#0a1420 !important;
  border:1px solid #1b2c42 !important;border-radius:10px !important}
[data-testid="stSelectbox"] input[role="combobox"]{background:transparent !important;
  color:#e8f4ff !important;font-size:13.5px !important;border:0 !important;outline:0 !important}
[data-testid="stSelectbox"] button{background:transparent !important;border:0 !important;
  color:#7ef0c0 !important}
[data-testid="stSelectbox"] div[role="group"]:focus-within{border-color:rgba(46,230,168,.6) !important;
  box-shadow:0 0 0 2px rgba(46,230,168,.12) !important}
[role="listbox"]{background:#0a1420 !important;border:1px solid #1b2c42 !important}
[role="option"]{background:#0a1420 !important;color:#dbe7f3 !important;font-size:13.5px}
[role="option"]:hover, [role="option"][data-focused="true"]{
  background:rgba(46,230,168,.12) !important;color:#eafff8 !important}
[data-testid="stTextInputRootElement"], [data-testid="stNumberInputContainer"]{
  background:#0a1420 !important;border:1px solid #1b2c42 !important;border-radius:10px !important}
[data-testid="stTextInputField"], [data-testid="stNumberInputField"]{
  background:transparent !important;color:#e8f4ff !important;font-size:13.5px !important;
  border:0 !important;outline:0 !important}
[data-testid="stTextInputRootElement"]:focus-within,
[data-testid="stNumberInputContainer"]:focus-within{border-color:rgba(46,230,168,.6) !important;
  box-shadow:0 0 0 2px rgba(46,230,168,.12) !important}
[data-testid="stNumberInputStepDown"], [data-testid="stNumberInputStepUp"]{
  background:transparent !important;border:0 !important;color:#9fb6cf !important}
[data-testid="stCheckbox"] label > div:nth-of-type(1){background:#0a1420 !important;
  border:1px solid #263a52 !important;border-radius:6px !important}
[data-testid="stCheckbox"][data-selected="true"] label > div:nth-of-type(1){
  background:#2ee6a8 !important;border-color:#2ee6a8 !important}
[data-testid="stCheckbox"] svg polyline{stroke:#04121a !important;stroke-width:1.6 !important}
[data-testid="stCheckbox"] [data-testid="stMarkdownContainer"] p{color:#c2d6e8 !important;
  text-transform:none;letter-spacing:0;font-weight:500 !important;font-size:13px !important}
[data-testid="stTabs"] [role="tablist"]{gap:6px;border-bottom:1px solid rgba(46,230,168,.14)}
[data-testid="stTab"]{color:#8ba4bf !important;border-radius:10px 10px 0 0;padding:9px 20px}
[data-testid="stTab"] [data-testid="stMarkdownContainer"] p{color:inherit !important;font-size:13px;
  font-weight:600;letter-spacing:.06em}
[data-testid="stTab"]:hover{color:#c8e6ff !important;background:rgba(56,189,248,.06) !important}
[data-testid="stTab"][data-selected="true"]{color:#7ef0c0 !important;
  background:rgba(46,230,168,.10) !important}
[data-testid="stTab"] .react-aria-SelectionIndicator{background:#2ee6a8 !important}
[data-testid="stTabPanel"]{padding-top:6px}
hr{border-color:rgba(46,230,168,.12) !important}
.kpi-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin:2px 0 18px}
.kpi{position:relative;overflow:hidden;padding:16px 18px 14px;border-radius:16px;
  background:linear-gradient(160deg,rgba(13,23,36,.92),rgba(7,13,21,.94));
  border:1px solid rgba(46,230,168,.13);box-shadow:0 26px 60px -42px #000;
  animation:rise .55s cubic-bezier(.2,.7,.2,1) both}
.kpi:nth-child(2){animation-delay:.06s}
.kpi:nth-child(3){animation-delay:.12s}
.kpi:nth-child(4){animation-delay:.18s}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.kpi:before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--accent);
  box-shadow:0 0 20px var(--accent)}
.kpi-label{font-size:10.5px;letter-spacing:.20em;text-transform:uppercase;color:#8fa8c4;
  font-weight:600}
.kpi-value{font-size:34px;font-weight:800;line-height:1;margin-top:8px;letter-spacing:-.01em}
.kpi-sub{font-size:11px;color:#6d87a1;margin-top:9px;letter-spacing:.04em}
.panel{background:linear-gradient(160deg,rgba(13,23,36,.90),rgba(7,13,21,.94));
  border:1px solid rgba(46,230,168,.13);border-radius:16px;padding:18px 20px;margin-bottom:14px;
  box-shadow:0 26px 60px -42px #000}
.panel h3{margin:0 0 14px;font-size:12px;letter-spacing:.20em;text-transform:uppercase;
  color:#7ef0c0;font-weight:700}
.box-title{font-size:12px;letter-spacing:.20em;text-transform:uppercase;color:#7ef0c0;
  font-weight:700;margin:4px 0 14px}
.muted{color:#7d97b3;font-size:12.5px;line-height:1.6;margin:0 0 6px}
.flash{display:flex;align-items:center;gap:10px;padding:12px 16px;border-radius:12px;
  margin:14px 0 4px;background:rgba(46,230,168,.10);
  border:1px solid rgba(46,230,168,.38);color:#bff5df;font-size:13px;letter-spacing:.02em}
.flash b{color:#8ff3cd}
.alert-bad{padding:12px 16px;border-radius:12px;margin:10px 0 0;background:rgba(255,77,109,.10);
  border:1px solid rgba(255,77,109,.40);color:#ffc2cd;font-size:13px}
.meta{display:flex;gap:9px;flex-wrap:wrap;justify-content:flex-end;align-items:center;
  padding-top:6px}
.chip{padding:7px 13px;border-radius:999px;background:rgba(56,189,248,.07);
  border:1px solid rgba(56,189,248,.22);color:#9dc6e6;font-size:11.5px;letter-spacing:.05em;
  white-space:nowrap}
.chip b{color:#e8f4ff;font-weight:600}
.chip.green{background:rgba(46,230,168,.08);border-color:rgba(46,230,168,.26);color:#8ff3cd}
.donut-wrap{display:flex;align-items:center;gap:26px;flex-wrap:wrap}
.donut{position:relative;width:152px;height:152px;border-radius:50%;flex:0 0 auto;
  box-shadow:0 0 34px -8px rgba(46,230,168,.35)}
.donut:after{content:"";position:absolute;inset:26px;border-radius:50%;background:#08111b;
  box-shadow:0 0 0 1px rgba(46,230,168,.14) inset}
.donut-mid{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;
  justify-content:center;z-index:2}
.donut-mid b{font-size:30px;font-weight:800;color:#f2fbff;line-height:1}
.donut-mid span{font-size:9px;letter-spacing:.22em;color:#7d97b3;text-transform:uppercase;
  margin-top:6px}
.legend{display:flex;flex-direction:column;gap:9px;min-width:150px}
.leg{display:flex;align-items:center;gap:9px;font-size:12.5px;color:#b6cade}
.leg-dot{width:9px;height:9px;border-radius:3px;flex:0 0 auto}
.leg-val{margin-left:auto;font-weight:700;color:#e8f4ff}
.bar-row{display:grid;grid-template-columns:96px 1fr 30px;gap:12px;align-items:center;
  margin:11px 0}
.bar-name{font-size:11px;letter-spacing:.08em;color:#93aac2;font-weight:600}
.bar-track{height:7px;border-radius:99px;background:rgba(255,255,255,.05);overflow:hidden}
.bar-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#2ee6a8,#4fc9f0);
  box-shadow:0 0 14px -2px rgba(46,230,168,.6);animation:grow .7s ease both}
@keyframes grow{from{width:0 !important}}
.bar-val{font-size:11.5px;color:#e8f4ff;font-weight:700;text-align:right}
details.f{background:linear-gradient(160deg,rgba(13,23,36,.90),rgba(7,13,21,.94));
  border:1px solid rgba(46,230,168,.12);border-left:3px solid var(--accent);
  border-radius:13px;margin:9px 0;overflow:hidden}
details.f summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:11px;
  padding:13px 16px}
details.f summary::-webkit-details-marker{display:none}
details.f summary:hover{background:rgba(46,230,168,.05)}
details.f[open]{box-shadow:0 18px 40px -30px #000}
.f-idx{font-size:11px;color:#5f7891;font-weight:700;letter-spacing:.08em}
.badge{font-size:9.5px;font-weight:800;letter-spacing:.14em;padding:4px 9px;border-radius:6px;
  text-transform:uppercase;flex:0 0 auto}
.f-title{color:#e8f4ff;font-size:13.5px;font-weight:600;line-height:1.35}
.f-owasp{font-size:10.5px;color:#6d87a1;letter-spacing:.10em;flex:0 0 auto}
.f-cvss{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:10px;
  color:#9ddcff;border:1px solid rgba(56,189,248,.34);background:rgba(56,189,248,.08);
  border-radius:5px;padding:3px 7px;flex:0 0 auto;letter-spacing:.06em;white-space:nowrap}
.f-ep{margin-left:auto;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:11px;color:#7d97b3;flex:0 0 auto;padding-left:10px}
.f-body{padding:2px 16px 16px;border-top:1px solid rgba(46,230,168,.10)}
.f-label{font-size:9.5px;letter-spacing:.22em;text-transform:uppercase;color:#6d87a1;
  font-weight:700;margin:14px 0 7px}
.f-desc{color:#c9dcef;font-size:13px;line-height:1.7}
.ev{display:block;margin:0;padding:12px 14px;background:#060d16;border:1px solid rgba(56,189,248,.16);
  border-radius:10px;color:#a9d7ff;font-size:11.5px;line-height:1.55;white-space:pre-wrap;
  word-break:break-word;max-height:280px;overflow:auto;
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.f-ai{color:#c9dcef;font-size:13px;line-height:1.75;white-space:pre-wrap}
.empty{padding:46px 20px;text-align:center;border:1px dashed rgba(46,230,168,.25);
  border-radius:16px;color:#7d97b3;font-size:13.5px;line-height:1.9}
.empty b{color:#7ef0c0;display:block;font-size:15px;margin-bottom:6px;letter-spacing:.06em}
.foot{text-align:center;color:#41576d;font-size:10.5px;letter-spacing:.22em;
  text-transform:uppercase;margin-top:26px}
@media (max-width:1150px){
  .kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .f-ep{display:none}
  .block-container{padding:0.8rem 1rem 2rem !important}
}
"""

st.markdown("<style>" + "\n".join(l for l in CSS.splitlines() if l.strip()) + "</style>",
            unsafe_allow_html=True)


def kpi(label, value, color, accent, sub):
    return ('<div class="kpi" style="--accent:' + accent + '">'
            '<div class="kpi-label">' + html.escape(label) + '</div>'
            '<div class="kpi-value" style="color:' + color + '">' + str(value) + '</div>'
            '<div class="kpi-sub">' + html.escape(sub) + '</div></div>')


GAUGE_HTML = r"""
<!DOCTYPE html>
<html><head><meta charset="utf-8">
<style>
 @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&display=swap');
 html,body{margin:0;padding:0;overflow:hidden;
   font-family:'Inter',-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif}
 #card{position:relative;height:100vh;border-radius:16px;overflow:hidden;box-sizing:border-box;
   background:linear-gradient(160deg,rgba(13,23,36,.92),rgba(7,13,21,.95));
   border:1px solid rgba(46,230,168,.14);box-shadow:0 26px 60px -42px #000;
   display:flex;flex-direction:column;align-items:center;padding:14px 14px 10px}
 h3{margin:0;font-size:12px;letter-spacing:.20em;text-transform:uppercase;
   color:#7ef0c0;font-weight:700;align-self:flex-start;padding-left:6px}
 svg{display:block;margin-top:0}
 #num{position:absolute;left:0;right:0;top:96px;text-align:center;pointer-events:none}
 #num b{font-size:40px;font-weight:800;color:#f2fbff;line-height:1;letter-spacing:-.01em}
 #num span{font-size:11px;color:#6d87a1;font-weight:600}
 #lab{margin-top:-2px;font-size:11px;font-weight:800;letter-spacing:.22em;
   padding:4px 14px;border-radius:999px}
 #sub{margin-top:8px;font-size:10.5px;color:#7d97b3;letter-spacing:.04em;text-align:center}
 #form{margin-top:auto;font-size:9.5px;color:#41576d;letter-spacing:.05em;text-align:center;
   line-height:1.5}
</style></head>
<body><div id="card">
<h3>API Risk Score</h3>
<svg width="230" height="132" viewBox="0 0 230 132">
  <path d="M 25 118 A 90 90 0 0 1 205 118" fill="none" stroke="rgba(255,255,255,.06)"
    stroke-width="14" stroke-linecap="round"/>
  __TICKS__
  <path id="arc" d="M 25 118 A 90 90 0 0 1 205 118" fill="none" stroke="__COLOR__"
    stroke-width="14" stroke-linecap="round"
    style="filter:drop-shadow(0 0 8px __COLOR__)"
    stroke-dasharray="282.74" stroke-dashoffset="282.74"/>
  <circle id="tip" r="4.5" fill="#ffffff" style="filter:drop-shadow(0 0 6px __COLOR__)"
    opacity="0"/>
</svg>
<div id="num"><b id="v">0</b><span> / 100</span></div>
<div id="lab" style="color:__COLOR__;border:1px solid __COLOR__55;background:__COLOR__14">
  __LABEL__</div>
<div id="sub">__SUB__</div>
<div id="form">Critical &times;25 &middot; High &times;10 &middot; Medium &times;4 &middot;
  Low &times;1 &middot; capped at 100</div>
</div>
<script>
(function(){
 var target=__SCORE__;
 var LEN=282.74, arc=document.getElementById('arc'), tip=document.getElementById('tip'),
     v=document.getElementById('v');
 var t0=null, D=1500;
 function frame(ts){
   if(!t0)t0=ts;
   var p=Math.min(1,(ts-t0)/D);
   var e=1-Math.pow(1-p,3);
   var val=target*e;
   v.textContent=Math.round(val);
   arc.setAttribute('stroke-dashoffset',(LEN*(1-val/100)).toFixed(2));
   var a=Math.PI*(1-val/100);
   tip.setAttribute('cx',(115+90*Math.cos(a)).toFixed(1));
   tip.setAttribute('cy',(118-90*Math.sin(a)).toFixed(1));
   tip.setAttribute('opacity',p>0.02?1:0);
   if(p<1)requestAnimationFrame(frame);
 }
 requestAnimationFrame(frame);
})();
</script></body></html>
"""


def gauge_html(score, counts):
    import math
    label, color = risk_band(score)
    ticks = ""
    for i in range(11):
        a = math.pi * (1 - i / 10.0)
        ticks += ('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" '
                  'stroke="rgba(255,255,255,.14)" stroke-width="1.5"/>' %
                  (115 + 66 * math.cos(a), 118 - 66 * math.sin(a),
                   115 + 74 * math.cos(a), 118 - 74 * math.sin(a)))
    parts = [str(counts[s]) + " " + s for s in SEV_ORDER if counts.get(s)]
    sub = " &middot; ".join(parts) if parts else "No findings in this scan"
    return (GAUGE_HTML.replace("__TICKS__", ticks)
                      .replace("__COLOR__", color)
                      .replace("__SCORE__", str(score))
                      .replace("__LABEL__", label)
                      .replace("__SUB__", sub))


def render_html(html_str, height):
    if hasattr(st, "iframe"):
        st.iframe(html_str, height=height)
    else:
        components.html(html_str, height=height, scrolling=False)


def donut_html(counts, total):
    present = [s for s in SEV_ORDER if counts.get(s)]
    parts = []
    acc = 0.0
    for i, sev in enumerate(present):
        span = counts[sev] * 100.0 / total
        end = 100.0 if i == len(present) - 1 else acc + span
        parts.append(SEV_COLORS[sev] + " " + ("%.2f" % acc) + "% " + ("%.2f" % end) + "%")
        acc += span
    grad = "conic-gradient(" + ",".join(parts) + ")" if parts else "conic-gradient(#12212f 0% 100%)"
    return ('<div class="donut" style="background:' + grad + '">'
            '<div class="donut-mid"><b>' + str(total) + '</b><span>Findings</span></div></div>')


def legend_html(counts, total):
    rows = ""
    for sev in SEV_ORDER:
        n = counts.get(sev, 0)
        pct = ("%.0f%%" % (n * 100.0 / total)) if total else "0%"
        rows += ('<div class="leg"><span class="leg-dot" style="background:' + SEV_COLORS[sev] +
                 '"></span><span>' + sev + '</span>'
                 '<span class="leg-val">' + str(n) + ' <span style="color:#6d87a1;font-weight:500">'
                 '&middot; ' + pct + '</span></span></div>')
    return '<div class="legend">' + rows + '</div>'


def bars_html(rows):
    counts = Counter((r.get("owasp_id") or "?") for r in rows)
    top = max(counts.values()) if counts else 1
    out = ""
    for owasp, n in sorted(counts.items()):
        label = owasp.replace(":2023", "")
        tip = OWASP_NAMES.get(owasp, owasp)
        width = max(6, int(round(n * 100.0 / top)))
        out += ('<div class="bar-row" title="' + html.escape(tip) + '">'
                '<div class="bar-name">' + html.escape(label) + '</div>'
                '<div class="bar-track"><div class="bar-fill" style="width:' + str(width) +
                '%"></div></div>'
                '<div class="bar-val">' + str(n) + '</div></div>')
    return out or '<div class="muted">No findings to chart.</div>'


def trend_points(scans, limit=20):
    """درجة الخطورة لكل scan محفوظ - من نفس قاعدة البيانات، من غير أي تغيير في الـ schema."""
    ordered = sorted(scans, key=lambda s: s["id"])[-limit:]
    points = []
    for scan in ordered:
        rows = db.get_findings(scan["id"])
        counts = Counter((r.get("severity") or "").strip().title() for r in rows)
        score = risk_score(counts)
        label, color = risk_band(score)
        points.append({
            "id": scan["id"],
            "score": score,
            "findings": len(rows),
            "target": str(scan.get("target") or ""),
            "at": str(scan.get("created_at") or ""),
            "band": label,
            "color": color,
        })
    return points


TREND_CSS = """
.tr-wrap{margin:2px 0 18px;padding:18px 20px 12px;border-radius:16px;
  border:1px solid rgba(46,230,168,.13);
  background:linear-gradient(160deg,rgba(13,23,36,.90),rgba(7,13,21,.94));
  box-shadow:0 26px 60px -42px #000;
  font-family:'Inter','Segoe UI',Roboto,Helvetica,Arial,sans-serif}
.tr-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px}
.tr-title{font-size:12px;letter-spacing:.20em;text-transform:uppercase;color:#7ef0c0;
  font-weight:700}
.tr-chip{font-size:10.5px;color:#9fb6cf;border:1px solid rgba(159,182,207,.24);
  border-radius:999px;padding:3px 11px;
  font-family:Consolas,'Courier New',monospace}
.tr-chip b{color:#eafff8;font-weight:700}
.tr-drop{margin-left:auto;font-size:11.5px;font-weight:800;letter-spacing:.06em;
  padding:4px 12px;border-radius:999px}
.tr-down{color:#2ee6a8;background:rgba(46,230,168,.10);border:1px solid rgba(46,230,168,.35)}
.tr-up{color:#ff8a3d;background:rgba(255,138,61,.10);border:1px solid rgba(255,138,61,.35)}
.tr-flat{color:#9fb6cf;background:rgba(159,182,207,.08);border:1px solid rgba(159,182,207,.28)}
.tr-line{animation:tr-fade .8s cubic-bezier(.2,.7,.2,1) both}
@keyframes tr-fade{from{opacity:0}to{opacity:1}}
.tr-dot{animation:tr-pop .45s cubic-bezier(.2,.7,.2,1) both}
@keyframes tr-pop{from{opacity:0;transform:scale(.2)}to{opacity:1;transform:none}}
.tr-axis{fill:#7d97b3;font-size:10.5px;font-family:Consolas,'Courier New',monospace}
.tr-note{font-size:10.5px;color:#6d87a1;letter-spacing:.03em;margin-top:2px}
"""


def trend_html(points):
    """خط بيوضح درجة الخطورة عبر السكانات المحفوظة (SVG مباشر، من غير أي مكتبة رسم)."""
    if not points:
        return '<div class="panel"><h3>Risk trend</h3><div class="muted">No scans stored yet.</div></div>'
    n = len(points)
    width, height = 1000, 234
    pad_l, pad_r, pad_t, pad_b = 48, 26, 18, 42
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    def px(i):
        if n == 1:
            return pad_l + plot_w / 2.0
        return pad_l + plot_w * i / float(n - 1)

    def py(score):
        return pad_t + (1.0 - float(score) / 100.0) * plot_h

    svg = ['<svg viewBox="0 0 %d %d" width="100%%" height="%d" preserveAspectRatio="none" '
           'style="display:block;overflow:visible">' % (width, height, height)]
    svg.append('<defs><linearGradient id="trg" x1="0" y1="0" x2="0" y2="1">'
               '<stop offset="0%" stop-color="#2ee6a8" stop-opacity="0.26"/>'
               '<stop offset="100%" stop-color="#2ee6a8" stop-opacity="0"/>'
               '</linearGradient></defs>')

    # نطاقات الخطر كخلفية باهتة
    for low, high, color in ((90, 100, "#ff4d6d"), (70, 90, "#ff8a3d"), (40, 70, "#ffd166")):
        svg.append('<rect x="%d" y="%.1f" width="%d" height="%.1f" fill="%s" opacity="0.05"/>'
                   % (pad_l, py(high), plot_w, max(1.0, py(low) - py(high)), color))

    # خطوط الشبكة والأرقام
    for value in (0, 25, 50, 75, 100):
        y = py(value)
        svg.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="rgba(159,182,207,.13)" '
                   'stroke-width="1"/>' % (pad_l, y, width - pad_r, y))
        svg.append('<text class="tr-axis" x="%d" y="%.1f" text-anchor="end">%d</text>'
                   % (pad_l - 9, y + 3.5, value))

    coords = [(px(i), py(p["score"])) for i, p in enumerate(points)]

    # المساحة تحت الخط
    area = "%.1f,%.1f " % (coords[0][0], py(0)) + " ".join("%.1f,%.1f" % c for c in coords) + \
           " %.1f,%.1f" % (coords[-1][0], py(0))
    svg.append('<polygon points="%s" fill="url(#trg)" class="tr-line"/>' % area)

    # الخط نفسه
    svg.append('<polyline points="%s" fill="none" stroke="#2ee6a8" stroke-width="2.4" '
               'stroke-linejoin="round" stroke-linecap="round" class="tr-line" '
               'style="filter:drop-shadow(0 0 8px rgba(46,230,168,.55))"/>'
               % " ".join("%.1f,%.1f" % c for c in coords))

    # النقط + التلميح + أسماء السكانات
    step = 1 if n <= 16 else int(math.ceil(n / 12.0))
    for i, point in enumerate(points):
        x, y = coords[i]
        title = ("scan #%s | %s | %s | %s/100 (%s) | %s findings"
                 % (point["id"], point["target"], point["at"], point["score"],
                    point["band"], point["findings"]))
        svg.append('<circle class="tr-dot" cx="%.1f" cy="%.1f" r="4.6" fill="%s" '
                   'stroke="#050a12" stroke-width="1.6" style="animation-delay:%.2fs">'
                   '<title>%s</title></circle>'
                   % (x, y, point["color"], 0.25 + i * 0.04, html.escape(title)))
        if i % step == 0 or i == n - 1:
            anchor, lx = "middle", x
            if i == 0:
                anchor, lx = "start", x - 3
            elif i == n - 1:
                anchor, lx = "end", x + 3
            svg.append('<text class="tr-axis" x="%.1f" y="%.1f" text-anchor="%s">#%s</text>'
                       % (lx, height - pad_b + 18, anchor, point["id"]))
        if i == n - 1:
            svg.append('<circle cx="%.1f" cy="%.1f" r="9.5" fill="none" stroke="%s" '
                       'stroke-width="1.2" opacity="0.55"/>' % (x, y, point["color"]))
            svg.append('<text x="%.1f" y="%.1f" text-anchor="end" fill="%s" font-size="12.5" '
                       'font-weight="800" font-family="Consolas,\'Courier New\',monospace">%s'
                       '</text>' % (x - 12, y - 12, point["color"], point["score"]))
    svg.append("</svg>")

    first, last = points[0], points[-1]
    delta = last["score"] - first["score"]
    if delta < 0:
        delta_chip = '<span class="tr-drop tr-down">risk -%d</span>' % abs(delta)
    elif delta > 0:
        delta_chip = '<span class="tr-drop tr-up">risk +%d</span>' % delta
    else:
        delta_chip = '<span class="tr-drop tr-flat">no change</span>'

    head = ('<div class="tr-head"><span class="tr-title">Risk trend &middot; stored scans</span>'
            '<span class="tr-chip">first <b>#%s</b> &middot; %s/100</span>'
            '<span class="tr-chip">latest <b>#%s</b> &middot; %s/100</span>'
            '<span class="tr-chip">%s scans</span>%s</div>'
            % (first["id"], first["score"], last["id"], last["score"], n, delta_chip))
    note = ('<div class="tr-note">Scores come from the stored findings of each scan '
            '(Critical x25, High x10, Medium x4, Low x1, capped at 100).</div>')
    return ('<style>' + TREND_CSS + '</style><div class="tr-wrap">' + head +
            "".join(svg) + note + '</div>')


def fix_html(row):
    fx = get_fix(str(row.get("title") or ""))
    steps = "".join("<li>" + html.escape(x) + "</li>" for x in fx["steps"])
    code = ('<div class="ev" dir="ltr">' + html.escape(fx["code"]).replace("\n", "&#10;") + '</div>') if fx["code"] else ""
    return ('<div class="f-label">How to fix</div>'
            '<div class="f-desc" dir="auto">' + html.escape(fx["summary"]) +
            '<ol style="margin:8px 0 8px 18px">' + steps + '</ol></div>' + code)


def finding_card(row, idx):
    sev = (row.get("severity") or "Low").strip().title()
    color = SEV_COLORS.get(sev, "#38bdf8")
    cv = cvss_for(row.get("owasp_id"), sev)   # CVSS v3.1 متوافق مع نفس الشدة
    try:
        pretty = json.dumps(json.loads(row.get("evidence") or "{}"), indent=2, ensure_ascii=False)
    except Exception:
        pretty = str(row.get("evidence") or "")
    ai_text = row.get("ai_explanation") or "No AI explanation stored for this finding."
    badge_style = ("background:" + color + "22;color:" + color + ";border:1px solid " + color + "55")
    return ('<details class="f" style="--accent:' + color + '">'
            '<summary><span class="f-idx">' + ("%02d" % idx) + '</span>'
            '<span class="badge" style="' + badge_style + '">' + html.escape(sev) + '</span>'
            '<span class="f-cvss" title="' + html.escape(cv["vector"]) + '">CVSS ' +
            cv["score_text"] + '</span>'
            '<span class="f-title" dir="auto">' + html.escape(str(row.get("title") or "")) +
            '</span><span class="f-owasp">' + html.escape(str(row.get("owasp_id") or "")) +
            '</span><span class="f-ep">' + html.escape(str(row.get("endpoint") or "")) +
            '</span></summary>'
            '<div class="f-body">'
            '<div class="f-label">CVSS v3.1</div>'
            '<div class="ev" dir="ltr" style="max-height:none;padding:10px 14px">'
            '<b style="color:' + cv["color"] + '">' + cv["score_text"] + ' ' +
            html.escape(cv["band"]) + '</b> &middot; ' + html.escape(cv["vector"]) +
            '</div>'
            '<div class="f-label">Description</div>'
            '<div class="f-desc" dir="auto">' + html.escape(str(row.get("description") or "")) +
            '</div>'
            '<div class="f-label">Evidence &middot; raw response</div>'
            '<div class="ev" dir="ltr">' + html.escape(pretty).replace("\n", "&#10;") + '</div>'
            + fix_html(row) +
            '<div class="f-label">AI explanation</div>'
            '<div class="f-ai" dir="auto">' + html.escape(ai_text).replace("\n", "&#10;") +
            '</div></div></details>')


# ----------------------------------------------------------------------------
# Opening scene
# ----------------------------------------------------------------------------
if hasattr(st, "iframe"):
    st.iframe(HERO_HTML, height=400)
else:
    components.html(HERO_HTML, height=400, scrolling=False)

flash = st.session_state.pop("flash", None)
if flash:
    st.markdown('<div class="flash"><span>&#10003;</span><span>' + flash + '</span></div>',
                unsafe_allow_html=True)

scans = db.list_scans()
by_id = {s["id"]: s for s in scans}

if "pending_pick" in st.session_state:
    st.session_state["scan_pick"] = st.session_state.pop("pending_pick")
if st.session_state.get("scan_pick") not in by_id:
    st.session_state.pop("scan_pick", None)

chosen_id = None
chosen = None
rows = []

if scans:
    left, right = st.columns([1.15, 2])
    with left:
        chosen_id = st.selectbox(
            "Scan history",
            [s["id"] for s in scans],
            format_func=lambda i: "#" + str(i) + "  -  " + by_id[i]["target"] +
                                  "  -  " + by_id[i]["created_at"],
            key="scan_pick",
        )
    chosen = by_id[chosen_id]
    rows = db.get_findings(chosen_id)
    rows.sort(key=lambda r: r.get("owasp_id") or "")   # ترتيب حسب OWASP (API1 -> API10)
    counts = Counter()
    for r in rows:
        s = (r.get("severity") or "").strip().title()
        if s in SEV_COLORS:
            counts[s] += 1
    total = len(rows)
    score = risk_score(counts)
    score_label, score_color = risk_band(score)
    with right:
        st.markdown(
            '<div class="meta">'
            '<span class="chip">Target <b>' + html.escape(str(chosen["target"])) + '</b></span>'
            '<span class="chip">Scan <b>#' + str(chosen["id"]) + '</b></span>'
            '<span class="chip">Date <b>' + html.escape(str(chosen["created_at"])) + '</b></span>'
            '<span class="chip green"><b>' + str(len(rows)) + '</b> findings</span>'
            '<span class="chip" style="border-color:' + score_color + '66;color:' + score_color +
            '">Risk <b>' + str(score) + '/100</b></span>'
            '</div>', unsafe_allow_html=True)
else:
    st.markdown(
        '<div class="empty"><b>No scans yet</b>'
        'Start the vulnerable test API, then run your first scan from the New scan tab.'
        '</div>', unsafe_allow_html=True)
    counts = Counter()
    total = 0
    score = 0

if scans:
    cards = (
        kpi("Total findings", total, "#f2fbff", "#2ee6a8", "scan #" + str(chosen_id))
        + kpi("High", counts.get("High", 0), SEV_COLORS["High"], SEV_COLORS["High"],
              ("%.0f%% of findings" % (counts.get("High", 0) * 100.0 / total)) if total else "none")
        + kpi("Medium", counts.get("Medium", 0), SEV_COLORS["Medium"], SEV_COLORS["Medium"],
              ("%.0f%% of findings" % (counts.get("Medium", 0) * 100.0 / total)) if total else "none")
        + kpi("Low", counts.get("Low", 0), SEV_COLORS["Low"], SEV_COLORS["Low"],
              ("%.0f%% of findings" % (counts.get("Low", 0) * 100.0 / total)) if total else "none")
    )
    st.markdown('<div class="kpi-grid">' + cards + '</div>', unsafe_allow_html=True)

if len(scans) >= 2:
    # منحنى الخطورة عبر كل السكانات المحفوظة - بيقرا من نفس قاعدة البيانات
    st.markdown(trend_html(trend_points(scans)), unsafe_allow_html=True)

tab_scan, tab_find, tab_cmp = st.tabs(["New scan", "Findings & history", "Compare scans"])

with tab_scan:
    with st.container(border=True):
        st.markdown('<span class="box-marker" style="display:none"></span>'
                    '<div class="box-title">Scan configuration</div>', unsafe_allow_html=True)
        target_name = st.selectbox("Target", list(TARGETS))
        spec_path = TARGETS[target_name]
        # الهدف الحقيقي: الـ base URL من ملف الـ spec اللي السكانر بيقراه + IP من DNS
        target_info = spec_info(spec_path)
        target_probe = probe_target(target_info["base_url"])
        target_netloc = _netloc(target_info["base_url"])
        st.markdown(target_panel_html(target_info, target_probe), unsafe_allow_html=True)
        c1, c2, c3 = st.columns(3)
        token_a = c1.text_input("Token (user A)", "token-ali")
        own_id = c2.number_input("User A id", value=1)
        other_id = c3.number_input("Other user id", value=2)
        use_ai = st.checkbox("Use AI explanations", value=True)
        live_box = st.empty()
        req_box = st.empty()
        run_scan_btn = st.button("Run scan", type="primary")
        if run_scan_btn:
            cfg = {"token_a": token_a, "own_id": int(own_id), "other_id": int(other_id)}
            live_rows = []
            live_state = {"done": 0, "findings": 0}
            total_steps = len(MODULE_META) + (1 if use_ai else 0)

            def draw_live(finished=False):
                live_box.markdown(
                    live_scan_html(target_name, live_rows, live_state["done"],
                                   total_steps, live_state["findings"], finished),
                    unsafe_allow_html=True)

            def on_progress(stage, name, *rest):
                # بيتنده من core.pipeline.scan() أثناء السكان عشان يحدث الشاشة لايف
                if stage == "start":
                    label, tag = MODULE_META.get(name, (name, ""))
                    live_rows.append({"name": label, "tag": tag,
                                      "status": "running", "count": 0})
                    draw_live()
                    time.sleep(LIVE_PACE)
                elif stage == "done":
                    count = rest[2]
                    live_rows[-1]["status"] = "clean" if count == 0 else "findings"
                    live_rows[-1]["count"] = count
                    live_state["done"] += 1
                    live_state["findings"] += count
                    draw_live()
                    time.sleep(LIVE_PACE)
                elif stage == "ai":
                    live_rows.append({"name": AI_STEP[0], "tag": AI_STEP[1],
                                      "status": "running", "count": 0})
                    draw_live()
                    time.sleep(LIVE_PACE)
                elif stage == "finished":
                    if use_ai and live_rows:
                        live_rows[-1]["status"] = "done"
                    live_state["done"] = total_steps
                    draw_live(finished=True)

            def split_target(rows):
                # بنعرض بس الطلبات اللي رايحة على الهدف نفسه
                if not target_netloc:
                    return list(rows), 0
                keep = [r for r in rows if (r.get("host") or "") == target_netloc]
                return keep, len(rows) - len(keep)

            def draw_requests(rows, finished=False):
                keep, hidden = split_target(rows)
                req_box.markdown(
                    request_log_html(keep, limit=18, newest_first=True,
                                     live=not finished, hidden=hidden,
                                     title="HTTP request log", sub=target_info["base_url"]),
                    unsafe_allow_html=True)

            # بنلف دالة الـ HTTP transport عشان نسجل كل طلب حقيقي بيتبعت للهدف
            tap = HttpTap(on_row=lambda rows: draw_requests(rows))
            try:
                with tap:
                    findings = scan(spec_path, cfg, use_ai, progress=on_progress)
                sid = db.save_scan(target_name, findings)
            except Exception as exc:
                draw_requests(tap.rows, finished=True)
                st.markdown('<div class="alert-bad">Scan failed: ' + html.escape(str(exc)) +
                            '</div>', unsafe_allow_html=True)
            else:
                keep, hidden = split_target(tap.rows)
                st.session_state["last_requests"] = {
                    "scan_id": sid,
                    "target": target_name,
                    "base_url": target_info["base_url"],
                    "rows": keep,
                    "hidden": hidden,
                    "at": time.strftime("%Y-%m-%d %H:%M:%S"),
                }
                draw_requests(tap.rows, finished=True)
                time.sleep(1.2)  # لحظة على شاشة الاكتمال قبل عرض النتيجة
                st.session_state["flash"] = ("Scan <b>#" + str(sid) + "</b> finished &middot; " +
                                             str(len(findings)) + " findings saved.")
                st.session_state["pending_pick"] = sid
                st.rerun()

with tab_find:
    if not scans:
        st.markdown('<div class="empty"><b>Nothing to show yet</b>'
                    'Run a scan first, then every finding shows up here with its evidence.'
                    '</div>', unsafe_allow_html=True)
    elif not rows:
        col_g, col_e = st.columns([1, 1.6])
        with col_g:
            render_html(gauge_html(score, counts), height=255)
        with col_e:
            st.markdown('<div class="empty"><b>This scan has no findings</b>'
                        'The target responded clean for every module in this run - risk score is 0.'
                        '</div>', unsafe_allow_html=True)
    else:
        col_g, col_a, col_b = st.columns([1, 1.05, 1.2])
        with col_g:
            render_html(gauge_html(score, counts), height=255)
        with col_a:
            st.markdown('<div class="panel"><h3>Severity breakdown</h3>'
                        '<div class="donut-wrap">' + donut_html(counts, total) +
                        legend_html(counts, total) + '</div></div>', unsafe_allow_html=True)
        with col_b:
            st.markdown('<div class="panel"><h3>OWASP coverage</h3>' + bars_html(rows) +
                        '</div>', unsafe_allow_html=True)

        st.markdown('<div class="panel"><h3>Findings &middot; click a row to open the evidence</h3>'
                    + "".join(finding_card(r, i + 1) for i, r in enumerate(rows)) + '</div>',
                    unsafe_allow_html=True)

        # سجل الطلبات الحقيقي للسكان اللي اتعمل في الجلسة دي
        req_log = st.session_state.get("last_requests")
        if req_log and req_log.get("scan_id") == chosen_id:
            st.markdown(
                request_log_html(req_log["rows"], limit=60, newest_first=False,
                                 live=False, hidden=req_log.get("hidden", 0),
                                 title="HTTP request log - scan #" + str(chosen_id),
                                 sub=req_log.get("base_url", ""), scroll=True),
                unsafe_allow_html=True)
        else:
            st.markdown('<div class="muted">The HTTP request log is captured live for the scan '
                        'you run in this session; older scans keep their findings and evidence.'
                        '</div>', unsafe_allow_html=True)

        dl_col, sarif_col, _ = st.columns([1, 1, 1.3])
        with dl_col:
            st.download_button("Download PDF report", make_pdf(chosen, rows),
                               file_name="scan_" + str(chosen["id"]) + ".pdf",
                               mime="application/pdf")
        with sarif_col:
            st.download_button("Download SARIF (GitHub)",
                               make_sarif(chosen, rows,
                                          spec_uri=TARGETS.get(chosen["target"],
                                                               "openapi.json")),
                               file_name="scan_" + str(chosen["id"]) + ".sarif",
                               mime="application/sarif+json")


with tab_cmp:
    # ---- Compare two scans (before / after) ----
    if len(scans) < 2:
        st.markdown('<div class="empty"><b>Need two scans</b>'
                    'Run a scan on the vulnerable demo, then one on the secure demo, '
                    'and compare them here.</div>', unsafe_allow_html=True)
    else:
        ids = [s["id"] for s in scans]
        fmt = lambda i: "#" + str(i) + "  -  " + by_id[i]["target"] + "  -  " + by_id[i]["created_at"]
        vuln_ids = [i for i in ids if "ulnerable" in by_id[i]["target"]]
        sec_ids = [i for i in ids if "ecure" in by_id[i]["target"]]
        def_b = ids.index(vuln_ids[0]) if vuln_ids else 1
        def_a = ids.index(sec_ids[0]) if sec_ids else 0
        cb, ca = st.columns(2)
        before_id = cb.selectbox("Before (older / vulnerable)", ids, index=def_b, format_func=fmt, key="cmp_before")
        after_id = ca.selectbox("After (newer / fixed)", ids, index=def_a, format_func=fmt, key="cmp_after")

        def _summ(sid):
            fr = db.get_findings(sid)
            c = Counter((r.get("severity") or "").strip().title() for r in fr)
            return fr, c, risk_score(c)

        fb, cnt_b, sc_b = _summ(before_id)
        fa, cnt_a, sc_a = _summ(after_id)
        key = lambda r: (r["owasp_id"], r["title"], r["endpoint"])
        kb = {key(r): r for r in fb}
        ka = {key(r): r for r in fa}
        fixed = [kb[k] for k in kb if k not in ka]
        remaining = [kb[k] for k in kb if k in ka]
        new = [ka[k] for k in ka if k not in kb]

        lb, colb = risk_band(sc_b)[0], risk_band(sc_b)[1]
        la, cola = risk_band(sc_a)[0], risk_band(sc_a)[1]
        drop = sc_b - sc_a
        st.markdown(
            '<div class="panel"><h3>Before vs After</h3>'
            '<div style="display:flex;align-items:center;justify-content:space-around;flex-wrap:wrap;gap:18px;padding:10px 0">'
            '<div style="text-align:center"><div style="font-size:12px;opacity:.7">BEFORE &middot; scan #' + str(before_id) + '</div>'
            '<div style="font-size:54px;font-weight:800;color:' + colb + '">' + str(sc_b) + '<span style="font-size:18px;opacity:.6">/100</span></div>'
            '<div style="color:' + colb + ';font-weight:700">' + lb + '</div>'
            '<div style="opacity:.8">' + str(len(fb)) + ' findings</div></div>'
            '<div style="font-size:40px;opacity:.7">&rarr;</div>'
            '<div style="text-align:center"><div style="font-size:12px;opacity:.7">AFTER &middot; scan #' + str(after_id) + '</div>'
            '<div style="font-size:54px;font-weight:800;color:' + cola + '">' + str(sc_a) + '<span style="font-size:18px;opacity:.6">/100</span></div>'
            '<div style="color:' + cola + ';font-weight:700">' + la + '</div>'
            '<div style="opacity:.8">' + str(len(fa)) + ' findings</div></div>'
            '</div>'
            '<div style="text-align:center;padding:6px 0 4px;font-weight:700;color:#2ee6a8">'
            + ("Risk reduced by " + str(drop) + " points" if drop > 0 else ("Risk increased by " + str(-drop) + " points" if drop < 0 else "No change in risk"))
            + ' &middot; ' + str(len(fixed)) + ' fixed &middot; ' + str(len(remaining)) + ' still open &middot; ' + str(len(new)) + ' new</div>'
            '</div>', unsafe_allow_html=True)

        sev_rows = []
        for sv in ["Critical", "High", "Medium", "Low"]:
            sev_rows.append({"Severity": sv, "Before": cnt_b.get(sv, 0), "After": cnt_a.get(sv, 0),
                             "Change": cnt_a.get(sv, 0) - cnt_b.get(sv, 0)})
        st.dataframe(sev_rows, hide_index=True, use_container_width=True)

        def _list(title, items, color):
            if not items:
                return
            st.markdown('<div class="panel"><h3 style="color:' + color + '">' + title + ' (' + str(len(items)) + ')</h3>'
                        + "".join('<div style="padding:6px 0;border-bottom:1px solid #ffffff14"><b>' + html.escape(r["severity"]) + '</b> &middot; '
                                  + html.escape(r["owasp_id"]) + ' &middot; ' + html.escape(r["title"])
                                  + ' <span style="opacity:.6">' + html.escape(r["endpoint"]) + '</span></div>' for r in items)
                        + '</div>', unsafe_allow_html=True)
        _list("Fixed", fixed, "#2ee6a8")
        _list("Still open", remaining, "#ff8a3d")
        _list("New", new, "#ff4d6d")

st.markdown('<div class="foot">OWASP API Security Top 10 &middot; 2023 &nbsp;|&nbsp; '
            'local lab build &nbsp;|&nbsp; API Security Scanner</div>', unsafe_allow_html=True)
