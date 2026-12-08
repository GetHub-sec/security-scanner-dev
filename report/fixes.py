# report/fixes.py  - remediation guide per finding (English, shown in dashboard + PDF)

FIXES = {
    "Broken Object Level Authorization": {
        "summary": "The API returns objects by id without checking that they belong to the caller.",
        "steps": [
            "On every endpoint that takes an object id, load the object and compare its owner with the authenticated user.",
            "Return 403 or 404 when the owner does not match.",
            "Prefer unguessable ids (UUID) and never trust an id sent by the client alone.",
        ],
        "code": "if obj.owner_id != current_user.id:\n    abort(403)",
    },
    "Broken Authentication": {
        "summary": "Protected endpoints can be reached without valid credentials.",
        "steps": [
            "Require a valid token on every endpoint except login and health.",
            "Validate token signature and expiry on the server; return 401 on failure.",
            "Add rate limiting and lockout on login to stop brute force.",
        ],
        "code": "if not valid_token(request.headers.get('Authorization')):\n    return jsonify(error='unauthorized'), 401",
    },
    "Sensitive property exposed": {
        "summary": "The response contains fields the client should never see (for example password or role).",
        "steps": [
            "Return an explicit allow-list of fields instead of the whole database row.",
            "Remove secrets such as passwords, hashes and internal flags from serializers.",
        ],
        "code": "SAFE = ('id', 'name', 'email')\nreturn jsonify({k: user[k] for k in SAFE})",
    },
    "Mass Assignment (property-level authz)": {
        "summary": "The API accepts properties like role or is_admin from the request body and saves them.",
        "steps": [
            "Accept only an allow-list of writable fields on create and update.",
            "Ignore or reject protected fields (role, is_admin, balance).",
        ],
        "code": "ALLOWED = ('name', 'email')\ndata = {k: v for k, v in request.json.items() if k in ALLOWED}",
    },
    "No rate limiting": {
        "summary": "Unlimited requests are accepted, which allows brute force and resource exhaustion.",
        "steps": [
            "Limit requests per user/IP per minute and return 429 when exceeded.",
            "Set maximum page sizes and request body sizes.",
        ],
        "code": "# Flask-Limiter\n@limiter.limit('60/minute')\ndef endpoint(): ...",
    },
    "Broken Function Level Authorization": {
        "summary": "Administrative functions can be called by ordinary or guest accounts.",
        "steps": [
            "Check the caller's role on every admin endpoint, on the server.",
            "Deny by default: an endpoint is closed unless a role is explicitly allowed.",
            "Return 403 when the role is not allowed.",
        ],
        "code": "if current_user.role != 'admin':\n    abort(403)",
    },
    "Privilege escalation (function level)": {
        "summary": "A low-privilege account was able to promote itself to admin.",
        "steps": [
            "Only an admin may change roles; check the role before the update.",
            "Never take the new role from a user-controlled request for their own account.",
            "Log every role change.",
        ],
        "code": "if current_user.role != 'admin':\n    abort(403)  # before changing any role",
    },
    "Missing security headers": {
        "summary": "Standard protective HTTP headers are not sent.",
        "steps": [
            "Add X-Content-Type-Options: nosniff, X-Frame-Options: DENY and Cache-Control: no-store.",
            "Add Strict-Transport-Security when serving over HTTPS.",
        ],
        "code": "@app.after_request\ndef headers(r):\n    r.headers['X-Content-Type-Options'] = 'nosniff'\n    r.headers['X-Frame-Options'] = 'DENY'\n    return r",
    },
    "Server version disclosure": {
        "summary": "The Server header reveals software and version, which helps attackers pick exploits.",
        "steps": [
            "Remove or generalize the Server header.",
            "Keep frameworks updated.",
        ],
        "code": "r.headers['Server'] = 'api'",
    },
    "Exposed debug/config path": {
        "summary": "A debug or configuration path is reachable from outside.",
        "steps": [
            "Remove debug and config routes from production builds.",
            "If needed, protect them with authentication and an admin role.",
            "Turn off debug mode (debug=False).",
        ],
        "code": "app.run(debug=False)",
    },
}

DEFAULT = {
    "summary": "Review this finding and apply least privilege and input validation.",
    "steps": ["Reproduce the issue with the evidence shown.", "Fix on the server side, then re-run the scan."],
    "code": "",
}


def get_fix(title):
    return FIXES.get(title, DEFAULT)
