@echo off
cd /d "%~dp0"

rem Use the venv python if it exists, otherwise the system python
if exist venv\Scripts\python.exe (
    set PY=venv\Scripts\python.exe
) else (
    set PY=python
)

rem Start the vulnerable demo API (port 5000) in its own window
start "Vulnerable API - port 5000" cmd /k "%PY% vuln_app.py"

rem Start the secure demo API (port 5001) in its own window
start "Secure API - port 5001" cmd /k "%PY% vuln_app_fixed.py"

rem Start the dashboard (opens in the browser)
"%PY%" -m streamlit run app.py
