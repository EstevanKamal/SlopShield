@echo off
cd /d "%~dp0engine"
echo Starting SlopShield 4-Layer Local Verification Engine on http://127.0.0.1:8765 ...
python server.py
pause
