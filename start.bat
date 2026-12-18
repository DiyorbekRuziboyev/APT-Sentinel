@echo off
chcp 65001 >nul
cd /d "%~dp0"
title APT-Sentinel
python -c "import flask, sklearn, dpkt, waitress, reportlab" 2>nul || (
  echo Kerakli kutubxonalar o'rnatilmoqda...
  python -m pip install -r requirements.txt
)
start "" http://127.0.0.1:5000
python run.py %*
pause
