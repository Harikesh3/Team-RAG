@echo off
title DUAL-CRYPT
cd /d "%~dp0"
echo Installing dependencies...
python -m pip install -r requirements.txt -q
if errorlevel 1 (
    echo Failed to install dependencies. Make sure Python is installed.
    pause
    exit /b 1
)
echo Starting DUAL-CRYPT...
python dual_crypt_app.py
if errorlevel 1 pause
