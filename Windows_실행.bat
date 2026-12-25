@echo off
cd /d "%~dp0"
title Password Vault (http://127.0.0.1:8792)
echo ============================================
echo  Password Vault (http://127.0.0.1:8792)
echo  Keep this window open while using the app.
echo ============================================
echo.
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 server.py
  goto end
)
where python >nul 2>nul
if %errorlevel%==0 (
  python server.py
  goto end
)
echo.
echo [ERROR] Python 3 is not installed.
echo  Download: https://www.python.org/downloads/windows/
echo  Check "Add python.exe to PATH" during install.
echo.
:end
echo.
pause
