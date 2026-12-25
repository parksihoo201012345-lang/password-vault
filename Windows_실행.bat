@echo off
chcp 65001 >nul
cd /d "%~dp0"
title 내 비밀번호 저장소 (password-vault)
echo ============================================
echo  내 비밀번호 저장소  (http://127.0.0.1:8792)
echo  이 창을 닫으면 서버가 꺼집니다.
echo ============================================
echo.
where py >nul 2>nul
if %errorlevel%==0 (
  py server.py
  goto end
)
where python >nul 2>nul
if %errorlevel%==0 (
  python server.py
  goto end
)
echo.
echo [ERROR] Python 3 is not installed.
echo  1. https://www.python.org/downloads/windows/ 에서 Python 3 설치
echo  2. 설치할 때 "Add python.exe to PATH" 체크
echo  3. 이 파일을 다시 더블클릭
echo.
:end
echo.
pause
