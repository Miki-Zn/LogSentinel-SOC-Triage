@echo off
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "OUTPUT=reports\demo-%RANDOM%-%RANDOM%"
py -3 -m logsentinel --year 2026 --auth-log tests\fixtures\auth.log --web-log tests\fixtures\nginx_access.log --raw-evidence --output-dir "%OUTPUT%"
if errorlevel 1 (
  echo Check the Python 3.11+ installation and README.md.
  pause
  exit /b 1
)
start "" explorer.exe "%CD%\%OUTPUT%"
exit /b 0
