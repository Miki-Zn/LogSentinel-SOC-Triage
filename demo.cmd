@echo off
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "OUTPUT=reports\demo-%RANDOM%-%RANDOM%"
py -3 -m logsentinel --year 2026 --default-tz UTC --trusted-proxy 192.0.2.250 --quiet-static ^
  --auth-log tests\fixtures\auth.log tests\fixtures\auth.log.1.gz tests\fixtures\auth.ndjson ^
  --web-log tests\fixtures\nginx_access.log tests\fixtures\access.log.1.gz tests\fixtures\web.json ^
  --context 2 --export csv jsonl sarif --output-dir "%OUTPUT%"
if errorlevel 1 (
  echo Check the Python 3.11+ installation and README.md.
  pause
  exit /b 1
)
start "" explorer.exe "%CD%\%OUTPUT%"
exit /b 0
