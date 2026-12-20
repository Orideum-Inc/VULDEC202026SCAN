@echo off
rem Runs Check-BarracudaESG-CVE-2026-151754.ps1. Pass hosts and options through, e.g.:
rem   Run-Barracuda-Check.cmd esg1.example.com
rem   Run-Barracuda-Check.cmd -Hosts esg1.example.com -Version 9.3.1.006 -Patch no
rem   Run-Barracuda-Check.cmd -NoProbe -Logs C:\exports\fw
setlocal
if "%~1"=="" (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-Help '%~dp0Check-BarracudaESG-CVE-2026-151754.ps1' -Detailed"
  pause
  exit /b 3
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Check-BarracudaESG-CVE-2026-151754.ps1" %*
set RC=%ERRORLEVEL%
echo.
echo Exit code %RC%  (0 = nothing found, 1 = vulnerable/exposed, 2 = IOC hit)
pause
exit /b %RC%
