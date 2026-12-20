@echo off
rem Runs Check-IIS-Dec2026.ps1 elevated. Reports go to the "reports" folder next to this file.
rem Extra arguments are passed through, e.g.:  Run-IIS-Check.cmd -Days 45 -SkipLogs
setlocal
net session >nul 2>&1
if errorlevel 1 (
  echo Requesting administrator rights...
  if "%~1"=="" (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  ) else (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
  )
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Check-IIS-Dec2026.ps1" -OutDir "%~dp0reports" %*
set RC=%ERRORLEVEL%
echo.
echo Exit code %RC%  (0 = nothing found, 1 = vulnerable/exposed, 2 = possible compromise)
pause
exit /b %RC%
