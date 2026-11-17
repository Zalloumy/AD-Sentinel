@echo off
setlocal
title AD-Sentinel demo
cd /d "%~dp0"
rem Prefer the Python launcher (py), fall back to python on PATH.
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (
  where python >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo Python 3.10 or newer is required. Install it from https://www.python.org/downloads/
  echo and tick "Add python.exe to PATH" during setup.
  pause
  exit /b 1
)
echo Starting AD-Sentinel with synthetic demo data...
echo A browser window will open. Keep this window open during the demo.
echo.
%PY% run_app.py --demo --reset %*
if errorlevel 1 pause
endlocal
