@echo off
setlocal
cd /d "%~dp0"
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (
  where python >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo Python 3.10 or newer is required.
  pause
  exit /b 1
)
echo === Python tests ===
%PY% -m unittest discover -s tests -v
set PYRESULT=%ERRORLEVEL%
echo.
echo === PowerShell offline tests (synthetic data, no directory contact) ===
powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-PowerShellSyntax.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-BackupSafetyGate.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-OfflineAssessment.ps1
echo.
if %PYRESULT% neq 0 (echo Python tests FAILED) else (echo Python tests passed)
pause
endlocal
