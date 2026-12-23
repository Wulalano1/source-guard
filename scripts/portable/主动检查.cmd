@echo off
setlocal
set "NODE_OPTIONS="
set "NODE_PATH="
if not exist "%~dp0node.exe" (
  echo Extract the complete Source Guard Windows package before running this file.
  pause
  exit /b 2
)
if not exist "%~dp0active.local.json" if exist "%~dp0active.example.json" copy /-Y "%~dp0active.example.json" "%~dp0active.local.json" >nul
echo Source Guard - Checking local projects...
if /I "%~1"=="--no-open" goto silent
"%~dp0node.exe" "%~dp0defense.cjs" --active --open
set "SG_CODE=%ERRORLEVEL%"
if %SG_CODE% GEQ 3 pause
exit /b %SG_CODE%
:silent
"%~dp0node.exe" "%~dp0defense.cjs" --active
exit /b %ERRORLEVEL%
