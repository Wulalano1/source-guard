@echo off
setlocal
set "NODE_OPTIONS="
set "NODE_PATH="
set "GUARD_NODE=%~dp0dist\Source-Guard\node.exe"
if not exist "%GUARD_NODE%" set "GUARD_NODE=node.exe"
if not exist "%~dp0active.local.json" copy /-Y "%~dp0active.example.json" "%~dp0active.local.json" >nul
if /I "%~1"=="--no-open" goto silent
"%GUARD_NODE%" "%~dp0bin\guard.mjs" defense --active --open
set "SG_CODE=%ERRORLEVEL%"
if %SG_CODE% GEQ 3 pause
exit /b %SG_CODE%
:silent
"%GUARD_NODE%" "%~dp0bin\guard.mjs" defense --active
exit /b %ERRORLEVEL%
