@echo off
chcp 65001 >nul
setlocal
set "NODE_OPTIONS="
set "NODE_PATH="
set "GUARD_NODE=%~dp0dist\Source-Guard\node.exe"
if not exist "%GUARD_NODE%" set "GUARD_NODE=node.exe"
echo [1/2] Updating Semgrep rules, Trivy DB and KEV...
"%GUARD_NODE%" "%~dp0bin\guard.mjs" update
if errorlevel 1 goto fail_update
echo [2/2] Running offline doctor check...
"%GUARD_NODE%" "%~dp0bin\guard.mjs" doctor
if errorlevel 1 goto fail_doctor
echo [OK] Update and offline doctor check passed.
pause
exit /b 0
:fail_update
echo [ERROR] Update did not fully succeed. See details above.
pause
exit /b 2
:fail_doctor
echo [ERROR] Offline doctor check failed. See details above.
pause
exit /b 2
