@echo off
setlocal
set "NODE_OPTIONS="
set "NODE_PATH="
if not exist "%~dp0node.exe" (
  echo Missing bundled node.exe. Open Source-Guard.html or run defense.cjs with Node 22.
  exit /b 2
)
"%~dp0node.exe" "%~dp0defense.cjs" %*
exit /b %errorlevel%
