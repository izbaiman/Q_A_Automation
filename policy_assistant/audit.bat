@echo off
rem Runs the playaudit command line. Example: audit.bat --config my_app.json --ask
setlocal
set "HERE=%~dp0"
set "PY=%HERE%.venv\Scripts\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" "%HERE%main.py" %*
exit /b %ERRORLEVEL%
