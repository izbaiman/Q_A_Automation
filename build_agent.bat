@echo off
rem Packages qa_agent.py as a single agent_dist\qa_agent.exe so testers do not need Python.
rem Re-run this whenever qa_agent.py changes: the server only ships an .exe that is not
rem older than qa_agent.py (otherwise testers get the Python version instead).
cd /d "%~dp0"

set PY=python
where python >nul 2>nul || set PY=py -3

%PY% -m pip install --quiet --disable-pip-version-check pyinstaller
if errorlevel 1 goto :fail

%PY% -m PyInstaller --onefile --console --clean --noconfirm --name qa_agent ^
    --distpath "%~dp0agent_dist" ^
    --workpath "%TEMP%\qa_agent_build" --specpath "%TEMP%\qa_agent_build" ^
    "%~dp0qa_agent.py"
if errorlevel 1 goto :fail

echo.
echo Built "%~dp0agent_dist\qa_agent.exe".
echo "Download my QA Agent" in the dashboard now includes it - no server restart needed.
exit /b 0

:fail
echo.
echo Build failed - see the messages above.
exit /b 1
