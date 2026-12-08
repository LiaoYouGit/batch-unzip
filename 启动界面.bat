@echo off
rem Launch the GUI without a console window (drag & drop is not handled here)
cd /d "%~dp0"
where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw "%~dp0run.py" --gui
    exit /b
)
where python >nul 2>nul
if %errorlevel%==0 (
    start "" python "%~dp0run.py" --gui
    exit /b
)
echo Python was not found in PATH. Please install Python 3.9+ and check "Add python.exe to PATH".
pause
