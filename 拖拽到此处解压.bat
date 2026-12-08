@echo off
rem Drag & drop one or more archives / folders onto this file:
rem the GUI opens with the first dropped path pre-filled as the source.
cd /d "%~dp0"
set "SRC="
:loop
if "%~1"=="" goto run
if not defined SRC set "SRC=%~1"
shift
goto loop
:run
where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw "%~dp0run.py" --gui --source "%SRC%"
    exit /b
)
where python >nul 2>nul
if %errorlevel%==0 (
    start "" python "%~dp0run.py" --gui --source "%SRC%"
    exit /b
)
echo Python was not found in PATH. Please install Python 3.9+ and check "Add python.exe to PATH".
pause
