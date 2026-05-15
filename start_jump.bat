@echo off
TITLE Jump Launcher
setlocal enabledelayedexpansion

:: Check if bundled python works for GUI
if exist "python\python.exe" (
    "python\python.exe" -c "import tkinter; import customtkinter" >nul 2>&1
    if !errorlevel! equ 0 (
        set "PYTHON_EXE=python\pythonw.exe"
        goto :launch
    )
)

:: Fallback to system python
python -c "import customtkinter" >nul 2>&1
if %errorlevel% equ 0 (
    set "PYTHON_EXE=pythonw"
    goto :launch
)

echo [ERROR] No suitable Python environment found.
echo Please ensure 'customtkinter' is installed.
echo Run: pip install -r requirements.txt
pause
exit

:launch
:: Start the Unified Enterprise Control Center
start "" "%PYTHON_EXE%" gui_launcher.py
exit
