@echo off
REM ============================================================
REM  Jump - EXE Builder Script
REM  Packages gui_launcher.py into a standalone Windows EXE
REM ============================================================

echo [Jump Builder] Installing dependencies...
pip install pyinstaller supabase customtkinter Pillow --quiet

echo [Jump Builder] Cleaning up existing processes...
taskkill /F /IM Jump.exe /T 2>nul

echo [Jump Builder] Locating customtkinter...
for /f "delims=" %%i in ('python -c "import customtkinter; import os; print(os.path.dirname(customtkinter.__file__))"') do set CTK_PATH=%%i
echo [Jump Builder] Found at: %CTK_PATH%

echo [Jump Builder] Building EXE...

pyinstaller ^
    --onefile ^
    --windowed ^
    --name "Jump" ^
    --icon "jump_icon.ico" ^
    --distpath "py_dist" ^
    --add-data "%CTK_PATH%;customtkinter" ^
    --add-data ".env;." ^
    --add-data "agent_v4.py;." ^
    --add-data "pol_engine.py;." ^
    --add-data "autonomous_response.py;." ^
    --add-data "TRACE;TRACE" ^
    --add-data "strategic_response_center.py;." ^
    --add-data "cloud_db_manager.py;." ^
    --add-data "scoring_engine.py;." ^
    --add-data "zero_trust_config.json;." ^
    --hidden-import customtkinter ^
    --hidden-import PIL ^
    --hidden-import psutil ^
    --hidden-import fastapi ^
    --hidden-import uvicorn ^
    --hidden-import dotenv ^
    --hidden-import cerebras ^
    --hidden-import groq ^
    --hidden-import supabase ^
    gui_launcher.py

if exist "py_dist\Jump.exe" (
    echo.
    echo [Jump Builder] SUCCESS! EXE created at py_dist\Jump.exe
    echo [Jump Builder] NOTE: Copy your .env file next to Jump.exe before distributing.
) else (
    echo.
    echo [Jump Builder] ERROR: Build failed. Check the output above.
)

pause
