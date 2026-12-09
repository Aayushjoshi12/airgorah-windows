@echo off
REM Airgorah for Windows — double-click launcher
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
    echo Python 3.10+ is not installed or not on PATH.
    echo Get it from https://www.python.org/downloads/ and tick
    echo "Add python.exe to PATH" during install.
    pause
    exit /b 1
)
python airgorah.py
if errorlevel 1 pause
