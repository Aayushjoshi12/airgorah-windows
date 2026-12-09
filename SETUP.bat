@echo off
title Airgorah - one-click setup
cd /d "%~dp0"
echo ============================================================
echo  Airgorah one-click setup
echo  (scanning + cracking need NOTHING extra; this installs the
echo   free software bits used for capture and NetCut)
echo ============================================================
echo.

REM ---------- 1. Python ----------
python --version >nul 2>&1
if errorlevel 1 (
  echo [1/3] Python is NOT installed.
  echo       Opening the download page... install it, tick
  echo       "Add python.exe to PATH", then run SETUP.bat again.
  start https://www.python.org/downloads/
  pause
  exit /b
)
echo [1/3] Python OK.

REM ---------- 2. scapy (for capture / NetCut) ----------
python -c "import scapy" >nul 2>&1
if errorlevel 1 (
  echo [2/3] Installing scapy...
  python -m pip install --quiet scapy
  python -c "import scapy" >nul 2>&1
  if errorlevel 1 (
    echo       scapy install failed - check your internet and retry.
    pause
    exit /b
  )
)
echo [2/3] scapy OK.

REM ---------- 3. Npcap (free driver for capture / NetCut) ----------
if exist "%SystemRoot%\System32\Npcap\wpcap.dll" goto npcap_ok
if exist "%SystemRoot%\System32\wpcap.dll" goto npcap_ok
echo [3/3] Npcap is NOT installed - opening its download page.
echo       Install it with default options. It is free software,
echo       not hardware. Scanning and cracking work without it;
echo       it is only for recording captures and NetCut.
start https://npcap.com/#download
goto done
:npcap_ok
echo [3/3] Npcap OK.

:done
echo.
echo ============================================================
echo  Setup finished.
echo   - Double-click run.bat    = open the app (shows all nearby
echo                               networks, pick one to work on)
echo   - Double-click CRACK.bat  = crack a capture file, one click
echo ============================================================
echo.
set /p "GO=Press Enter to open the app now, or close this window: "
python airgorah.py
