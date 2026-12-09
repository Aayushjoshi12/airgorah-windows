@echo off
title WiFi Cracker
cd /d "%~dp0"

REM ---------- 1. Python installed? ----------
python --version >nul 2>&1
if errorlevel 1 (
  echo Python is not installed on this laptop.
  echo.
  echo Install it free from: https://www.python.org/downloads/
  echo IMPORTANT: during install, tick the box "Add python.exe to PATH".
  echo Then double-click CRACK.bat again.
  echo.
  pause
  exit /b
)

REM ---------- 2. Capture file ----------
REM If you dragged a .pcap file onto CRACK.bat, it is already here.
set "PCAP=%~1"
if "%PCAP%"=="" (
  echo Drag your capture file ^(.pcap^) into this window, then press Enter:
  set /p "PCAP="
)
set "PCAP=%PCAP:"=%"
if not exist "%PCAP%" (
  echo.
  echo Capture file not found: %PCAP%
  pause
  exit /b
)

REM ---------- 3. Wordlist ----------
REM Uses rockyou.txt automatically if it sits next to CRACK.bat.
set "WORDS=%~dp0rockyou.txt"
if not exist "%WORDS%" (
  echo No rockyou.txt next to CRACK.bat.
  echo Drag your wordlist file ^(.txt^) into this window, then press Enter:
  set /p "WORDS="
  set "WORDS=%WORDS:"=%"
)
if not exist "%WORDS%" (
  echo.
  echo Wordlist not found: %WORDS%
  pause
  exit /b
)

REM ---------- 4. Crack ----------
echo.
echo ============================================================
echo  Cracking EVERY network in: %PCAP%
echo  Wordlist: %WORDS%
echo  Mode: wordlist + smart rules, all %NUMBER_OF_PROCESSORS% CPU cores
echo ============================================================
echo.
python "%~dp0wifi_crack.py" "%PCAP%" "%WORDS%" --rules full --jobs %NUMBER_OF_PROCESSORS%
echo.
echo Finished. If a password was found, it is shown above.
pause
