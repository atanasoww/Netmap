@echo off
chcp 65001 >nul
REM Windows: стартира NetMap с администраторски права (нужни за MAC адреси и разпознаване на ОС).
cd /d "%~dp0"
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
  exit /b
)
where nmap >nul 2>&1
if %errorlevel% neq 0 if not exist "C:\Program Files (x86)\Nmap\nmap.exe" (
  echo Липсва nmap. Инсталирай от https://nmap.org/download.html ^(с Npcap^).
  pause & exit /b 1
)
if not exist .venv\Scripts\python.exe (
  py -3 -m venv .venv || python -m venv .venv
)
.venv\Scripts\python -c "import flask, psutil, zeroconf, waitress" >nul 2>&1
if %errorlevel% neq 0 (
  echo Инсталиране на Python пакетите...
  .venv\Scripts\python -m pip install -q -r requirements.txt
  if errorlevel 1 ( echo Грешка при инсталирането на пакетите. & pause & exit /b 1 )
)
if not exist config.toml copy config.example.toml config.toml >nul
.venv\Scripts\python -m netmap %*
pause
