@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Run install_windows.ps1 first.
  pause
  exit /b 1
)
.venv\Scripts\python.exe nids_sensor.py
pause
