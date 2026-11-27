$ErrorActionPreference = 'Stop'
if (-not (Get-Command py -ErrorAction SilentlyContinue)) {
  throw 'Python launcher (py) not found. Install Python 3.10+ from https://www.python.org/downloads/windows/ and enable Add Python to PATH.'
}
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Write-Host ''
Write-Host 'Python dependencies installed.' -ForegroundColor Green
Write-Host 'Install Npcap (https://npcap.com/) if it is not already installed, then run:'
Write-Host '  .\.venv\Scripts\python.exe .\nids_sensor.py --list-interfaces'
