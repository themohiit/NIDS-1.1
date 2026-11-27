# NIDS Lab — Windows Live Sensor (separate add-on)

This folder is designed to be copied into the root of the existing NIDS Lab project. It does not modify the backend, frontend, trained model, scaler, PCA, or dashboard.

## Important compatibility note

The backend model requires the exact 70 CICIDS2017 feature columns. This sensor implements a live, stateful CICIDS-style flow exporter for common TCP/UDP traffic. Some CICFlowMeter-specific fields (notably active/idle segmentation, initial TCP windows, and certain header/segment counters) are approximations based on packets visible to the monitored Windows host. **Do not interpret live predictions as benchmark-equivalent until you validate exported rows against CICFlowMeter on the same PCAPs.** Feature names and order are exact; matching names alone does not guarantee identical feature semantics. No retraining or model artifact changes are made.

## Requirements

- Windows 10/11, Python 3.10+
- Wireshark/Npcap installed (Npcap is the packet capture driver)
- Admin privileges for packet capture
- Laptop 2 must be authorized for monitoring
- Network access to your hosted NIDS API

## Install

Open PowerShell as Administrator in this folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install_windows.ps1
```

List capture interfaces:

```powershell
.\.venv\Scripts\python.exe .\nids_sensor.py --list-interfaces
```

Add the monitored device in **Connected Devices** and copy its one-time sensor key. Edit `config.json`: set `api_url`, `sensor_key`, and optionally `interface`. Keep the API URL as your backend base URL (no trailing slash). The sensor reports its hostname, operating system, local IPv4 addresses, and available interface names with each heartbeat.

Start capture:

```powershell
.\run_sensor.bat
```

Or select an interface explicitly:

```powershell
.\.venv\Scripts\python.exe .\nids_sensor.py --interface "Wi-Fi"
```

## How it works

Npcap/Scapy captures packets on Laptop 2. The script groups TCP/UDP packets into bidirectional 5-tuples, waits for flow idle/close/timeout, computes the model's 70 input columns, and sends batches to the existing endpoints:

- `POST /api/sensors/heartbeat`
- `POST /api/sensors/flows`

Authentication uses `X-Sensor-Key`, matching the existing backend. Flows are not sent until they are finalized. A long-lived flow can therefore take time to appear on the dashboard.

## Safe validation

First verify packet capture with traffic between your own two laptops. Use modest test traffic only. Do not run high-volume DoS/DDoS traffic. Save a PCAP and compare a sample of sensor-produced features with CICFlowMeter before relying on model classifications.

## Troubleshooting

- `No interfaces found`: reinstall Npcap and reboot.
- `Access denied` / capture permission error: run PowerShell as Administrator.
- API 401/403: use a valid sensor key registered in the existing backend.
- No flows: confirm the interface and that traffic is reaching Laptop 2; ordinary Wi-Fi client mode does not expose unrelated clients' unicast traffic.
- Backend rejects schema: confirm this add-on is pointed at the matching NIDS Lab backend version.
