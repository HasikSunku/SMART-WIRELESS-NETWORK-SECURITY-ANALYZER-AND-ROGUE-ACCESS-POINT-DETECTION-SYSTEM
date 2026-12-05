# Smart Wireless Network Security Analyzer and Rogue Access Point Detection System
Fresh Windows-oriented Python/Streamlit implementation.

## Requirements
- Windows 10/11; Python 3.11 or 3.12 recommended.
- Wi-Fi adapter/driver for PyWiFi scanning.
- Wireshark installed with Npcap and TShark.

## Setup (PowerShell, from this folder)
```powershell
py -3.12 -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
tshark --version
tshark -D
streamlit run app.py
```
If TShark is not on PATH, try `& "C:\Program Files\Wireshark\tshark.exe" --version` and add that folder to PATH.

## Modules
- PyWiFi scanning and trusted BSSID comparison
- TShark packet capture, metadata processing and rule-based NIDS
- Device communication profiles
- Optional Isolation Forest anomaly detection
- Streamlit dashboard, CSV export and alert history

## Limitations and safe use
NIDS sees only traffic visible to the selected interface on this computer; it is not network-wide monitoring. Normal Windows capture may not expose raw 802.11 frames. PyWiFi security details are driver-dependent; this version only classifies Open/Secured, not WPA generations. BSSID changes and traffic rules are indicators, not proof of attacks. Thresholds in `nids/rule_engine.py` are starter values and must be validated on benign and controlled lab traffic. Use only networks you own or are authorized to monitor.

## Test plan
1. Launch dashboard and scan nearby APs.
2. Add your own AP as trusted and rescan; verify matching BSSID becomes Trusted.
3. Verify a changed BSSID for a trusted SSID is flagged for review, not asserted malicious.
4. Capture 15-30 seconds of ordinary browsing traffic in NIDS Monitor.
5. Review packet/protocol counts and device profiles.
6. Validate rule triggers only in an isolated, authorized lab; record detections and false positives.
7. Do not claim accuracy until measured from repeatable tests.
