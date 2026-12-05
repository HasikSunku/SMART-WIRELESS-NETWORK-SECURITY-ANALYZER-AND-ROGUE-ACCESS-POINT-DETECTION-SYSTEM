import json
from pathlib import Path
DB=Path(__file__).with_name("data")/"trusted_networks.json"
def load_trusted():
 DB.parent.mkdir(exist_ok=True)
 try: return json.loads(DB.read_text(encoding="utf-8")) if DB.exists() else []
 except (OSError,json.JSONDecodeError): return []
def add_trusted(network):
 rows=load_trusted(); rec={"ssid":network.get("ssid",""),"bssid":network.get("bssid","").lower(),"security":network.get("security","Unknown")}
 if not any(x.get("ssid","").casefold()==rec["ssid"].casefold() and x.get("bssid","").lower()==rec["bssid"] for x in rows): rows.append(rec)
 DB.parent.mkdir(exist_ok=True); DB.write_text(json.dumps(rows,indent=2),encoding="utf-8")
