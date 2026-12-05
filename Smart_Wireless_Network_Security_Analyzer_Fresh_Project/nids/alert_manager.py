import json
from pathlib import Path
from datetime import datetime,timezone
DB=Path(__file__).resolve().parents[1]/"data"/"nids_alert_history.json"
def load_alert_history():
 try:return json.loads(DB.read_text(encoding="utf-8")) if DB.exists() else []
 except (OSError,json.JSONDecodeError):return []
def save_alerts(alerts):
 DB.parent.mkdir(exist_ok=True); old=load_alert_history(); now=datetime.now(timezone.utc).isoformat()
 old.extend([{**a,"recorded_at":now} for a in alerts]);DB.write_text(json.dumps(old[-500:],indent=2),encoding="utf-8")
