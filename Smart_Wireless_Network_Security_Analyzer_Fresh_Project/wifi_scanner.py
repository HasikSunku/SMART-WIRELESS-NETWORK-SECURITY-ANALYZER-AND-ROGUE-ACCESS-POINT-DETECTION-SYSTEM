import platform,time
def scan_wifi():
 if platform.system()!="Windows": raise RuntimeError("Initial PyWiFi scanner is configured for Windows.")
 try: import pywifi
 except ImportError as e: raise RuntimeError("Install PyWiFi: pip install pywifi comtypes") from e
 interfaces=pywifi.PyWiFi().interfaces()
 if not interfaces: raise RuntimeError("No wireless interface found.")
 iface=interfaces[0]; iface.scan(); time.sleep(4); results=iface.scan_results()
 rows=[]; seen=set()
 for n in results:
  ssid=(n.ssid or "").strip(); bssid=(n.bssid or "").lower()
  if not ssid or not bssid or (ssid.casefold(),bssid) in seen: continue
  seen.add((ssid.casefold(),bssid)); freq=getattr(n,"freq",None); ch=None
  if freq:
   f=int(freq); ch=(f-2407)//5 if 2412<=f<=2472 else (14 if f==2484 else ((f-5000)//5 if 5000<=f<=5900 else None))
  rows.append({"ssid":ssid,"bssid":bssid,"rssi":getattr(n,"signal",None),"frequency_mhz":freq,"channel":ch,"security":"Secured" if getattr(n,"akm",[]) else "Open"})
 return rows
