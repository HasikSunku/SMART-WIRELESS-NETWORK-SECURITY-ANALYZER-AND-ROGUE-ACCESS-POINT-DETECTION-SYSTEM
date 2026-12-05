from datetime import datetime,timezone
def _int(x):
 try:return int(float(x))
 except (TypeError,ValueError):return 0
def normalize_packets(rows):
 out=[]
 for r in rows:
  try:t=float(r.get("frame.time_epoch") or 0)
  except (ValueError, TypeError, OverflowError):
    t = 0
  out.append({"timestamp":t,"time":datetime.fromtimestamp(t,timezone.utc).isoformat() if t else "","length":_int(r.get("frame.len")),"src_ip":r.get("ip.src",""),"dst_ip":r.get("ip.dst",""),"ip_proto":r.get("ip.proto",""),"src_port":r.get("tcp.srcport") or r.get("udp.srcport") or "","dst_port":r.get("tcp.dstport") or r.get("udp.dstport") or "","tcp_syn":r.get("tcp.flags.syn")=="1","tcp_ack":r.get("tcp.flags.ack")=="1","dns_query":r.get("dns.qry.name",""),"protocol":r.get("_ws.col.Protocol") or "Other"})
 return [p for p in out if p["src_ip"] or p["dst_ip"] or p["length"]]
