from collections import Counter
def summarize_traffic(packets):
 c=Counter(p.get("protocol","Other") for p in packets)
 return {"packet_count":len(packets),"unique_sources":len({p["src_ip"] for p in packets if p["src_ip"]}),"protocol_count":len(c),"total_bytes":sum(p.get("length",0) for p in packets),"protocols":dict(c)}
