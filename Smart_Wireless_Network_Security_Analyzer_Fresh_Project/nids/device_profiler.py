from collections import defaultdict
def profile_devices(packets):
 d=defaultdict(lambda:{"packets":0,"bytes":0,"destinations":set(),"protocols":set()})
 for p in packets:
  s=p.get("src_ip")
  if not s:continue
  x=d[s];x["packets"]+=1;x["bytes"]+=p.get("length",0)
  if p.get("dst_ip"):x["destinations"].add(p["dst_ip"])
  if p.get("protocol"):x["protocols"].add(p["protocol"])
 return [{"source_ip":s,"packets":x["packets"],"bytes":x["bytes"],"unique_destinations":len(x["destinations"]),"protocols":", ".join(sorted(x["protocols"]))} for s,x in d.items()]
