import shutil,subprocess,os
def _exe():
 p=shutil.which("tshark")
 if p:return p
 for p in [r"C:\Program Files\Wireshark\tshark.exe",r"C:\Program Files (x86)\Wireshark\tshark.exe"]:
  if os.path.isfile(p):return p
 raise RuntimeError("TShark not found. Install Wireshark with Npcap and add Wireshark folder to PATH.")
def list_interfaces():
 r=subprocess.run([_exe(),"-D"],capture_output=True,text=True,timeout=15)
 if r.returncode:raise RuntimeError(r.stderr.strip() or "Could not list interfaces")
 return [{"name":a.strip(),"description":b.strip()} for line in r.stdout.splitlines() if ". " in line for a,b in [line.split(". ",1)]]
def capture_packets(interface,duration=15):
 fields=["frame.time_epoch","frame.len","ip.src","ip.dst","ip.proto","tcp.srcport","tcp.dstport","tcp.flags.syn","tcp.flags.ack","udp.srcport","udp.dstport","dns.qry.name","_ws.col.Protocol"]
 cmd=[_exe(),"-l","-n","-i",str(interface),"-a",f"duration:{int(duration)}","-T","fields"]
 for f in fields:cmd+=["-e",f]
 cmd += ["-E","separator=\t","-E","quote=n","-E","occurrence=f"]
 r=subprocess.run(cmd,capture_output=True,text=True,timeout=int(duration)+25)
 if r.returncode:raise RuntimeError(r.stderr.strip() or "Capture failed; check Npcap and permissions.")
 out=[]
 for line in r.stdout.splitlines():
  v=line.split("\t"); v+=[""]*(len(fields)-len(v)); out.append(dict(zip(fields,v)))
 return out
