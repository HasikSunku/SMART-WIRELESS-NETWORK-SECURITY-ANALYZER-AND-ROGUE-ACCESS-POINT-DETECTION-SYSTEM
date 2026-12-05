def wireless_summary(networks):
 return {"total":len(networks),"trusted":sum(x.get("status")=="Trusted" for x in networks),"possible_rogue":sum(x.get("status")=="Possible Rogue AP" for x in networks),"unknown":sum(x.get("status")=="Unknown" for x in networks),"open":sum(x.get("security")=="Open" for x in networks)}
