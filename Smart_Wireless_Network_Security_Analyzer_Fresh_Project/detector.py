
def classify_networks(networks, trusted_records):

    trusted = {
        (
            x.get("ssid", "").strip().casefold(),
            x.get("bssid", "").strip().lower()
        )
        for x in trusted_records
    }

    trusted_ssids = {
        ssid for ssid, bssid in trusted
    }

    results = []

    for row in networks:

        x = dict(row)

        ssid = x.get("ssid", x.get("SSID", "")).strip()
        bssid = x.get("bssid", x.get("BSSID", "")).strip().lower()

        key = (ssid.casefold(), bssid)

        if key in trusted:
            x.update(
                status="Trusted",
                threat="None",
                risk="Low"
            )

        elif key[0] in trusted_ssids:
            x.update(
                status="Unverified BSSID",
                threat="Trusted SSID with a different BSSID",
                risk="Review"
            )

        else:
            x.update(
                status="Unknown",
                threat="Not in trusted records",
                risk="Review"
            )

        security = x.get("security", x.get("Security", ""))

        if str(security).casefold() == "open":
            x["risk"] = "Elevated"
            x["threat"] += "; Open network"

        results.append(x)

    return results
