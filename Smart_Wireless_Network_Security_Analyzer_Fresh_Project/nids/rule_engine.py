
from collections import defaultdict


# Detection configuration
PORT_SCAN_THRESHOLD = 15
SYN_THRESHOLD = 40
DNS_THRESHOLD = 40
ICMP_THRESHOLD = 50

DETECTION_WINDOW = 10       # seconds
TRAFFIC_WINDOW = 5          # seconds
TRAFFIC_THRESHOLD = 2_000_000  # bytes per second


def get_peak_window(events, window):
    """
    Find the maximum number of events occurring
    within any sliding time window.
    """
    events = sorted(events)
    left = 0
    peak = 0

    for right in range(len(events)):
        while events[right][0] - events[left][0] > window:
            left += 1

        peak = max(peak, right - left + 1)

    return peak


def detect_intrusions(packets):

    port_events = defaultdict(list)
    syn_events = defaultdict(list)
    dns_events = defaultdict(list)
    icmp_events = defaultdict(list)
    traffic_events = defaultdict(list)

    alerts = []

    # Group packet observations by source
    for packet in packets:

        src = packet.get("src_ip")
        if not src:
            continue

        timestamp = packet.get("timestamp", 0)

        try:
            timestamp = float(timestamp)
        except (TypeError, ValueError):
            continue

        if timestamp <= 0:
            continue

        dst = packet.get("dst_ip", "")
        port = packet.get("dst_port", "")
        length = packet.get("length", 0)

        # Port scan observations
        if port and dst:
            port_events[(src, dst)].append(
                (timestamp, str(port))
            )

        # TCP SYN observations
        if packet.get("tcp_syn") and not packet.get("tcp_ack"):
            syn_events[src].append(timestamp)

        # DNS observations
        if packet.get("dns_query"):
            dns_events[src].append(timestamp)

        # ICMP observations
        if str(packet.get("ip_proto", "")) == "1":
            icmp_events[src].append(timestamp)

        # Traffic volume observations
        traffic_events[src].append(
            (timestamp, max(0, int(length or 0)))
        )

    def add_alert(rule, src, severity, evidence):
        alerts.append({
            "rule_id": rule,
            "source_ip": src,
            "severity": severity,
            "evidence": evidence,
            "note": "Heuristic indicator; investigate and validate."
        })

    # R-001: Port scan indicator
    for (src, dst), events in port_events.items():

        events.sort()
        left = 0
        ports = defaultdict(int)

        for right in range(len(events)):

            timestamp, port = events[right]
            ports[port] += 1

            while timestamp - events[left][0] > DETECTION_WINDOW:
                old_port = events[left][1]
                ports[old_port] -= 1

                if ports[old_port] == 0:
                    del ports[old_port]

                left += 1

            if len(ports) >= PORT_SCAN_THRESHOLD:
                add_alert(
                    "R-001 Port scan indicator",
                    src,
                    "High",
                    f"{len(ports)} unique destination ports "
                    f"contacted on {dst} within {DETECTION_WINDOW} seconds"
                )
                break

    # R-002: SYN burst indicator
    for src, events in syn_events.items():

        peak = get_peak_window(
            [(t, 1) for t in events],
            DETECTION_WINDOW
        )

        if peak >= SYN_THRESHOLD:
            add_alert(
                "R-002 SYN burst indicator",
                src,
                "High",
                f"{peak} SYN packets within {DETECTION_WINDOW} seconds"
            )

    # R-003: DNS request burst
    for src, events in dns_events.items():

        peak = get_peak_window(
            [(t, 1) for t in events],
            DETECTION_WINDOW
        )

        if peak >= DNS_THRESHOLD:
            add_alert(
                "R-003 DNS request burst",
                src,
                "Medium",
                f"{peak} DNS queries within {DETECTION_WINDOW} seconds"
            )

    # R-004: ICMP burst
    for src, events in icmp_events.items():

        peak = get_peak_window(
            [(t, 1) for t in events],
            DETECTION_WINDOW
        )

        if peak >= ICMP_THRESHOLD:
            add_alert(
                "R-004 ICMP burst",
                src,
                "Medium",
                f"{peak} ICMP packets within {DETECTION_WINDOW} seconds"
            )

    # R-005: High traffic volume
    for src, events in traffic_events.items():

        events.sort()
        left = 0
        total_bytes = 0
        triggered = False

        for right in range(len(events)):

            timestamp, packet_size = events[right]
            total_bytes += packet_size

            while timestamp - events[left][0] > TRAFFIC_WINDOW:
                total_bytes -= events[left][1]
                left += 1

            if total_bytes / TRAFFIC_WINDOW >= TRAFFIC_THRESHOLD:
                add_alert(
                    "R-005 High traffic volume",
                    src,
                    "Medium",
                    f"{total_bytes / TRAFFIC_WINDOW:.0f} bytes/sec "
                    f"within a {TRAFFIC_WINDOW}-second window"
                )
                triggered = True
                break

    return alerts
