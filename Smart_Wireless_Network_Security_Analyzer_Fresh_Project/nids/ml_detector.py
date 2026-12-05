
from collections import defaultdict
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


def detect_anomalies(packets):

    if len(packets) < 20:
        return [{
            "status": "Insufficient data",
            "detail": "Capture at least 20 packets."
        }]

    # Group packets by source IP only once
    devices = defaultdict(list)

    for packet in packets:
        ip = packet.get("src_ip")

        if ip:
            devices[ip].append(packet)

    if len(devices) < 5:
        return [{
            "status": "Insufficient devices",
            "detail": "Need at least five source IPs."
        }]

    ips = []
    features = []

    # Feature extraction
    for ip, subset in devices.items():

        packet_count = len(subset)

        total_bytes = sum(
            max(0, int(p.get("length") or 0))
            for p in subset
        )

        average_size = total_bytes / packet_count

        unique_destinations = len({
            p.get("dst_ip")
            for p in subset
            if p.get("dst_ip")
        })

        features.append([
            packet_count,
            average_size,
            unique_destinations
        ])

        ips.append(ip)

    # Feature scaling
    scaler = StandardScaler()
    scaled_features = scaler.fit_transform(features)

    # Isolation Forest model
    model = IsolationForest(
        n_estimators=150,
        contamination="auto",
        random_state=42
    )

    labels = model.fit_predict(scaled_features)
    scores = model.decision_function(scaled_features)

    results = []

    for ip, feature, label, score in zip(
        ips, features, labels, scores
    ):

        results.append({
            "source_ip": ip,
            "result": (
                "Anomalous pattern"
                if label == -1
                else "Normal pattern"
            ),
            "score": round(float(score), 4),
            "packet_count": feature[0],
            "average_packet_size": round(feature[1], 2),
            "unique_destinations": feature[2]
        })

    return sorted(
        results,
        key=lambda x: x["score"]
    )
