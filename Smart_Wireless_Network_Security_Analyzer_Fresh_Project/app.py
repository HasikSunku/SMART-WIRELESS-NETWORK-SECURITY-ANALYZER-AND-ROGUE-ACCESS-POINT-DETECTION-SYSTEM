import streamlit as st
import pandas as pd
from datetime import datetime

from wifi_scanner import scan_wifi
from detector import classify_networks
from trusted_manager import load_trusted, add_trusted
from nids.packet_capture import list_interfaces, capture_packets
from nids.packet_processor import normalize_packets
from nids.feature_extractor import summarize_traffic
from nids.rule_engine import detect_intrusions
from nids.device_profiler import profile_devices
from nids.alert_manager import save_alerts, load_alert_history
from nids.ml_detector import detect_anomalies


# ----------------------------- Page setup ------------------------------------
st.set_page_config(
    page_title="Wireless Security | Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ------------------------------- Styling ------------------------------------
st.markdown(
    """
    <style>
      @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap');

      html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
      .stApp { background: #0b1220; color: #e5edf8; }
      [data-testid="stHeader"] { background: rgba(11,18,32,0.92); }
      [data-testid="stSidebar"] {
        background: #101a2b;
        border-right: 1px solid #23334b;
      }
      [data-testid="stSidebar"] * { color: #dce7f5; }
      .block-container { padding-top: 1.6rem; padding-bottom: 2.5rem; max-width: 1500px; }
      h1, h2, h3 { font-family: 'Space Grotesk', sans-serif !important; color: #f4f8ff; }
      h1 { letter-spacing: -0.7px; }
      p, label, .stCaption { color: #aabbd0; }
      [data-testid="stMetric"] {
        background: linear-gradient(145deg, #15243a, #111d30);
        border: 1px solid #263b58;
        padding: 17px 18px;
        border-radius: 14px;
      }
      [data-testid="stMetricLabel"] { color: #9fb2ca !important; }
      [data-testid="stMetricValue"] { color: #f4f8ff !important; font-family: 'Space Grotesk', sans-serif; }
      div[data-testid="stDataFrame"] {
        border: 1px solid #263b58;
        border-radius: 12px;
        overflow: hidden;
      }
      div.stButton > button, div.stDownloadButton > button {
        border-radius: 9px;
        border: 1px solid #315b89;
        background: #173b61;
        color: #f4f8ff;
        font-weight: 600;
        min-height: 2.6rem;
      }
      div.stButton > button:hover, div.stDownloadButton > button:hover {
        border-color: #58a6ff; color: white; background: #20517f;
      }
      div[data-baseweb="select"] > div, div[data-baseweb="input"] > div {
        background: #142238; border-color: #30445f; border-radius: 9px;
      }
      [data-testid="stAlert"] { border-radius: 10px; }
      .hero {
        padding: 24px 26px; border-radius: 18px; margin-bottom: 18px;
        background: linear-gradient(115deg, #142b45 0%, #13243a 55%, #182c43 100%);
        border: 1px solid #2c4968;
      }
      .hero-kicker { color: #66c7ff; font-size: 0.78rem; font-weight: 700; letter-spacing: 1.8px; text-transform: uppercase; }
      .hero-title { font-family: 'Space Grotesk',sans-serif; color: #f4f8ff; font-size: 1.9rem; font-weight: 700; margin: 5px 0 4px; }
      .hero-sub { color: #afc2d8; font-size: 0.96rem; }
      .section-note {
        color: #9eb1c8; font-size: 0.88rem; padding: 10px 13px;
        border-left: 3px solid #3c91d8; background: #111e30; border-radius: 4px 9px 9px 4px;
      }
      .status-pill {
        display:inline-block; padding:4px 9px; border-radius:20px;
        background:#183c35; color:#72e0b3; font-size:0.76rem; font-weight:700;
      }
      hr { border-color: #253750 !important; }
    </style>
    """,
    unsafe_allow_html=True,
)

# ----------------------------- Session state --------------------------------
defaults = {
    "wireless": [],
    "packets": [],
    "alerts": [],
    "features": {},
    "capture": "",
    "last_scan": "",
}
for key, value in defaults.items():
    st.session_state.setdefault(key, value)

# -------------------------------- Sidebar ------------------------------------
with st.sidebar:
    st.markdown("## 🛡️ SecureView")
    st.caption("WIRELESS SECURITY COMMAND CENTER")
    st.divider()
    page = st.radio(
        "NAVIGATION",
        [
            "Overview",
            "Wi-Fi Monitoring",
            "Rogue AP Detection",
            "NIDS Monitoring",
            "Device Profiles",
            "Alert History",
        ],
        label_visibility="visible",
    )
    st.divider()
    st.markdown("**SYSTEM STATUS**")
    st.markdown('<span class="status-pill">● Application ready</span>', unsafe_allow_html=True)
    st.caption("TShark capture is available when Wireshark and Npcap are installed.")
    st.divider()
    st.caption("Smart Wireless Network Security Analyzer")
    st.caption("Use only on networks you own or are authorized to monitor.")

# -------------------------------- Header -------------------------------------
st.markdown(
    """
    <div class="hero">
      <div class="hero-kicker">Security operations dashboard</div>
      <div class="hero-title">Smart Wireless Network Security Analyzer</div>
      <div class="hero-sub">Wireless visibility · Rogue access point indicators · Host-based network intrusion monitoring</div>
    </div>
    """,
    unsafe_allow_html=True,
)

wireless = st.session_state.wireless
packets = st.session_state.packets
alerts = st.session_state.alerts
unverified_bssids = sum(
             x.get("status") == "Unverified BSSID"
             for x in wireless       
)
unknown_aps = sum(x.get("status") == "Unknown" for x in wireless)
high_alerts = sum(x.get("severity") == "High" for x in alerts)
medium_alerts = sum(x.get("severity") == "Medium" for x in alerts)

# -------------------------------- Overview -----------------------------------
if page == "Overview":
    st.subheader("Security overview")
    st.caption("A live summary of the latest wireless scan and packet-capture session.")
    m = st.columns(5)
    m[0].metric("Access points", len(wireless))
    m[1].metric("Unverified BSSIDs", unverified_bssids)
    m[2].metric("Unknown networks", unknown_aps)
    m[3].metric("Packets captured", len(packets))
    m[4].metric("NIDS alerts", len(alerts))

    left, right = st.columns([1.35, 1])
    with left:
        st.markdown("### Wireless network status")
        if wireless:
            status_counts = pd.Series([x.get("status", "Unknown") for x in wireless]).value_counts()
            st.bar_chart(status_counts, color="#4da3e8")
        else:
            st.info("No Wi-Fi scan data yet. Open **Wi-Fi Monitoring** and run a scan.")
    with right:
        st.markdown("### Alert severity")
        if alerts:
            severity_counts = pd.Series([x.get("severity", "Unspecified") for x in alerts]).value_counts()
            st.bar_chart(severity_counts, color="#e39b55")
        else:
            st.info("No NIDS alerts in the latest capture.")

    st.markdown("### Latest activity")
    a, b = st.columns(2)
    with a:
        st.markdown("**Wireless scan**")
        st.write(st.session_state.last_scan or "No scan performed in this session.")
    with b:
        st.markdown("**Packet capture**")
        st.write(st.session_state.capture or "No packet capture performed in this session.")
    st.markdown(
        '<div class="section-note">Detection output is heuristic. A changed BSSID or traffic alert is an indicator for investigation, not proof of malicious activity.</div>',
        unsafe_allow_html=True,
    )

# ----------------------------- Wi-Fi Monitoring ------------------------------
elif page == "Wi-Fi Monitoring":
    st.subheader("Wi-Fi monitoring")
    st.write("Discover nearby access points and review their advertised wireless properties.")
    if st.button("🔄  Scan nearby Wi-Fi", type="primary"):
        try:
            with st.spinner("Scanning nearby access points..."):
                st.session_state.wireless = classify_networks(scan_wifi(), load_trusted())
                st.session_state.last_scan = datetime.now().strftime("%d %b %Y, %I:%M:%S %p")
            st.success(f"Scan completed — {len(st.session_state.wireless)} access point(s) found.")
            st.rerun()
        except Exception as exc:
            st.error(f"Wi-Fi scan failed: {exc}")

    if wireless:
        df = pd.DataFrame(wireless)
        st.columns(4)[0].metric("Detected", len(df))
        st.columns(4)[1].metric("Trusted", sum(df.get("status", pd.Series(dtype=str)) == "Trusted"))
        st.columns(4)[2].metric("Unverified BSSIDs", unverified_bssids)
        st.columns(4)[3].metric("Open networks", sum(df.get("security", pd.Series(dtype=str)) == "Open"))
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.download_button("⬇ Export Wi-Fi scan (CSV)", df.to_csv(index=False), "wireless_scan.csv", mime="text/csv")
    else:
        st.info("No scan results yet. Select **Scan nearby Wi-Fi** to begin.")

# ----------------------------- Rogue AP Detection ----------------------------
elif page == "Rogue AP Detection":
    st.subheader("Rogue access point assessment")
    st.markdown(
        '<div class="section-note">A trusted SSID appearing with a different BSSID is flagged for verification. This alone does not prove that an access point is malicious.</div>',
        unsafe_allow_html=True,
    )
    if wireless:
        df = pd.DataFrame(wireless)
        suspicious = [x for x in wireless if x.get("status") != "Trusted"]
        st.columns(3)[0].metric("Trusted APs", sum(x.get("status") == "Trusted" for x in wireless))
        st.columns(3)[1].metric("Unverified BSSIDs", unverified_bssids)
        st.columns(3)[2].metric("Unknown APs", unknown_aps)
        st.markdown("### Access point assessment")
        st.dataframe(df, use_container_width=True, hide_index=True)
        if suspicious:
            st.markdown("### Trust management")
            choice = st.selectbox(
                "Select an access point to add to trusted records",
                suspicious,
                format_func=lambda x: f'{x.get("ssid", "(hidden)")} — {x.get("bssid", "")}',
            )
            if st.button("Add selected AP to trusted records"):
                add_trusted(choice)
                st.success("Access point saved to trusted records. Run another scan to refresh its classification.")
        else:
            st.success("All currently detected access points match trusted records.")
    else:
        st.info("Run a Wi-Fi scan first to populate rogue AP assessment.")

    trusted = load_trusted()
    st.markdown("### Stored trusted access points")
    if trusted: 
         trusted_df = pd.DataFrame(trusted)
         st.dataframe(
              trusted_df,
              use_container_width=True,
              hide_index=True
         )
    else :
        st.caption("No trusted access points saved yet.")

# ------------------------------- NIDS Monitoring -----------------------------
elif page == "NIDS Monitoring":
    st.subheader("Host-based NIDS monitoring")
    st.caption("Capture and analyze packet metadata visible to this computer's selected network interface.")
    try:
        interfaces = list_interfaces()
    except Exception as exc:
        interfaces = []
        st.error(f"Could not list TShark interfaces: {exc}")

    if interfaces:
        iface = st.selectbox(
            "Capture interface",
            interfaces,
            format_func=lambda x: f'{x["name"]} — {x["description"]}',
        )
        duration = st.slider("Capture duration", 5, 60, 15, help="Capture duration in seconds.")
        if st.button("▶  Capture and analyze", type="primary"):
            try:
                with st.spinner(f"Capturing for {duration} seconds..."):
                    captured = normalize_packets(capture_packets(iface["name"], duration))
                    detected = detect_intrusions(captured)
                    st.session_state.packets = captured
                    st.session_state.alerts = detected
                    st.session_state.features = summarize_traffic(captured)
                    st.session_state.capture = f'{len(captured)} packets captured · {datetime.now():%d %b %Y, %I:%M:%S %p}'
                    save_alerts(detected)
                st.success("Capture and analysis completed.")
                st.rerun()
            except Exception as exc:
                st.error(f"Capture failed: {exc}")
    else:
        st.warning("TShark interfaces are unavailable. Verify Wireshark, Npcap, and `tshark -D`.")

    if st.session_state.features:
        f = st.session_state.features
        k = st.columns(4)
        k[0].metric("Packets", f.get("packet_count", 0))
        k[1].metric("Unique source IPs", f.get("unique_sources", 0))
        k[2].metric("Protocols", f.get("protocol_count", 0))
        k[3].metric("Total bytes", f"{f.get('total_bytes', 0):,}")

        p1, p2 = st.columns([1.2, 1])
        with p1:
            st.markdown("### Protocol distribution")
            if f.get("protocols"):
                proto_df = pd.DataFrame(
                    list(f["protocols"].items()), columns=["Protocol", "Packets"]
                ).set_index("Protocol")
                st.bar_chart(proto_df, color="#4da3e8")
            else:
                st.info("No protocol data in this capture.")
        with p2:
            st.markdown("### Alert summary")
            st.metric("High severity", high_alerts)
            st.metric("Medium severity", medium_alerts)

    if packets:
        st.markdown("### Detection alerts")
        if alerts:
            st.dataframe(pd.DataFrame(alerts), use_container_width=True, hide_index=True)
        else:
            st.success("No configured rule thresholds were triggered in this capture.")
        st.markdown("### Captured packet metadata")
        packet_df = pd.DataFrame(packets)
        st.dataframe(packet_df.head(250), use_container_width=True, hide_index=True)
        c1, c2 = st.columns(2)
        c1.download_button("⬇ Export packet metadata", packet_df.to_csv(index=False), "packet_metadata.csv", mime="text/csv")
        if alerts:
            c2.download_button("⬇ Export NIDS alerts", pd.DataFrame(alerts).to_csv(index=False), "nids_alerts.csv", mime="text/csv")
        if st.button("Run optional ML anomaly check"):
            try:
                ml_results = detect_anomalies(packets)
                st.markdown("### ML anomaly results")
                if ml_results:
                     st.dataframe(
                           pd.DataFrame(ml_results),
                           use_container_width=True,
                           hide_index=True
                     )
                else :
                      st.info("No anomalies detected by the ML model.")

            except Exception as exc:
                st.error(f"ML anomaly check failed: {exc}")
    else:
        st.info("No packet capture is available yet. Select an interface and start a capture.")

# ------------------------------- Device Profiles -----------------------------
elif page == "Device Profiles":
    st.subheader("Observed device profiles")
    st.caption("Profiles are derived from source IP addresses present in the captured packet metadata.")
    profiles = profile_devices(packets)
    if profiles:
        profile_df = pd.DataFrame(profiles).sort_values("packets", ascending=False)
        st.columns(3)[0].metric("Observed source IPs", len(profile_df))
        st.columns(3)[1].metric("Packets", len(packets))
        st.columns(3)[2].metric("Unique destinations", int(profile_df["unique_destinations"].sum()))
        st.dataframe(profile_df, use_container_width=True, hide_index=True)
        st.download_button("⬇ Export device profiles", profile_df.to_csv(index=False), "device_profiles.csv", mime="text/csv")
    else:
        st.info("Capture traffic to build device profiles.")

# -------------------------------- Alert History ------------------------------
elif page == "Alert History":
    st.subheader("Alert history")
    history = load_alert_history()
    if history:
        hist_df = pd.DataFrame(history)
        st.columns(3)[0].metric("Recorded alerts", len(hist_df))
        if "severity" in hist_df.columns:
            st.columns(3)[1].metric("High severity", int((hist_df["severity"] == "High").sum()))
            st.columns(3)[2].metric("Medium severity", int((hist_df["severity"] == "Medium").sum()))
        st.dataframe(hist_df, use_container_width=True, hide_index=True)
        st.download_button("⬇ Export alert history", hist_df.to_csv(index=False), "alert_history.csv", mime="text/csv")
    else:
        st.info("No stored alert history is available yet.")

st.divider()
st.caption("Smart Wireless Network Security Analyzer · Local-interface monitoring · Heuristic detection")
