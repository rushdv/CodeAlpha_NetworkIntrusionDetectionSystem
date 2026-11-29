#!/usr/bin/env python3
"""
Real-Time SOC Security Monitoring Dashboard
Part of CodeAlpha Network Intrusion Detection System (Task 4)

Visualizes detected network intrusions, attack trends, protocol distribution,
and automated firewall mitigation logs using Streamlit and Plotly.
"""

import os
import sys
import json
from datetime import datetime
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

# Path definitions
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIVE_LOG_PATH = os.path.join(BASE_DIR, "logs", "eve.json")
SAMPLE_LOG_PATH = os.path.join(BASE_DIR, "logs", "sample_eve.json")
AUDIT_LOG_PATH = os.path.join(BASE_DIR, "logs", "blocked_ips.log")

# Set Page Config
st.set_page_config(
    page_title="CodeAlpha NIDS SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom Styling (Dark Cyber SOC Aesthetic)
st.markdown("""
<style>
    .main {
        background-color: #0b0f19;
    }
    .metric-box {
        background: linear-gradient(135deg, #161f30 0%, #1e293b 100%);
        border: 1px solid #334155;
        border-radius: 10px;
        padding: 18px;
        box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.4);
    }
    .badge-critical {
        background-color: #ef4444;
        color: white;
        padding: 4px 8px;
        border-radius: 4px;
        font-weight: bold;
    }
    .badge-medium {
        background-color: #f59e0b;
        color: white;
        padding: 4px 8px;
        border-radius: 4px;
        font-weight: bold;
    }
    .badge-low {
        background-color: #3b82f6;
        color: white;
        padding: 4px 8px;
        border-radius: 4px;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)


def load_threat_data(source_path: str) -> pd.DataFrame:
    """Parses Suricata EVE-JSON log into a structured Pandas DataFrame."""
    if not os.path.exists(source_path):
        return pd.DataFrame()

    records = []
    try:
        with open(source_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    if data.get("event_type") == "alert":
                        alert_meta = data.get("alert", {})
                        records.append({
                            "timestamp": data.get("timestamp"),
                            "src_ip": data.get("src_ip", "Unknown"),
                            "src_port": data.get("src_port", 0),
                            "dest_ip": data.get("dest_ip", "Unknown"),
                            "dest_port": data.get("dest_port", 0),
                            "proto": data.get("proto", "UNKNOWN"),
                            "signature": alert_meta.get("signature", "Generic Alert"),
                            "sid": alert_meta.get("signature_id", 0),
                            "category": alert_meta.get("category", "General Security Alert"),
                            "severity": alert_meta.get("severity", 3)
                        })
                except json.JSONDecodeError:
                    continue
    except Exception as e:
        st.error(f"Error reading log file: {e}")
        return pd.DataFrame()

    df = pd.DataFrame(records)
    if not df.empty and "timestamp" in df.columns:
        df["parsed_time"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df.sort_values(by="parsed_time", ascending=False, inplace=True)
    return df


def load_blocked_ips() -> pd.DataFrame:
    """Reads blocked IP addresses from the audit log."""
    if not os.path.exists(AUDIT_LOG_PATH):
        return pd.DataFrame()

    blocked = []
    try:
        with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split(" | ")
                entry = {}
                for part in parts:
                    if "=" in part:
                        k, v = part.split("=", 1)
                        entry[k.lower()] = v
                if entry.get("action") == "BLOCK":
                    blocked.append(entry)
    except Exception:
        pass
    return pd.DataFrame(blocked)


def render_sidebar():
    """Renders dashboard sidebar controls."""
    st.sidebar.image("https://img.icons8.com/color/96/shield.png", width=70)
    st.sidebar.title("NIDS Control Center")
    st.sidebar.caption("CodeAlpha Cybersecurity Internship — Task 4")
    st.sidebar.markdown("---")

    log_mode = st.sidebar.radio(
        "Log Data Source:",
        ["Live Detection Log (logs/eve.json)", "Sample Test Dataset (logs/sample_eve.json)"],
        index=0 if os.path.exists(LIVE_LOG_PATH) else 1
    )

    selected_path = LIVE_LOG_PATH if "Live" in log_mode else SAMPLE_LOG_PATH

    st.sidebar.markdown("---")
    st.sidebar.subheader("Threat Simulation")
    st.sidebar.info("Run threat simulator to generate live attack telemetry.")

    if st.sidebar.button("🚀 Trigger Attack Simulation"):
        try:
            import subprocess
            sim_script = os.path.join(BASE_DIR, "simulator", "attack_simulation.py")
            subprocess.run([sys.executable, sim_script, "--attack", "all"], check=True)
            st.sidebar.success("Attack simulated! Refreshing data...")
            st.rerun()
        except Exception as e:
            st.sidebar.error(f"Failed to trigger simulation: {e}")

    if st.sidebar.button("🔄 Refresh Telemetry"):
        st.rerun()

    st.sidebar.markdown("---")
    st.sidebar.markdown("""
    **Architecture Components:**
    - **NIDS Engine:** Suricata 7.x
    - **Detection Rules:** Custom Ruleset (`local.rules`)
    - **Prevention (IPS):** Python `auto_responder.py`
    - **Visualization:** Streamlit + Plotly
    """)

    return selected_path


def main():
    selected_log_path = render_sidebar()

    # Title & Status Banner
    col_t1, col_t2 = st.columns([3, 1])
    with col_t1:
        st.title("🛡️ SOC Threat Detection & Monitoring Center")
        st.caption(f"Actively parsing data from: `{os.path.relpath(selected_log_path, BASE_DIR)}`")
    with col_t2:
        st.markdown("<br>", unsafe_allow_html=True)
        st.success("🟢 NIDS SENSORS ACTIVE")

    df_alerts = load_threat_data(selected_log_path)
    df_blocked = load_blocked_ips()

    # Top Metric Cards
    m1, m2, m3, m4 = st.columns(4)

    total_alerts = len(df_alerts) if not df_alerts.empty else 0
    critical_alerts = len(df_alerts[df_alerts["severity"] == 1]) if not df_alerts.empty else 0
    unique_attackers = df_alerts["src_ip"].nunique() if not df_alerts.empty else 0
    active_bans = len(df_blocked) if not df_blocked.empty else 0

    with m1:
        st.metric("Total Alerts Triggered", f"{total_alerts:,}", delta=None)
    with m2:
        st.metric("Critical Threats (Severity 1)", f"{critical_alerts:,}", delta=None if critical_alerts == 0 else f"{critical_alerts} High", delta_color="inverse")
    with m3:
        st.metric("Distinct Attacker IPs", f"{unique_attackers:,}")
    with m4:
        st.metric("Firewall Mitigations (Banned)", f"{active_bans:,}", delta=f"{active_bans} Dropped", delta_color="normal")

    st.markdown("---")

    if df_alerts.empty:
        st.warning("⚠️ No alert records found in the selected log file. Run the Attack Simulator in the sidebar to generate telemetry.")
        return

    # Visualizations Row 1: Severity Distribution & Top Signatures
    v1_col, v2_col = st.columns([1, 1])

    with v1_col:
        st.subheader("📊 Threat Severity Distribution")
        sev_map = {1: "Critical (High)", 2: "Medium (Suspicious)", 3: "Low (Notice)"}
        df_alerts["sev_label"] = df_alerts["severity"].map(sev_map)
        sev_counts = df_alerts["sev_label"].value_counts().reset_index()
        sev_counts.columns = ["Severity", "Count"]

        color_map = {
            "Critical (High)": "#ef4444",
            "Medium (Suspicious)": "#f59e0b",
            "Low (Notice)": "#3b82f6"
        }

        fig_sev = px.pie(
            sev_counts,
            names="Severity",
            values="Count",
            hole=0.45,
            color="Severity",
            color_discrete_map=color_map
        )
        fig_sev.update_layout(margin=dict(t=10, b=10, l=10, r=10), height=320)
        st.plotly_chart(fig_sev, use_container_width=True)

    with v2_col:
        st.subheader("🎯 Top Detected Attack Signatures")
        sig_counts = df_alerts["signature"].value_counts().head(7).reset_index()
        sig_counts.columns = ["Signature", "Frequency"]
        fig_sig = px.bar(
            sig_counts,
            x="Frequency",
            y="Signature",
            orientation="h",
            color="Frequency",
            color_continuous_scale="Reds"
        )
        fig_sig.update_layout(yaxis=dict(autorange="reversed"), margin=dict(t=10, b=10, l=10, r=10), height=320)
        st.plotly_chart(fig_sig, use_container_width=True)

    # Visualizations Row 2: Top Attacker IPs & Protocol Breakdown
    v3_col, v4_col = st.columns([1, 1])

    with v3_col:
        st.subheader("🚨 Top Malicious Source IPs")
        ip_counts = df_alerts["src_ip"].value_counts().head(6).reset_index()
        ip_counts.columns = ["Source IP", "Alerts"]
        fig_ip = px.bar(
            ip_counts,
            x="Source IP",
            y="Alerts",
            color="Alerts",
            color_continuous_scale="Turbo"
        )
        fig_ip.update_layout(margin=dict(t=10, b=10, l=10, r=10), height=300)
        st.plotly_chart(fig_ip, use_container_width=True)

    with v4_col:
        st.subheader("🌐 Protocol Classification")
        proto_counts = df_alerts["proto"].value_counts().reset_index()
        proto_counts.columns = ["Protocol", "Events"]
        fig_proto = px.pie(
            proto_counts,
            names="Protocol",
            values="Events",
            color_discrete_sequence=px.colors.qualitative.Pastel
        )
        fig_proto.update_layout(margin=dict(t=10, b=10, l=10, r=10), height=300)
        st.plotly_chart(fig_proto, use_container_width=True)

    # Live Alerts Explorer Table
    st.markdown("---")
    st.subheader("📋 Real-Time Intrusion Alert Log")

    # Filters
    f1, f2, f3 = st.columns([1, 1, 2])
    with f1:
        severity_filter = st.multiselect(
            "Filter Severity:",
            options=[1, 2, 3],
            default=[1, 2, 3],
            format_func=lambda x: sev_map.get(x, str(x))
        )
    with f2:
        all_protos = list(df_alerts["proto"].unique())
        proto_filter = st.multiselect("Filter Protocol:", options=all_protos, default=all_protos)
    with f3:
        search_query = st.text_input("🔍 Search by IP or Signature keyword:")

    filtered_df = df_alerts[
        (df_alerts["severity"].isin(severity_filter)) &
        (df_alerts["proto"].isin(proto_filter))
    ]

    if search_query:
        mask = (
            filtered_df["src_ip"].str.contains(search_query, case=False, na=False) |
            filtered_df["signature"].str.contains(search_query, case=False, na=False) |
            filtered_df["dest_ip"].str.contains(search_query, case=False, na=False)
        )
        filtered_df = filtered_df[mask]

    display_cols = ["timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "severity", "signature", "category"]
    st.dataframe(filtered_df[display_cols], use_container_width=True, height=350)

    # Firewall Mitigation Audit Section
    st.markdown("---")
    st.subheader("🚫 Active Firewall Mitigation Log (`iptables` / Response Engine)")
    if not df_blocked.empty:
        st.dataframe(df_blocked, use_container_width=True)
    else:
        st.info("No active firewall blocks recorded yet. Run `python3 response_engine/auto_responder.py --batch` to trigger automated response actions.")


if __name__ == "__main__":
    main()
