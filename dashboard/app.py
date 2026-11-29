#!/usr/bin/env python3
"""
Enterprise SOC Telemetry & Intrusion Monitoring Dashboard
Part of CodeAlpha Network Intrusion Detection System (Task 4)

Provides real-time event analytics, attack vector distribution, threat intelligence,
and automated firewall mitigation auditing.
"""

import os
import sys
import json
import subprocess
from datetime import datetime
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

# File path resolutions
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIVE_LOG_PATH = os.path.join(BASE_DIR, "logs", "eve.json")
SAMPLE_LOG_PATH = os.path.join(BASE_DIR, "logs", "sample_eve.json")
AUDIT_LOG_PATH = os.path.join(BASE_DIR, "logs", "blocked_ips.log")

# Application Configuration
st.set_page_config(
    page_title="NIDS SOC Telemetry Monitor",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Enterprise Dashboard Typography and Component Styling
st.markdown("""
<style>
    /* Clean enterprise typography and container adjustments */
    header[data-testid="stHeader"] {
        background-color: transparent;
    }
    .status-badge {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 4px 10px;
        border-radius: 4px;
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.05em;
        text-transform: uppercase;
        background-color: rgba(34, 197, 94, 0.1);
        color: #4ade80;
        border: 1px solid rgba(34, 197, 94, 0.25);
    }
    .status-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background-color: #22c55e;
        box-shadow: 0 0 6px #22c55e;
    }
    .subtle-header {
        color: #94a3b8;
        font-size: 0.85rem;
        font-weight: 500;
        letter-spacing: 0.05em;
        text-transform: uppercase;
        margin-bottom: 0.5rem;
    }
</style>
""", unsafe_allow_html=True)


def parse_eve_logs(log_path: str) -> pd.DataFrame:
    """Parses Suricata EVE-JSON events into a normalized Pandas DataFrame."""
    if not os.path.exists(log_path):
        return pd.DataFrame()

    records = []
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    if event.get("event_type") == "alert":
                        alert_data = event.get("alert", {})
                        records.append({
                            "timestamp": event.get("timestamp"),
                            "src_ip": event.get("src_ip", "N/A"),
                            "src_port": event.get("src_port", 0),
                            "dest_ip": event.get("dest_ip", "N/A"),
                            "dest_port": event.get("dest_port", 0),
                            "proto": event.get("proto", "UNKNOWN").upper(),
                            "signature": alert_data.get("signature", "Unspecified Signature"),
                            "sid": alert_data.get("signature_id", 0),
                            "category": alert_data.get("category", "Uncategorized"),
                            "severity": alert_data.get("severity", 3)
                        })
                except json.JSONDecodeError:
                    continue
    except Exception as err:
        st.error(f"Error accessing telemetry file: {err}")
        return pd.DataFrame()

    df = pd.DataFrame(records)
    if not df.empty and "timestamp" in df.columns:
        df["parsed_time"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df.sort_values(by="parsed_time", ascending=False, inplace=True)
    return df


def parse_audit_records() -> pd.DataFrame:
    """Extracts mitigation audit records from blocked_ips.log."""
    if not os.path.exists(AUDIT_LOG_PATH):
        return pd.DataFrame()

    entries = []
    try:
        with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split(" | ")
                data = {}
                for part in parts:
                    if "=" in part:
                        k, v = part.split("=", 1)
                        data[k.lower()] = v
                if data.get("action") == "BLOCK":
                    entries.append({
                        "Timestamp": data.get("timestamp", "N/A"),
                        "Target Host IP": data.get("ip", "N/A"),
                        "Severity": data.get("severity", "N/A"),
                        "Trigger Reason": data.get("reason", "N/A"),
                        "Firewall Action": "DROPPED",
                        "Simulation Mode": data.get("dry_run", "False")
                    })
    except Exception:
        pass
    return pd.DataFrame(entries)


def render_sidebar():
    """Renders functional configuration and simulation controls in sidebar."""
    st.sidebar.markdown("### Telemetry Source")

    dataset_options = ["Live Log (logs/eve.json)", "Baseline Dataset (logs/sample_eve.json)"]
    default_idx = 0 if os.path.exists(LIVE_LOG_PATH) else 1

    selected_mode = st.sidebar.selectbox(
        "Select Active Data Feed:",
        dataset_options,
        index=default_idx,
        label_visibility="collapsed"
    )

    active_path = LIVE_LOG_PATH if "Live Log" in selected_mode else SAMPLE_LOG_PATH

    st.sidebar.markdown("---")
    st.sidebar.markdown("### Threat Simulator")
    st.sidebar.caption("Dispatch synthetic attack probes to evaluate rules and mitigation response.")

    sim_col1, sim_col2 = st.sidebar.columns(2)
    with sim_col1:
        if st.button("Run Simulation", type="primary", use_container_width=True):
            sim_script = os.path.join(BASE_DIR, "simulator", "attack_simulation.py")
            try:
                subprocess.run([sys.executable, sim_script, "--attack", "all"], check=True)
                st.sidebar.success("Probes dispatched.")
                st.rerun()
            except Exception as e:
                st.sidebar.error(f"Simulator error: {e}")

    with sim_col2:
        if st.button("Refresh Feed", use_container_width=True):
            st.rerun()

    st.sidebar.markdown("---")
    st.sidebar.markdown("### Pipeline Metadata")
    st.sidebar.markdown("""
    - **Engine:** Suricata 7.x
    - **Rule Standard:** Snort / Suricata
    - **IPS Subsystem:** Python iptables daemon
    - **Log Format:** EVE-JSON (RFC-8259)
    """)

    return active_path


def main():
    active_log_path = render_sidebar()

    # Header section
    head_col, status_col = st.columns([4, 1], vertical_alignment="bottom")
    with head_col:
        st.title("Network Intrusion Detection System")
        st.caption(f"SOC Telemetry & Mitigation Console | Active Feed: `{os.path.relpath(active_log_path, BASE_DIR)}`")
    with status_col:
        st.markdown(
            '<div style="text-align: right; margin-bottom: 8px;">'
            '<span class="status-badge"><span class="status-dot"></span> SENSORS ONLINE</span>'
            '</div>',
            unsafe_allow_html=True
        )

    # Ingest Data
    df_events = parse_eve_logs(active_log_path)
    df_mitigations = parse_audit_records()

    # Metric KPI Row
    total_events = len(df_events) if not df_events.empty else 0
    critical_events = len(df_events[df_events["severity"] == 1]) if not df_events.empty else 0
    unique_sources = df_events["src_ip"].nunique() if not df_events.empty else 0
    active_bans = len(df_mitigations) if not df_mitigations.empty else 0

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        with st.container(border=True):
            st.metric("Total Events Logged", f"{total_events:,}")
    with c2:
        with st.container(border=True):
            st.metric("Critical Threats (Severity 1)", f"{critical_events:,}", delta=f"{critical_events} High Priority" if critical_events > 0 else None, delta_color="inverse")
    with c3:
        with st.container(border=True):
            st.metric("Distinct Attacker Hosts", f"{unique_sources:,}")
    with c4:
        with st.container(border=True):
            st.metric("Active Firewall Mitigations", f"{active_bans:,}", delta=f"{active_bans} Enforced" if active_bans > 0 else None)

    st.markdown("---")

    if df_events.empty:
        st.info("No alert events recorded in the current log stream. Trigger simulation from the sidebar to populate live telemetry.")
        return

    # Visualization Row 1
    chart_col1, chart_col2 = st.columns([1, 1])

    with chart_col1:
        st.markdown('<div class="subtle-header">Severity Classification</div>', unsafe_allow_html=True)
        sev_labels = {1: "Severity 1 (Critical)", 2: "Severity 2 (Medium)", 3: "Severity 3 (Low)"}
        df_events["severity_name"] = df_events["severity"].map(sev_labels)
        sev_counts = df_events["severity_name"].value_counts().reset_index()
        sev_counts.columns = ["Level", "Count"]

        color_palette = {
            "Severity 1 (Critical)": "#ef4444",
            "Severity 2 (Medium)": "#f59e0b",
            "Severity 3 (Low)": "#3b82f6"
        }

        fig_sev = px.pie(
            sev_counts,
            names="Level",
            values="Count",
            hole=0.55,
            color="Level",
            color_discrete_map=color_palette
        )
        fig_sev.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            margin=dict(t=20, b=20, l=20, r=20),
            height=280,
            showlegend=True,
            legend=dict(orientation="h", yanchor="bottom", y=-0.2, xanchor="center", x=0.5)
        )
        st.plotly_chart(fig_sev, use_container_width=True)

    with chart_col2:
        st.markdown('<div class="subtle-header">Top Detected Attack Signatures</div>', unsafe_allow_html=True)
        sig_counts = df_events["signature"].value_counts().head(6).reset_index()
        sig_counts.columns = ["Signature", "Occurrences"]

        fig_sig = px.bar(
            sig_counts,
            x="Occurrences",
            y="Signature",
            orientation="h",
            color="Occurrences",
            color_continuous_scale=["#1e3a8a", "#3b82f6", "#ef4444"]
        )
        fig_sig.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            yaxis=dict(autorange="reversed", title=""),
            xaxis=dict(title="Event Count"),
            coloraxis_showscale=False,
            margin=dict(t=10, b=10, l=10, r=10),
            height=280
        )
        st.plotly_chart(fig_sig, use_container_width=True)

    # Visualization Row 2
    chart_col3, chart_col4 = st.columns([1, 1])

    with chart_col3:
        st.markdown('<div class="subtle-header">Top Malicious Source IP Addresses</div>', unsafe_allow_html=True)
        ip_summary = df_events["src_ip"].value_counts().head(5).reset_index()
        ip_summary.columns = ["IP Address", "Volume"]

        fig_ip = px.bar(
            ip_summary,
            x="IP Address",
            y="Volume",
            color="Volume",
            color_continuous_scale="Reds"
        )
        fig_ip.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            xaxis=dict(title="Source IP"),
            yaxis=dict(title="Alert Count"),
            coloraxis_showscale=False,
            margin=dict(t=10, b=10, l=10, r=10),
            height=260
        )
        st.plotly_chart(fig_ip, use_container_width=True)

    with chart_col4:
        st.markdown('<div class="subtle-header">Protocol Traffic Distribution</div>', unsafe_allow_html=True)
        proto_summary = df_events["proto"].value_counts().reset_index()
        proto_summary.columns = ["Protocol", "Events"]

        fig_proto = px.bar(
            proto_summary,
            x="Events",
            y="Protocol",
            orientation="h",
            color="Protocol",
            color_discrete_sequence=["#38bdf8", "#818cf8", "#c084fc"]
        )
        fig_proto.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            yaxis=dict(autorange="reversed", title=""),
            xaxis=dict(title="Events"),
            showlegend=False,
            margin=dict(t=10, b=10, l=10, r=10),
            height=260
        )
        st.plotly_chart(fig_proto, use_container_width=True)

    # Live Event Investigation Table
    st.markdown("---")
    st.markdown('<div class="subtle-header">Security Event Log</div>', unsafe_allow_html=True)

    filter_c1, filter_c2, filter_c3 = st.columns([1, 1, 2])
    with filter_c1:
        sev_selection = st.multiselect(
            "Filter by Severity:",
            options=[1, 2, 3],
            default=[1, 2, 3],
            format_func=lambda x: {1: "Severity 1 (Critical)", 2: "Severity 2 (Medium)", 3: "Severity 3 (Low)"}.get(x, str(x))
        )
    with filter_c2:
        available_protos = list(df_events["proto"].unique())
        proto_selection = st.multiselect(
            "Filter by Protocol:",
            options=available_protos,
            default=available_protos
        )
    with filter_c3:
        search_term = st.text_input("Search (IP, Port, or Signature Keyword):", placeholder="e.g. 192.168, SSH, SQL")

    # Apply filters
    filtered_events = df_events[
        (df_events["severity"].isin(sev_selection)) &
        (df_events["proto"].isin(proto_selection))
    ]

    if search_term:
        query_mask = (
            filtered_events["src_ip"].str.contains(search_term, case=False, na=False) |
            filtered_events["signature"].str.contains(search_term, case=False, na=False) |
            filtered_events["dest_ip"].str.contains(search_term, case=False, na=False) |
            filtered_events["category"].str.contains(search_term, case=False, na=False)
        )
        filtered_events = filtered_events[query_mask]

    cols_order = ["timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "severity", "signature", "category"]
    st.dataframe(
        filtered_events[cols_order],
        use_container_width=True,
        hide_index=True,
        height=320
    )

    # Firewall Mitigation Audit Section
    st.markdown("---")
    st.markdown('<div class="subtle-header">Automated Firewall Mitigations (iptables / IPS Subsystem)</div>', unsafe_allow_html=True)

    if not df_mitigations.empty:
        st.dataframe(
            df_mitigations,
            use_container_width=True,
            hide_index=True,
            height=220
        )
    else:
        st.info("No active firewall blocks recorded in the audit log. The AutoResponder daemon will populate this table upon threat mitigation.")


if __name__ == "__main__":
    main()
