#!/usr/bin/env python3
"""
Enterprise SOC Telemetry & Intrusion Monitoring Dashboard
Part of CodeAlpha Network Intrusion Detection System (Task 4)

Features:
- Real-time EVE-JSON alert stream processing
- MITRE ATT&CK Framework taxonomy alignment
- Deep Packet Forensics (Hex/ASCII payload disassembly & Shannon entropy)
- Active Stateful Jail & Quarantine countdown monitoring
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
sys.path.insert(0, BASE_DIR)

from forensics.packet_inspector import enrich_alert_with_forensics

LIVE_LOG_PATH = os.path.join(BASE_DIR, "logs", "eve.json")
SAMPLE_LOG_PATH = os.path.join(BASE_DIR, "logs", "sample_eve.json")
AUDIT_LOG_PATH = os.path.join(BASE_DIR, "logs", "blocked_ips.log")
JAIL_STATE_PATH = os.path.join(BASE_DIR, "logs", "jail_state.json")

# Application Configuration
st.set_page_config(
    page_title="NIDS SOC Telemetry Monitor",
    layout="wide",
    initial_sidebar_state="expanded"
)


def parse_eve_logs(log_path: str) -> pd.DataFrame:
    """Parses Suricata EVE-JSON events and enriches with forensics metadata."""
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
                        enriched = enrich_alert_with_forensics(event)
                        alert_data = enriched.get("alert", {})
                        forensics = enriched.get("forensics", {})

                        records.append({
                            "timestamp": enriched.get("timestamp"),
                            "src_ip": enriched.get("src_ip", "N/A"),
                            "src_port": enriched.get("src_port", 0),
                            "dest_ip": enriched.get("dest_ip", "N/A"),
                            "dest_port": enriched.get("dest_port", 0),
                            "proto": enriched.get("proto", "UNKNOWN").upper(),
                            "signature": alert_data.get("signature", "Unspecified Signature"),
                            "sid": alert_data.get("signature_id", 0),
                            "category": alert_data.get("category", "Uncategorized"),
                            "severity": alert_data.get("severity", 3),
                            "mitre_technique": f"{forensics.get('mitre_technique_id')}: {forensics.get('mitre_technique')}",
                            "mitre_tactic": forensics.get("mitre_tactic", "N/A"),
                            "entropy": forensics.get("shannon_entropy", 0.0),
                            "payload_bytes": forensics.get("payload_length_bytes", 0),
                            "hex_dump": forensics.get("hex_dump", "")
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


def parse_jail_state() -> pd.DataFrame:
    """Extracts live stateful jail and quarantine records."""
    if os.path.exists(JAIL_STATE_PATH):
        try:
            with open(JAIL_STATE_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                rows = []
                for r in data:
                    if r.get("active", False):
                        rem = r.get("remaining_seconds", 0)
                        rem_str = "Permanent" if rem == -1 else f"{rem}s"
                        rows.append({
                            "Target Host / Subnet": r.get("target"),
                            "Strikes": r.get("strikes"),
                            "Quarantine Tier": r.get("tier"),
                            "Remaining TTL": rem_str,
                            "Enforced At": r.get("banned_at"),
                            "Reason": r.get("reason"),
                            "Is Subnet": "Yes (/24 Range)" if r.get("is_subnet") else "No (Single IP)"
                        })
                return pd.DataFrame(rows)
        except Exception:
            pass

    # Fallback to blocked_ips.log audit file if state JSON is not present
    if os.path.exists(AUDIT_LOG_PATH):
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
                    if "BLOCK" in data.get("action", ""):
                        entries.append({
                            "Target Host / Subnet": data.get("target", data.get("ip", "N/A")),
                            "Strikes": data.get("strikes", "1"),
                            "Quarantine Tier": f"Tier {data.get('tier', '1')}",
                            "Remaining TTL": f"{data.get('ttl', '300')}s",
                            "Enforced At": data.get("timestamp", "N/A"),
                            "Reason": data.get("reason", "N/A"),
                            "Is Subnet": "Yes (/24)" if "SUBNET" in data.get("action", "") else "No"
                        })
        except Exception:
            pass
        return pd.DataFrame(entries)

    return pd.DataFrame()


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
    - **Taxonomy:** MITRE ATT&CK v14
    - **IPS Subsystem:** Stateful Progressive Jail
    - **Forensics:** Shannon Entropy & Hex Dumper
    - **Log Format:** EVE-JSON (RFC-8259)
    """)

    return active_path


def main():
    active_log_path = render_sidebar()

    # Header section
    st.title("Network Intrusion Detection System")
    st.caption(f"SOC Telemetry & Mitigation Console | Active Feed: `{os.path.relpath(active_log_path, BASE_DIR)}`")

    # Ingest Data
    df_events = parse_eve_logs(active_log_path)
    df_jail = parse_jail_state()

    # Metric KPI Row
    total_events = len(df_events) if not df_events.empty else 0
    critical_events = len(df_events[df_events["severity"] == 1]) if not df_events.empty else 0
    unique_sources = df_events["src_ip"].nunique() if not df_events.empty else 0
    active_bans = len(df_jail) if not df_jail.empty else 0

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
            st.metric("Active Jail Mitigations", f"{active_bans:,}", delta=f"{active_bans} Quarantined" if active_bans > 0 else None)

    st.markdown("---")

    if df_events.empty:
        st.info("No alert events recorded in the current log stream. Trigger simulation from the sidebar to populate live telemetry.")
        return

    # Visualization Row 1: Severity & MITRE ATT&CK Breakdown
    chart_col1, chart_col2 = st.columns([1, 1])

    with chart_col1:
        st.subheader("Severity Classification")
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
        st.subheader("MITRE ATT&CK Tactics Alignment")
        mitre_counts = df_events["mitre_tactic"].value_counts().reset_index()
        mitre_counts.columns = ["Tactic", "Count"]

        fig_mitre = px.bar(
            mitre_counts,
            x="Count",
            y="Tactic",
            orientation="h",
            color="Count",
            color_continuous_scale=["#1e3a8a", "#3b82f6", "#ef4444"]
        )
        fig_mitre.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            yaxis=dict(autorange="reversed", title=""),
            xaxis=dict(title="Detections"),
            coloraxis_showscale=False,
            margin=dict(t=10, b=10, l=10, r=10),
            height=280
        )
        st.plotly_chart(fig_mitre, use_container_width=True)

    # Visualization Row 2: Top Attacker IPs & Protocol Traffic
    chart_col3, chart_col4 = st.columns([1, 1])

    with chart_col3:
        st.subheader("Top Malicious Source IP Addresses")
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
        st.subheader("Protocol Traffic Distribution")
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
    st.subheader("Security Event Log")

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
        search_term = st.text_input("Search (IP, Port, or Signature Keyword):", placeholder="e.g. 192.168, SSH, SQL, T1190")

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
            filtered_events["mitre_technique"].str.contains(search_term, case=False, na=False)
        )
        filtered_events = filtered_events[query_mask]

    cols_order = [
        "timestamp", "src_ip", "src_port", "dest_ip", "dest_port",
        "proto", "severity", "signature", "mitre_technique", "entropy"
    ]
    st.dataframe(
        filtered_events[cols_order],
        use_container_width=True,
        hide_index=True,
        height=300
    )

    # Deep Packet Forensics Inspection Section
    st.markdown("---")
    st.subheader("Deep Packet Forensics Inspector (Hex / ASCII Disassembly)")

    if not filtered_events.empty:
        event_options = [
            f"[{row['timestamp']}] {row['src_ip']} -> {row['signature'][:40]} (SID: {row['sid']})"
            for _, row in filtered_events.iterrows()
        ]
        selected_event_idx = st.selectbox("Select Security Event for Packet Payload Disassembly:", range(len(event_options)), format_func=lambda x: event_options[x])

        selected_record = filtered_events.iloc[selected_event_idx]

        f_col1, f_col2, f_col3 = st.columns(3)
        with f_col1:
            st.write(f"**MITRE Technique:** `{selected_record['mitre_technique']}`")
        with f_col2:
            st.write(f"**Payload Size:** `{selected_record['payload_bytes']} bytes`")
        with f_col3:
            st.write(f"**Shannon Entropy:** `{selected_record['entropy']} bits/byte`")

        st.code(selected_record["hex_dump"], language="text")

    # Stateful Jail & Quarantine Table
    st.markdown("---")
    st.subheader("Active Stateful Jail & Quarantine Table (Fail2ban IPS Engine)")

    if not df_jail.empty:
        st.dataframe(
            df_jail,
            use_container_width=True,
            hide_index=True,
            height=200
        )
    else:
        st.info("No active firewall quarantines enforced. Run `python3 response_engine/auto_responder.py --batch` to trigger stateful mitigation.")


if __name__ == "__main__":
    main()
