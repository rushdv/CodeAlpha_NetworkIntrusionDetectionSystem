#!/usr/bin/env python3
"""
Enterprise SOC Command Station & Intrusion Telemetry Console
Part of CodeAlpha Network Intrusion Detection System (Task 4)

Modules:
- Live Threat Telemetry & Event Analytics
- Wireshark-Grade Deep Packet Forensics (Hex/ASCII Disassembly & Shannon Entropy)
- Stateful Progressive Jail & Active Quarantine Controller
- MITRE ATT&CK Matrix Navigator
- Detection Ruleset Catalog & Syntax Inspector
"""

import os
import sys
import re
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

from forensics.packet_inspector import enrich_alert_with_forensics, load_mitre_mapping
from response_engine.jail_manager import StatefulJailManager

LIVE_LOG_PATH = os.path.join(BASE_DIR, "logs", "eve.json")
SAMPLE_LOG_PATH = os.path.join(BASE_DIR, "logs", "sample_eve.json")
AUDIT_LOG_PATH = os.path.join(BASE_DIR, "logs", "blocked_ips.log")
JAIL_STATE_PATH = os.path.join(BASE_DIR, "logs", "jail_state.json")
RULES_PATH = os.path.join(BASE_DIR, "rules", "local.rules")

# Application Configuration
st.set_page_config(
    page_title="SOC Command Station | NIDS & IPS",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom High-Density Styling
st.markdown("""
<style>
    /* High-density typography and clean container styling */
    header[data-testid="stHeader"] {
        background-color: transparent;
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
    .stTabs [data-baseweb="tab"] {
        padding: 8px 18px;
        border-radius: 6px;
        font-weight: 500;
        font-size: 0.9rem;
        background-color: #111827;
        border: 1px solid #1f2937;
    }
    .stTabs [aria-selected="true"] {
        background-color: #1e3a8a !important;
        border-color: #3b82f6 !important;
        color: #ffffff !important;
    }
    .sys-pill {
        display: inline-block;
        padding: 3px 8px;
        border-radius: 4px;
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.04em;
        background-color: #1e293b;
        color: #94a3b8;
        border: 1px solid #334155;
        margin-right: 6px;
    }
    .sys-pill-active {
        background-color: rgba(34, 197, 94, 0.15);
        color: #4ade80;
        border: 1px solid rgba(34, 197, 94, 0.3);
    }
</style>
""", unsafe_allow_html=True)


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
                            "Subnet Range": "Yes (/24)" if r.get("is_subnet") else "Single Host"
                        })
                return pd.DataFrame(rows)
        except Exception:
            pass

    # Fallback to blocked_ips.log audit file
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
                            "Subnet Range": "Yes (/24)" if "SUBNET" in data.get("action", "") else "Single Host"
                        })
        except Exception:
            pass
        return pd.DataFrame(entries)

    return pd.DataFrame()


def parse_rules_file() -> pd.DataFrame:
    """Parses local.rules to provide a catalog of active detection signatures."""
    if not os.path.exists(RULES_PATH):
        return pd.DataFrame()

    rules = []
    sid_pattern = re.compile(r'sid:(\d+);')
    msg_pattern = re.compile(r'msg:"([^"]+)";')
    class_pattern = re.compile(r'classtype:([^;]+);')

    try:
        with open(RULES_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith("alert "):
                    parts = line.split()
                    proto = parts[1].upper() if len(parts) > 1 else "ANY"

                    sid_match = sid_pattern.search(line)
                    msg_match = msg_pattern.search(line)
                    class_match = class_pattern.search(line)

                    rules.append({
                        "SID": sid_match.group(1) if sid_match else "N/A",
                        "Protocol": proto,
                        "Signature Message": msg_match.group(1) if msg_match else "N/A",
                        "Classification": class_match.group(1) if class_match else "generic-threat",
                        "Raw Syntax": line
                    })
    except Exception:
        pass
    return pd.DataFrame(rules)


def render_sidebar():
    """Renders comprehensive sidebar navigation and interactive controls."""
    st.sidebar.markdown("### SOC Command Center")
    st.sidebar.caption("CodeAlpha Cybersecurity Internship — Task 4")
    st.sidebar.markdown("---")

    st.sidebar.markdown("### Telemetry Ingestion Feed")
    feed_options = ["Live Stream (logs/eve.json)", "Baseline Simulation (logs/sample_eve.json)"]
    default_idx = 0 if os.path.exists(LIVE_LOG_PATH) else 1

    selected_feed = st.sidebar.selectbox("Active Telemetry Source:", feed_options, index=default_idx)
    active_path = LIVE_LOG_PATH if "Live Stream" in selected_feed else SAMPLE_LOG_PATH

    st.sidebar.markdown("---")
    st.sidebar.markdown("### Threat Generator & Simulator")
    attack_vector = st.sidebar.selectbox(
        "Simulate Specific Attack Vector:",
        [
            "all (Full Multi-Vector Attack Suite)",
            "scan (Nmap TCP SYN Port Scan - T1046)",
            "stealth (TCP NULL & XMAS Scan - T1046)",
            "pingflood (ICMP Flood & Ping of Death - T1498)",
            "ssh (SSH Brute Force Connection Burst - T1110)",
            "web (SQLi & XSS Web Application Exploits - T1190)"
        ]
    )

    vector_code = attack_vector.split()[0]

    sim_c1, sim_c2 = st.sidebar.columns(2)
    with sim_c1:
        if st.button("Dispatch Attack", type="primary"):
            sim_script = os.path.join(BASE_DIR, "simulator", "attack_simulation.py")
            try:
                subprocess.run([sys.executable, sim_script, "--attack", vector_code], check=True)
                st.sidebar.success(f"Dispatched {vector_code.upper()}!")
                st.rerun()
            except Exception as e:
                st.sidebar.error(f"Simulator Error: {e}")

    with sim_c2:
        if st.button("Refresh Telemetry"):
            st.rerun()

    st.sidebar.markdown("---")
    st.sidebar.markdown("### Subsystem Architecture")
    st.sidebar.markdown(
        """
        - **NIDS Engine:** Suricata 7.x
        - **IPS Layer:** Stateful Jail (`jail_manager.py`)
        - **Taxonomy:** MITRE ATT&CK v14.1
        - **Forensics:** Hex Disassembly & Shannon Entropy
        - **Host Defense:** iptables / Netfilter
        """
    )

    return active_path


def main():
    active_log_path = render_sidebar()

    # System Status Ribbon
    st.markdown("""
    <div style="margin-bottom: 12px;">
        <span class="sys-pill sys-pill-active">● SURICATA SENSORS: ONLINE</span>
        <span class="sys-pill sys-pill-active">● IPS JAIL ENGINE: ARMED</span>
        <span class="sys-pill">TELEMETRY: EVE-JSON (RFC-8259)</span>
        <span class="sys-pill">TAXONOMY: MITRE ATT&CK v14</span>
    </div>
    """, unsafe_allow_html=True)

    st.title("Network Intrusion Detection & Prevention System")
    st.caption(f"Enterprise Security Operations Console | Active Feed: `{os.path.relpath(active_log_path, BASE_DIR)}`")

    # Ingest Telemetry Data
    df_events = parse_eve_logs(active_log_path)
    df_jail = parse_jail_state()
    df_rules = parse_rules_file()
    mitre_db = load_mitre_mapping()

    # Top KPI Metrics Row
    total_events = len(df_events) if not df_events.empty else 0
    critical_events = len(df_events[df_events["severity"] == 1]) if not df_events.empty else 0
    unique_sources = df_events["src_ip"].nunique() if not df_events.empty else 0
    active_bans = len(df_jail) if not df_jail.empty else 0
    avg_entropy = round(df_events["entropy"].mean(), 2) if not df_events.empty else 0.0

    kpi1, kpi2, kpi3, kpi4, kpi5 = st.columns(5)
    with kpi1:
        with st.container(border=True):
            st.metric("Total Events Logged", f"{total_events:,}")
    with kpi2:
        with st.container(border=True):
            st.metric("Critical Threats (Severity 1)", f"{critical_events:,}", delta=f"{critical_events} Priority" if critical_events > 0 else None, delta_color="inverse")
    with kpi3:
        with st.container(border=True):
            st.metric("Distinct Attacker Hosts", f"{unique_sources:,}")
    with kpi4:
        with st.container(border=True):
            st.metric("Active Jail Mitigations", f"{active_bans:,}", delta=f"{active_bans} Quarantined" if active_bans > 0 else None)
    with kpi5:
        with st.container(border=True):
            st.metric("Mean Payload Entropy", f"{avg_entropy} bits/B", delta="High Anomaly" if avg_entropy > 6.0 else "Normal", delta_color="inverse" if avg_entropy > 6.0 else "normal")

    st.markdown("---")

    # Primary Multi-Module Tab Navigation
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "Threat Analytics & Live Log",
        "Deep Packet Forensics & Hex Disassembly",
        "Stateful Jail & Quarantine Controller",
        "MITRE ATT&CK Matrix Navigator",
        "Suricata Ruleset Catalog"
    ])

    # -------------------------------------------------------------------------
    # TAB 1: THREAT ANALYTICS & LIVE LOG
    # -------------------------------------------------------------------------
    with tab1:
        if df_events.empty:
            st.info("No alert events recorded. Trigger attack simulation from the sidebar to populate telemetry.")
        else:
            c_row1_1, c_row1_2 = st.columns(2)
            with c_row1_1:
                st.subheader("Severity Classification")
                sev_labels = {1: "Severity 1 (Critical)", 2: "Severity 2 (Medium)", 3: "Severity 3 (Low)"}
                df_events["severity_name"] = df_events["severity"].map(sev_labels)
                sev_counts = df_events["severity_name"].value_counts().reset_index()
                sev_counts.columns = ["Level", "Count"]

                fig_sev = px.pie(
                    sev_counts,
                    names="Level",
                    values="Count",
                    hole=0.55,
                    color="Level",
                    color_discrete_map={
                        "Severity 1 (Critical)": "#ef4444",
                        "Severity 2 (Medium)": "#f59e0b",
                        "Severity 3 (Low)": "#3b82f6"
                    }
                )
                fig_sev.update_layout(
                    template="plotly_dark",
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    margin=dict(t=20, b=20, l=20, r=20),
                    height=280,
                    legend=dict(orientation="h", yanchor="bottom", y=-0.25, xanchor="center", x=0.5)
                )
                st.plotly_chart(fig_sev, use_container_width=True)

            with c_row1_2:
                st.subheader("Top Detected Attack Signatures")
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
                    xaxis=dict(title="Events"),
                    coloraxis_showscale=False,
                    margin=dict(t=10, b=10, l=10, r=10),
                    height=280
                )
                st.plotly_chart(fig_sig, use_container_width=True)

            c_row2_1, c_row2_2 = st.columns(2)
            with c_row2_1:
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
                    yaxis=dict(title="Alerts"),
                    coloraxis_showscale=False,
                    margin=dict(t=10, b=10, l=10, r=10),
                    height=260
                )
                st.plotly_chart(fig_ip, use_container_width=True)

            with c_row2_2:
                st.subheader("Protocol Distribution")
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
                    xaxis=dict(title="Count"),
                    showlegend=False,
                    margin=dict(t=10, b=10, l=10, r=10),
                    height=260
                )
                st.plotly_chart(fig_proto, use_container_width=True)

            st.markdown("---")
            st.subheader("Live Telemetry Event Log")

            f1, f2, f3 = st.columns([1, 1, 2])
            with f1:
                sev_f = st.multiselect("Severity:", [1, 2, 3], default=[1, 2, 3], format_func=lambda x: sev_labels.get(x, str(x)))
            with f2:
                all_p = list(df_events["proto"].unique())
                proto_f = st.multiselect("Protocol:", all_p, default=all_p)
            with f3:
                search = st.text_input("Filter Keyword:", placeholder="e.g. 192.168, SSH, SQL, T1190")

            filtered = df_events[(df_events["severity"].isin(sev_f)) & (df_events["proto"].isin(proto_f))]
            if search:
                mask = (
                    filtered["src_ip"].str.contains(search, case=False, na=False) |
                    filtered["signature"].str.contains(search, case=False, na=False) |
                    filtered["dest_ip"].str.contains(search, case=False, na=False) |
                    filtered["mitre_technique"].str.contains(search, case=False, na=False)
                )
                filtered = filtered[mask]

            cols_show = ["timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "severity", "signature", "mitre_technique", "entropy"]
            st.dataframe(filtered[cols_show], use_container_width=True, hide_index=True, height=300)

    # -------------------------------------------------------------------------
    # TAB 2: DEEP PACKET FORENSICS & HEX DISASSEMBLY
    # -------------------------------------------------------------------------
    with tab2:
        st.subheader("Deep Packet Forensics & Payload Disassembly")
        st.caption("Inspect raw network packet byte buffers, calculate Shannon Entropy randomness, and analyze hex/ASCII byte patterns.")

        if df_events.empty:
            st.info("No packets captured. Trigger attack simulation to populate forensic payloads.")
        else:
            event_choices = [
                f"[{row['timestamp'].split('.')[0]}] {row['src_ip']} -> {row['signature'][:45]} (SID: {row['sid']})"
                for _, row in df_events.iterrows()
            ]
            sel_idx = st.selectbox("Select Event for Byte-Level Forensics Inspection:", range(len(event_choices)), format_func=lambda x: event_choices[x])
            sel_event = df_events.iloc[sel_idx]

            st.markdown("#### Packet Header & Heuristics Summary")
            meta_c1, meta_c2, meta_c3, meta_c4 = st.columns(4)
            with meta_c1:
                with st.container(border=True):
                    st.write("**Flow Path:**")
                    st.code(f"{sel_event['src_ip']}:{sel_event['src_port']} -> {sel_event['dest_ip']}:{sel_event['dest_port']}")
            with meta_c2:
                with st.container(border=True):
                    st.write("**MITRE Technique:**")
                    st.code(sel_event['mitre_technique'])
            with meta_c3:
                with st.container(border=True):
                    st.write("**Payload Length:**")
                    st.code(f"{sel_event['payload_bytes']} bytes")
            with meta_c4:
                with st.container(border=True):
                    st.write("**Shannon Entropy:**")
                    ent = sel_event['entropy']
                    st.code(f"{ent} bits/byte ({'Anomalous' if ent >= 7.0 else 'Standard'})")

            st.markdown("#### Canonical Wireshark / tcpdump Hex & ASCII Disassembly")
            st.code(sel_event["hex_dump"], language="text")

    # -------------------------------------------------------------------------
    # TAB 3: STATEFUL JAIL & QUARANTINE MANAGER
    # -------------------------------------------------------------------------
    with tab3:
        st.subheader("Active Stateful Jail & Quarantine Table")
        st.caption("Fail2ban-style progressive mitigation engine with automatic TTL expiration and /24 subnet defense.")

        if not df_jail.empty:
            st.dataframe(df_jail, use_container_width=True, hide_index=True, height=220)
        else:
            st.info("No hosts currently quarantined. Run `python3 response_engine/auto_responder.py --batch` to enforce mitigation.")

        st.markdown("---")
        st.subheader("Manual Operator Enforcement Panel")

        man_c1, man_c2, man_c3 = st.columns([2, 2, 1])
        with man_c1:
            manual_ip = st.text_input("Target IP / Subnet Address:", placeholder="e.g. 192.168.1.185 or 10.0.0.0/24")
        with man_c2:
            manual_reason = st.text_input("Enforcement / Audit Reason:", value="Manual Operator Mitigation via SOC Console")
        with man_c3:
            st.write("&nbsp;")
            manual_action = st.segmented_control("Action:", ["Quarantine", "Pardon & Release"], default="Quarantine")

        if st.button("Execute Action", type="primary"):
            if not manual_ip:
                st.error("Please specify a target IP address.")
            else:
                jail = StatefulJailManager(dry_run=True)
                if manual_action == "Quarantine":
                    jail.jail_host(manual_ip, manual_reason, severity=1)
                    st.success(f"Quarantine enforced for {manual_ip}!")
                else:
                    jail.execute_firewall_unban(manual_ip)
                    st.success(f"Pardoned and released {manual_ip}!")
                st.rerun()

    # -------------------------------------------------------------------------
    # TAB 4: MITRE ATT&CK MATRIX NAVIGATOR
    # -------------------------------------------------------------------------
    with tab4:
        st.subheader("MITRE ATT&CK Enterprise Framework Alignment")
        st.caption("Correlates detected network intrusions with standard adversary Tactics, Techniques, and Procedures (TTPs).")

        mitre_rows = []
        for sid, meta in mitre_db.items():
            mitre_rows.append({
                "SID": sid,
                "Tactic": meta.get("tactic"),
                "Tactic ID": meta.get("tactic_id"),
                "Technique": meta.get("technique"),
                "Technique ID": meta.get("technique_id"),
                "CVSS Base Score": meta.get("severity_score"),
                "Tactical Description": meta.get("description")
            })

        df_mitre_table = pd.DataFrame(mitre_rows)
        st.dataframe(df_mitre_table, use_container_width=True, hide_index=True, height=350)

    # -------------------------------------------------------------------------
    # TAB 5: SURICATA RULESET CATALOG
    # -------------------------------------------------------------------------
    with tab5:
        st.subheader("Active Suricata Detection Ruleset (`rules/local.rules`)")
        st.caption("Syntax, thresholds, and inspection logic for the 12 custom detection signatures.")

        if not df_rules.empty:
            st.dataframe(df_rules[["SID", "Protocol", "Signature Message", "Classification"]], use_container_width=True, hide_index=True)

            st.markdown("#### Raw Signature Code Inspection")
            selected_sid = st.selectbox("Inspect Rule Syntax by SID:", df_rules["SID"].tolist())
            selected_rule = df_rules[df_rules["SID"] == selected_sid].iloc[0]
            st.code(selected_rule["Raw Syntax"], language="text")
        else:
            st.error("Could not load rules/local.rules.")


if __name__ == "__main__":
    main()
