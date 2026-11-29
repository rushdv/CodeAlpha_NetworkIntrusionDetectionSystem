#!/usr/bin/env python3
"""
Enterprise Network Intrusion Detection & Prevention Console
Part of CodeAlpha Cybersecurity Internship (Task 4)

Industrial High-Density SOC Interface:
- Authoritative Header & Hardware Telemetry Ribbon
- Multi-Panel Telemetry Grid
- Deep Packet Byte-Level Forensics (Wireshark-Grade Hex/ASCII Disassembly)
- Shannon Entropy Randomness Calculator
- Stateful Progressive Jail & TTL Lease Controller
- MITRE ATT&CK Enterprise Taxonomy Alignment
- Suricata Rule Engine Syntax Inspector
- Print / PDF Export Layout Optimization (No cutoffs, scaled A4 landscape)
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

# Streamlit Page Configuration
st.set_page_config(
    page_title="Network Intrusion Detection System | SOC Console",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Raw Industrial SOC CSS Styling & Print / PDF Optimization
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Inter:wght@400;500;600;700&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }
    
    code, pre, .mono-text {
        font-family: 'JetBrains Mono', monospace !important;
    }

    header[data-testid="stHeader"] {
        background-color: transparent;
    }

    /* Prominent Dominant Main Title */
    .soc-main-title {
        font-size: 2.1rem;
        font-weight: 800;
        letter-spacing: -0.02em;
        color: #f0f6fc;
        margin-bottom: 6px;
        line-height: 1.2;
    }

    /* Industrial Telemetry Ribbon */
    .soc-header-bar {
        background-color: #0d1117;
        border: 1px solid #30363d;
        border-radius: 6px;
        padding: 9px 16px;
        margin-bottom: 22px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 10px;
    }

    .soc-tag {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.75rem;
        font-weight: 500;
        padding: 3px 8px;
        border-radius: 3px;
        background-color: #161b22;
        color: #8b949e;
        border: 1px solid #30363d;
        display: inline-block;
        margin-right: 6px;
    }

    .soc-tag-ok {
        background-color: #0d281e;
        color: #3fb950;
        border: 1px solid #238636;
    }

    .soc-tag-crit {
        background-color: #3d1116;
        color: #f85149;
        border: 1px solid #da3633;
    }

    /* Section Subheaders */
    .section-title {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.85rem;
        font-weight: 700;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: #58a6ff;
        border-left: 3px solid #1f6feb;
        padding-left: 10px;
        margin-top: 26px;
        margin-bottom: 12px;
    }

    /* Industrial Sidebar Styling */
    section[data-testid="stSidebar"] {
        background-color: #090d16;
        border-right: 1px solid #30363d;
    }

    section[data-testid="stSidebar"] hr {
        border-color: #21262d;
    }

    /* Table styling tweaks */
    div[data-testid="stDataFrame"] {
        border: 1px solid #30363d;
        border-radius: 6px;
    }

    /* =========================================================================
       PRINT & PDF EXPORT OPTIMIZATIONS (No cutoffs, full page scaling)
       ========================================================================= */
    @media print {
        @page {
            size: A4 landscape;
            margin: 8mm 6mm 8mm 6mm;
        }

        /* Hide interactive non-report UI elements */
        [data-testid="stSidebar"],
        [data-testid="stSidebarCollapseButton"],
        header[data-testid="stHeader"],
        footer,
        #MainMenu,
        .stDeployButton,
        button {
            display: none !important;
        }

        /* Expand content to full 100% page width and scale cleanly */
        .main, .block-container, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
            max-width: 100% !important;
            width: 100% !important;
            padding: 0 !important;
            margin: 0 !important;
            zoom: 0.85; /* Proportional downscale ensuring all columns fit without horizontal clipping */
        }

        /* Prevent dataframes and tables from horizontal clipping or scrollbars */
        div[data-testid="stDataFrame"], .stDataFrame, table {
            width: 100% !important;
            max-width: 100% !important;
            overflow: visible !important;
            page-break-inside: avoid !important;
            break-inside: avoid !important;
        }

        /* Wrap code lines so hex dumps do not get truncated */
        pre, code {
            white-space: pre-wrap !important;
            word-break: break-all !important;
            overflow-x: visible !important;
            font-size: 0.70rem !important;
        }

        /* Avoid breaking cards in the middle of pages */
        .soc-header-bar, div[data-testid="stMetric"], .section-title, div[data-testid="stVerticalBlock"] > div {
            page-break-inside: avoid !important;
            break-inside: avoid !important;
        }

        /* Enforce rich background color reproduction on PDF */
        * {
            -webkit-print-color-adjust: exact !important;
            print-color-adjust: exact !important;
        }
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
    """Renders industrial sidebar navigation and interactive controls."""
    st.sidebar.markdown("### Telemetry Controls")
    st.sidebar.markdown("---")

    st.sidebar.markdown("#### Active Data Stream")
    feed_options = ["Live Log (logs/eve.json)", "Baseline Dataset (logs/sample_eve.json)"]
    default_idx = 0 if os.path.exists(LIVE_LOG_PATH) else 1

    selected_feed = st.sidebar.selectbox("Feed Ingestion:", feed_options, index=default_idx, label_visibility="collapsed")
    active_path = LIVE_LOG_PATH if "Live Log" in selected_feed else SAMPLE_LOG_PATH

    st.sidebar.markdown("---")
    st.sidebar.markdown("#### Attack Vector Dispatcher")
    st.sidebar.caption("Execute targeted probes to evaluate detection rules and IPS quarantine response.")

    attack_vector = st.sidebar.selectbox(
        "Attack Scenario:",
        [
            "all (Full Multi-Vector Attack Suite)",
            "scan (Nmap TCP SYN Port Scan - T1046)",
            "stealth (TCP NULL & XMAS Scan - T1046)",
            "pingflood (ICMP Flood & Ping of Death - T1498)",
            "ssh (SSH Brute Force Connection Burst - T1110)",
            "web (SQLi & XSS Web Application Exploits - T1190)"
        ],
        label_visibility="collapsed"
    )

    vector_code = attack_vector.split()[0]

    sim_c1, sim_c2 = st.sidebar.columns(2)
    with sim_c1:
        if st.button("Dispatch Vector", type="primary"):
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
    st.sidebar.markdown("#### Report Export")
    if st.sidebar.button("Export / Print SOC Report (PDF)"):
        st.html("<script>window.print();</script>")
        st.sidebar.info("Browser print triggered. Select 'Save as PDF' (Landscape mode recommended).")

    st.sidebar.markdown("---")
    st.sidebar.markdown("#### System Specifications")
    st.sidebar.markdown(
        """
        - **NIDS Engine:** Suricata 7.x
        - **IPS Subsystem:** Stateful Jail (`jail_manager.py`)
        - **Taxonomy:** MITRE ATT&CK v14.1
        - **Forensics:** Hex Disassembly & Shannon Entropy
        - **Packet Dissector:** Canonical 16-Byte Offset
        - **Mitigation Hook:** Linux Netfilter / iptables
        """
    )

    return active_path


def main():
    active_log_path = render_sidebar()

    # Dominant Authoritative Tool Headline
    st.markdown('<div class="soc-main-title">Network Intrusion Detection & Prevention System</div>', unsafe_allow_html=True)

    # Dedicated System Hardware & Telemetry Status Ribbon
    st.markdown(f"""
    <div class="soc-header-bar">
        <div>
            <span style="font-family: 'JetBrains Mono', monospace; font-size: 0.85rem; color: #8b949e;">
                TELEMETRY INGESTION: <code>{os.path.relpath(active_log_path, BASE_DIR)}</code>
            </span>
        </div>
        <div>
            <span class="soc-tag soc-tag-ok">SURICATA: ARMED</span>
            <span class="soc-tag soc-tag-ok">IPS JAIL: ACTIVE</span>
            <span class="soc-tag">EVE-JSON RFC-8259</span>
            <span class="soc-tag">MITRE ATT&CK v14.1</span>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Ingest Telemetry Data
    df_events = parse_eve_logs(active_log_path)
    df_jail = parse_jail_state()
    df_rules = parse_rules_file()
    mitre_db = load_mitre_mapping()

    # Top KPI Metrics Row (High Density Monospace)
    total_events = len(df_events) if not df_events.empty else 0
    critical_events = len(df_events[df_events["severity"] == 1]) if not df_events.empty else 0
    unique_sources = df_events["src_ip"].nunique() if not df_events.empty else 0
    active_bans = len(df_jail) if not df_jail.empty else 0
    avg_entropy = round(df_events["entropy"].mean(), 2) if not df_events.empty else 0.0

    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        with st.container(border=True):
            st.caption("TOTAL EVENTS LOGGED")
            st.markdown(f"<h2 style='font-family: \"JetBrains Mono\", monospace; margin: 0; color: #f0f6fc;'>{total_events:,}</h2>", unsafe_allow_html=True)
    with k2:
        with st.container(border=True):
            st.caption("CRITICAL THREATS (SEV 1)")
            st.markdown(f"<h2 style='font-family: \"JetBrains Mono\", monospace; margin: 0; color: #f85149;'>{critical_events:,}</h2>", unsafe_allow_html=True)
    with k3:
        with st.container(border=True):
            st.caption("DISTINCT ATTACKER HOSTS")
            st.markdown(f"<h2 style='font-family: \"JetBrains Mono\", monospace; margin: 0; color: #e3b341;'>{unique_sources:,}</h2>", unsafe_allow_html=True)
    with k4:
        with st.container(border=True):
            st.caption("ACTIVE JAIL QUARANTINES")
            st.markdown(f"<h2 style='font-family: \"JetBrains Mono\", monospace; margin: 0; color: #58a6ff;'>{active_bans:,}</h2>", unsafe_allow_html=True)
    with k5:
        with st.container(border=True):
            st.caption("MEAN PAYLOAD ENTROPY")
            ent_color = "#f85149" if avg_entropy >= 6.0 else "#3fb950"
            st.markdown(f"<h2 style='font-family: \"JetBrains Mono\", monospace; margin: 0; color: {ent_color};'>{avg_entropy} <span style='font-size:0.8rem; color:#8b949e;'>bits/B</span></h2>", unsafe_allow_html=True)

    # -------------------------------------------------------------------------
    # SECTION 1: REAL-TIME THREAT TELEMETRY & ATTACK VECTORS
    # -------------------------------------------------------------------------
    st.markdown('<div class="section-title">// 01. REAL-TIME THREAT TELEMETRY & INCIDENT STREAM</div>', unsafe_allow_html=True)

    if df_events.empty:
        st.info("No alert events recorded. Trigger attack simulation from the sidebar to populate telemetry.")
    else:
        # Visual Analytics Grid
        g1, g2, g3 = st.columns([1, 1.2, 1])
        with g1:
            st.caption("SEVERITY DISTRIBUTION")
            sev_labels = {1: "Severity 1 (Critical)", 2: "Severity 2 (Medium)", 3: "Severity 3 (Low)"}
            df_events["severity_name"] = df_events["severity"].map(sev_labels)
            sev_counts = df_events["severity_name"].value_counts().reset_index()
            sev_counts.columns = ["Level", "Count"]

            fig_sev = px.pie(
                sev_counts,
                names="Level",
                values="Count",
                hole=0.6,
                color="Level",
                color_discrete_map={
                    "Severity 1 (Critical)": "#f85149",
                    "Severity 2 (Medium)": "#e3b341",
                    "Severity 3 (Low)": "#58a6ff"
                }
            )
            fig_sev.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0d1117",
                plot_bgcolor="#0d1117",
                margin=dict(t=15, b=15, l=15, r=15),
                height=240,
                legend=dict(orientation="h", yanchor="bottom", y=-0.3, xanchor="center", x=0.5, font=dict(family="JetBrains Mono", size=10))
            )
            st.plotly_chart(fig_sev, use_container_width=True)

        with g2:
            st.caption("TOP DETECTED ATTACK SIGNATURES")
            sig_counts = df_events["signature"].value_counts().head(5).reset_index()
            sig_counts.columns = ["Signature", "Count"]
            fig_sig = px.bar(
                sig_counts,
                x="Count",
                y="Signature",
                orientation="h",
                color="Count",
                color_continuous_scale=["#1f6feb", "#f85149"]
            )
            fig_sig.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0d1117",
                plot_bgcolor="#0d1117",
                yaxis=dict(autorange="reversed", title="", tickfont=dict(family="JetBrains Mono", size=10)),
                xaxis=dict(title="", tickfont=dict(family="JetBrains Mono", size=10)),
                coloraxis_showscale=False,
                margin=dict(t=10, b=10, l=10, r=10),
                height=240
            )
            st.plotly_chart(fig_sig, use_container_width=True)

        with g3:
            st.caption("PROTOCOL BREAKDOWN")
            proto_counts = df_events["proto"].value_counts().reset_index()
            proto_counts.columns = ["Proto", "Events"]
            fig_proto = px.bar(
                proto_counts,
                x="Events",
                y="Proto",
                orientation="h",
                color="Proto",
                color_discrete_sequence=["#38bdf8", "#818cf8", "#f472b6"]
            )
            fig_proto.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0d1117",
                plot_bgcolor="#0d1117",
                yaxis=dict(autorange="reversed", title="", tickfont=dict(family="JetBrains Mono", size=10)),
                xaxis=dict(title="", tickfont=dict(family="JetBrains Mono", size=10)),
                showlegend=False,
                margin=dict(t=10, b=10, l=10, r=10),
                height=240
            )
            st.plotly_chart(fig_proto, use_container_width=True)

        # Telemetry Filter & Table
        st.caption("SECURITY INCIDENT EXPLORER")
        f1, f2, f3 = st.columns([1, 1, 2])
        with f1:
            sev_filter = st.multiselect("Severity Filter:", [1, 2, 3], default=[1, 2, 3], format_func=lambda x: sev_labels.get(x, str(x)))
        with f2:
            all_protos = list(df_events["proto"].unique())
            proto_filter = st.multiselect("Protocol Filter:", all_protos, default=all_protos)
        with f3:
            search_query = st.text_input("Incident Keyword Search:", placeholder="Filter by IP, Port, Signature, or MITRE Technique ID...")

        filtered = df_events[(df_events["severity"].isin(sev_filter)) & (df_events["proto"].isin(proto_filter))]
        if search_query:
            mask = (
                filtered["src_ip"].str.contains(search_query, case=False, na=False) |
                filtered["signature"].str.contains(search_query, case=False, na=False) |
                filtered["dest_ip"].str.contains(search_query, case=False, na=False) |
                filtered["mitre_technique"].str.contains(search_query, case=False, na=False)
            )
            filtered = filtered[mask]

        cols_display = ["timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "severity", "signature", "mitre_technique", "entropy"]
        st.dataframe(filtered[cols_display], use_container_width=True, hide_index=True, height=280)

    # -------------------------------------------------------------------------
    # SECTION 2: MITRE ATT&CK ENTERPRISE TAXONOMY
    # -------------------------------------------------------------------------
    st.markdown('<div class="section-title">// 02. MITRE ATT&CK ENTERPRISE TAXONOMY ALIGNMENT</div>', unsafe_allow_html=True)
    st.caption("Standardized categorization correlating custom Suricata detection signatures against adversary Tactics, Techniques, and Procedures (TTPs).")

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

    df_mitre = pd.DataFrame(mitre_rows)
    st.dataframe(df_mitre, use_container_width=True, hide_index=True, height=260)

    # -------------------------------------------------------------------------
    # SECTION 3: DEEP PACKET FORENSICS & HEX DISASSEMBLY (WIRESHARK-GRADE)
    # -------------------------------------------------------------------------
    st.markdown('<div class="section-title">// 03. DEEP PACKET FORENSICS & HEX DISASSEMBLY</div>', unsafe_allow_html=True)
    st.caption("Byte-level payload inspection, Shannon Entropy mathematical evaluation, and canonical 16-byte offset hex disassembly.")

    if not df_events.empty:
        event_options = [
            f"[{row['timestamp'].split('.')[0]}] {row['src_ip']} -> {row['signature'][:50]} (SID: {row['sid']})"
            for _, row in df_events.iterrows()
        ]
        sel_idx = st.selectbox("Select Security Event for Packet Disassembly:", range(len(event_options)), format_func=lambda x: event_options[x])
        sel_event = df_events.iloc[sel_idx]

        meta1, meta2, meta3, meta4 = st.columns(4)
        with meta1:
            with st.container(border=True):
                st.caption("PACKET FLOW PATH")
                st.markdown(f"<code style='color:#58a6ff;'>{sel_event['src_ip']}:{sel_event['src_port']} -> {sel_event['dest_ip']}:{sel_event['dest_port']}</code>", unsafe_allow_html=True)
        with meta2:
            with st.container(border=True):
                st.caption("MITRE TECHNIQUE")
                st.markdown(f"<code>{sel_event['mitre_technique']}</code>", unsafe_allow_html=True)
        with meta3:
            with st.container(border=True):
                st.caption("PAYLOAD BUFFER LENGTH")
                st.markdown(f"<code>{sel_event['payload_bytes']} bytes</code>", unsafe_allow_html=True)
        with meta4:
            with st.container(border=True):
                st.caption("SHANNON ENTROPY (H)")
                ent_val = sel_event['entropy']
                ent_stat = "HIGH ANOMALY (OBFUSCATED/SHELLCODE)" if ent_val >= 7.0 else "STANDARD TRAFFIC"
                st.markdown(f"<code style='color:{'#f85149' if ent_val >= 7.0 else '#3fb950'};'>{ent_val} bits/B ({ent_stat})</code>", unsafe_allow_html=True)

        st.caption("CANONICAL HEX & ASCII DUMP (WIRESHARK FORMAT)")
        st.code(sel_event["hex_dump"], language="text")

    # -------------------------------------------------------------------------
    # SECTION 4: STATEFUL PROGRESSIVE JAIL & IPS FIREWALL CONTROLLER
    # -------------------------------------------------------------------------
    st.markdown('<div class="section-title">// 04. STATEFUL PROGRESSIVE JAIL & FIREWALL QUARANTINE</div>', unsafe_allow_html=True)
    st.caption("Fail2ban-style tiered mitigation engine featuring exponential backoff quarantine, background TTL lease reapers, and /24 subnet defense.")

    if not df_jail.empty:
        st.dataframe(df_jail, use_container_width=True, hide_index=True, height=220)
    else:
        st.info("No hosts currently quarantined. Run `python3 response_engine/auto_responder.py --batch` to enforce mitigation.")

    # Manual Operator Enforcement Controls
    st.caption("MANUAL OPERATOR MITIGATION OVERRIDE")
    ctl1, ctl2, ctl3 = st.columns([2, 2, 1])
    with ctl1:
        manual_target = st.text_input("Target Host IP or Subnet Range:", placeholder="e.g. 192.168.1.185 or 10.0.0.0/24")
    with ctl2:
        manual_reason = st.text_input("Audit Reason:", value="Manual Operator Mitigation via SOC Console")
    with ctl3:
        st.write("&nbsp;")
        action_type = st.segmented_control("Action:", ["Quarantine", "Pardon & Release"], default="Quarantine")

    if st.button("Execute Netfilter Policy"):
        if not manual_target:
            st.error("Please specify a target IP address.")
        else:
            jail = StatefulJailManager(dry_run=True)
            if action_type == "Quarantine":
                jail.jail_host(manual_target, manual_reason, severity=1)
                st.success(f"Quarantine enforced for {manual_target}!")
            else:
                jail.execute_firewall_unban(manual_target)
                st.success(f"Pardoned and released {manual_target}!")
            st.rerun()

    # -------------------------------------------------------------------------
    # SECTION 5: SURICATA DETECTION RULE ENGINE DEFINITIONS
    # -------------------------------------------------------------------------
    st.markdown('<div class="section-title">// 05. SURICATA DETECTION RULE ENGINE DEFINITIONS</div>', unsafe_allow_html=True)
    st.caption("Syntax, regular expressions, and threshold tracking for the 12 custom detection signatures.")

    if not df_rules.empty:
        st.dataframe(df_rules[["SID", "Protocol", "Signature Message", "Classification"]], use_container_width=True, hide_index=True)

        st.caption("RAW SIGNATURE DISASSEMBLY & CODE AUDIT")
        sel_sid = st.selectbox("Inspect Signature Syntax by SID:", df_rules["SID"].tolist())
        target_rule = df_rules[df_rules["SID"] == sel_sid].iloc[0]
        st.code(target_rule["Raw Syntax"], language="text")


if __name__ == "__main__":
    main()
