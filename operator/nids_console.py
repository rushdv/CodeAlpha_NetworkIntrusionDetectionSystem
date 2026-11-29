#!/usr/bin/env python3
"""
Raw Terminal Operator Console for Network Intrusion Detection
Part of CodeAlpha Network Intrusion Detection System (Task 4)

Provides real-time terminal telemetry streaming with:
- ANSI-formatted event streams (Severity, Protocol, Flow)
- Automated MITRE ATT&CK technique resolution
- Inline Hex/ASCII deep packet forensics inspection
- Live Stateful Jail & Quarantine countdown monitoring
"""

import os
import sys
import json
import time
import argparse
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from forensics.packet_inspector import enrich_alert_with_forensics

# ANSI Terminal Color Codes
CLR_RESET = "\033[0m"
CLR_BOLD = "\033[1m"
CLR_DIM = "\033[2m"
CLR_RED = "\033[91m"
CLR_YELLOW = "\033[93m"
CLR_BLUE = "\033[94m"
CLR_CYAN = "\033[96m"
CLR_GREEN = "\033[92m"
CLR_BG_RED = "\033[41m\033[97m"

DEFAULT_LOG_PATH = os.path.join(BASE_DIR, "logs", "eve.json")
SAMPLE_LOG_PATH = os.path.join(BASE_DIR, "logs", "sample_eve.json")
JAIL_STATE_PATH = os.path.join(BASE_DIR, "logs", "jail_state.json")


def print_banner():
    banner = f"""{CLR_CYAN}{CLR_BOLD}
+-------------------------------------------------------------------------+
|  NIDS OPERATOR CONSOLE :: INTRUSION TELEMETRY & FORENSICS ENGINE        |
|  Engine: Suricata 7.x | IPS: Stateful Jail | Taxonomy: MITRE ATT&CK     |
+-------------------------------------------------------------------------+{CLR_RESET}"""
    print(banner)


def format_cli_event(event: dict, show_forensics: bool = False):
    """Prints a single intrusion alert to terminal in raw security format."""
    enriched = enrich_alert_with_forensics(event)
    alert_info = enriched.get("alert", {})
    forensics = enriched.get("forensics", {})

    severity = alert_info.get("severity", 3)
    if severity == 1:
        sev_tag = f"{CLR_BG_RED} [CRIT-1] {CLR_RESET}"
    elif severity == 2:
        sev_tag = f"{CLR_YELLOW}{CLR_BOLD} [WARN-2] {CLR_RESET}"
    else:
        sev_tag = f"{CLR_BLUE} [INFO-3] {CLR_RESET}"

    ts = enriched.get("timestamp", "").split(".")[0].replace("T", " ")
    src = f"{enriched.get('src_ip')}:{enriched.get('src_port', '')}"
    dest = f"{enriched.get('dest_ip')}:{enriched.get('dest_port', '')}"
    proto = enriched.get("proto", "TCP")
    sig = alert_info.get("signature", "Unknown Alert")

    mitre_tech = forensics.get("mitre_technique_id", "N/A")
    mitre_name = forensics.get("mitre_technique", "General Reconnaissance")

    print(f"{CLR_DIM}{ts}{CLR_RESET} {sev_tag} {CLR_BOLD}{proto:<4}{CLR_RESET} {src:<21} -> {dest:<21}")
    print(f"       Signature: {CLR_BOLD}{sig}{CLR_RESET}")
    print(f"       MITRE    : {CLR_CYAN}{mitre_tech}{CLR_RESET} - {mitre_name} ({forensics.get('mitre_tactic')})")

    if show_forensics:
        entropy = forensics.get("shannon_entropy", 0.0)
        entropy_color = CLR_RED if forensics.get("is_high_entropy") else CLR_GREEN
        print(f"       Entropy  : {entropy_color}{entropy} bits/byte{CLR_RESET} | Payload: {forensics.get('payload_length_bytes', 0)} bytes")
        print(f"{CLR_DIM}       --- RAW PACKET HEX DISASSEMBLY ---{CLR_RESET}")
        for line in forensics.get("hex_dump", "").split("\n"):
            print(f"       {line}")
        print(f"{CLR_DIM}       -----------------------------------{CLR_RESET}")

    print("-" * 75)


def display_jail_table():
    """Renders the active stateful jail table in terminal."""
    if not os.path.exists(JAIL_STATE_PATH):
        print(f"\n{CLR_YELLOW}[*] No active jail state file found ({JAIL_STATE_PATH}). Run auto_responder.py first.{CLR_RESET}")
        return

    try:
        with open(JAIL_STATE_PATH, "r", encoding="utf-8") as f:
            records = json.load(f)
    except Exception as e:
        print(f"[-] Could not read jail table: {e}")
        return

    print(f"\n{CLR_BOLD}ACTIVE STATEFUL JAIL & QUARANTINE TABLE{CLR_RESET}")
    print("=" * 80)
    print(f"{'TARGET / SUBNET':<20} {'STRIKES':<8} {'TIER':<10} {'REMAINING':<14} {'TRIGGER REASON'}")
    print("-" * 80)

    active_count = 0
    for r in records:
        if r.get("active", False):
            active_count += 1
            target = r.get("target")
            strikes = str(r.get("strikes"))
            tier = r.get("tier")
            rem = r.get("remaining_seconds")
            rem_str = "Permanent" if rem == -1 else f"{rem}s"
            reason = r.get("reason", "")[:35] + "..."
            print(f"{CLR_RED}{target:<20}{CLR_RESET} {strikes:<8} {tier:<10} {CLR_YELLOW}{rem_str:<14}{CLR_RESET} {reason}")

    if active_count == 0:
        print(f"{CLR_GREEN}No active firewall bans currently enforced.{CLR_RESET}")
    print("=" * 80 + "\n")


def process_stream(log_path: str, show_forensics: bool, follow: bool):
    """Reads telemetry events and streams them to the console."""
    if not os.path.exists(log_path):
        if os.path.exists(SAMPLE_LOG_PATH):
            print(f"[*] Target log not found. Falling back to baseline dataset: {SAMPLE_LOG_PATH}")
            log_path = SAMPLE_LOG_PATH
        else:
            print(f"[-] Error: Telemetry log not found: {log_path}", file=sys.stderr)
            return

    print(f"[*] Operator Feed Attached: {log_path}\n")

    total_events = 0
    with open(log_path, "r", encoding="utf-8") as f:
        if follow:
            f.seek(0, os.SEEK_END)
            print("[*] Streaming real-time events (Press Ctrl+C to stop)...\n")
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                try:
                    event = json.loads(line.strip())
                    if event.get("event_type") == "alert":
                        format_cli_event(event, show_forensics=show_forensics)
                except json.JSONDecodeError:
                    continue
        else:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    if event.get("event_type") == "alert":
                        format_cli_event(event, show_forensics=show_forensics)
                        total_events += 1
                except json.JSONDecodeError:
                    continue
            print(f"\n[✓] Telemetry feed reached EOF. Parsed {total_events} security alerts.")


def main():
    parser = argparse.ArgumentParser(description="Raw NIDS Terminal Operator Console")
    parser.add_argument("--log", "-l", default=DEFAULT_LOG_PATH, help="Path to EVE-JSON event log")
    parser.add_argument("--forensics", "-f", action="store_true", help="Print Hex/ASCII packet disassembly and Shannon entropy")
    parser.add_argument("--jail", "-j", action="store_true", help="Display active stateful jail table and exit")
    parser.add_argument("--follow", action="store_true", help="Follow log in real-time (like tail -f)")

    args = parser.parse_args()

    print_banner()

    if args.jail:
        display_jail_table()
        sys.exit(0)

    try:
        process_stream(args.log, show_forensics=args.forensics, follow=args.follow)
    except KeyboardInterrupt:
        print(f"\n{CLR_YELLOW}[*] Operator session detached.{CLR_RESET}")


if __name__ == "__main__":
    main()
