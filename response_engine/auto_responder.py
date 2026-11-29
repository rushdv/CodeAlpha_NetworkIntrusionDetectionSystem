#!/usr/bin/env python3
"""
Automated Intrusion Prevention & Response Daemon (AutoResponder)
Part of CodeAlpha Network Intrusion Detection System (Task 4)

Monitors Suricata EVE-JSON alert logs in real time or batch mode,
evaluates threat severity and threshold limits, and executes stateful mitigation
actions (e.g., progressive jail quarantine, subnet aggregation, and TTL expiration).
"""

import os
import sys
import json
import time
import argparse
from datetime import datetime
from collections import defaultdict

# Path definitions
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from response_engine.jail_manager import StatefulJailManager

DEFAULT_LOG_PATH = os.path.join(BASE_DIR, "logs", "eve.json")
FALLBACK_LOG_PATH = os.path.join(BASE_DIR, "logs", "sample_eve.json")
AUDIT_LOG_PATH = os.path.join(BASE_DIR, "logs", "blocked_ips.log")

DEFAULT_WHITELIST = {
    "127.0.0.1",
    "::1",
    "192.168.1.1",
    "10.0.0.1"
}


class ThreatResponder:
    """Handles alert evaluation and stateful defensive response actions."""

    def __init__(self, log_path: str, dry_run: bool = False, severity_threshold: int = 2,
                 frequency_limit: int = 3, time_window: int = 60, whitelist: set = None):
        self.log_path = log_path
        self.dry_run = dry_run
        self.severity_threshold = severity_threshold
        self.frequency_limit = frequency_limit
        self.time_window = time_window
        self.whitelist = whitelist or DEFAULT_WHITELIST

        self.ip_tracker = defaultdict(list)  # ip -> [timestamp1, timestamp2, ...]

        # Initialize the Stateful Jail Engine
        self.jail = StatefulJailManager(dry_run=self.dry_run, whitelist=self.whitelist)

    def evaluate_alert(self, alert_entry: dict):
        """Analyzes an alert record and triggers stateful jail response if criteria are met."""
        if alert_entry.get("event_type") != "alert":
            return

        src_ip = alert_entry.get("src_ip")
        alert_info = alert_entry.get("alert", {})
        signature = alert_info.get("signature", "Unknown Signature")
        severity = alert_info.get("severity", 3)

        if not src_ip or src_ip in self.whitelist:
            return

        now = time.time()
        # Clean older timestamps outside window
        self.ip_tracker[src_ip] = [t for t in self.ip_tracker[src_ip] if now - t <= self.time_window]
        self.ip_tracker[src_ip].append(now)

        # Trigger Criteria:
        # 1. Severity 1 (Critical Exploit / Unauthorized Access) -> Immediate Jail Enforcement
        # 2. Repeated alerts exceeding frequency limit within window -> Threshold Jail Enforcement
        if severity == 1:
            self.jail.jail_host(src_ip, f"Critical Severity Alert: {signature}", severity)
        elif len(self.ip_tracker[src_ip]) >= self.frequency_limit:
            self.jail.jail_host(
                src_ip,
                f"Exceeded alert threshold ({len(self.ip_tracker[src_ip])} events in {self.time_window}s): {signature}",
                severity
            )

    def process_file_batch(self):
        """Scans the entire log file once (batch analysis mode)."""
        if not os.path.exists(self.log_path):
            print(f"[-] Specified log file does not exist: {self.log_path}", file=sys.stderr)
            return

        print(f"[*] Analyzing log file in batch mode: {self.log_path}")
        total_records = 0
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                    self.evaluate_alert(record)
                    total_records += 1
                except json.JSONDecodeError:
                    continue

        print(f"\n[*] Batch processing complete. Processed {total_records} events.")
        active_bans = len([r for r in self.jail.records.values() if r.active])
        print(f"[*] Total active jail mitigations: {active_bans}")

    def follow_log_realtime(self):
        """Continuously tails the log file for incoming real-time alerts."""
        if not os.path.exists(self.log_path):
            print(f"[*] Waiting for log file to be created: {self.log_path}")
            while not os.path.exists(self.log_path):
                time.sleep(1)

        print(f"[*] Real-time intrusion monitoring active on: {self.log_path}")
        print("[*] Stateful Jail Manager active (TTL Reaper thread running in background).")
        print("[*] Press Ctrl+C to terminate.")

        with open(self.log_path, "r", encoding="utf-8") as f:
            f.seek(0, os.SEEK_END)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                try:
                    record = json.loads(line.strip())
                    self.evaluate_alert(record)
                except json.JSONDecodeError:
                    continue


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Stateful Automated Incident Response Daemon for Network Intrusion Detection"
    )
    parser.add_argument(
        "--log", "-l",
        default=DEFAULT_LOG_PATH,
        help=f"Path to Suricata eve.json log (default: {DEFAULT_LOG_PATH})"
    )
    parser.add_argument(
        "--batch", "-b",
        action="store_true",
        help="Run batch analysis on existing logs instead of continuous real-time tail"
    )
    parser.add_argument(
        "--dry-run", "-d",
        action="store_true",
        default=False,
        help="Simulate mitigation actions without executing real iptables modifications"
    )
    parser.add_argument(
        "--unblock",
        metavar="TARGET",
        help="Unblock a specific IP or CIDR block from the firewall"
    )
    return parser.parse_args()


def main():
    args = parse_arguments()

    target_log = args.log
    if not os.path.exists(target_log) and os.path.exists(FALLBACK_LOG_PATH) and args.batch:
        print(f"[*] Primary log not found. Falling back to sample dataset: {FALLBACK_LOG_PATH}")
        target_log = FALLBACK_LOG_PATH

    dry_run = args.dry_run
    if not dry_run and os.geteuid() != 0:
        print("[!] Warning: Not running as root (UID != 0). Automatically enabling dry-run mode.")
        dry_run = True

    responder = ThreatResponder(log_path=target_log, dry_run=dry_run)

    if args.unblock:
        responder.jail.execute_firewall_unban(args.unblock)
        sys.exit(0)

    try:
        if args.batch:
            responder.process_file_batch()
        else:
            responder.follow_log_realtime()
    except KeyboardInterrupt:
        print("\n[*] Stopping Threat Responder. Exiting cleanly.")


if __name__ == "__main__":
    main()
