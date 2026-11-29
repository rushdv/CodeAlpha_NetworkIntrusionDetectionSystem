#!/usr/bin/env python3
"""
Automated Intrusion Prevention & Response Daemon (AutoResponder)
Part of CodeAlpha Network Intrusion Detection System (Task 4)

Monitors Suricata EVE-JSON alert logs in real time or batch mode,
evaluates threat severity and threshold limits, and executes automated mitigation
actions (e.g., blocking malicious IPs via iptables and recording audit logs).
"""

import os
import sys
import json
import time
import argparse
import subprocess
from datetime import datetime
from collections import defaultdict

# Default directories and file paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_LOG_PATH = os.path.join(BASE_DIR, "logs", "eve.json")
FALLBACK_LOG_PATH = os.path.join(BASE_DIR, "logs", "sample_eve.json")
AUDIT_LOG_PATH = os.path.join(BASE_DIR, "logs", "blocked_ips.log")

# Trusted IP Whitelist (never block these addresses)
DEFAULT_WHITELIST = {
    "127.0.0.1",
    "::1",
    "192.168.1.1",  # Local default gateway
    "10.0.0.1"
}


class ThreatResponder:
    """Handles alert evaluation and automated defensive response actions."""

    def __init__(self, log_path: str, dry_run: bool = False, severity_threshold: int = 2,
                 frequency_limit: int = 3, time_window: int = 60, whitelist: set = None):
        self.log_path = log_path
        self.dry_run = dry_run
        self.severity_threshold = severity_threshold
        self.frequency_limit = frequency_limit
        self.time_window = time_window
        self.whitelist = whitelist or DEFAULT_WHITELIST

        self.blocked_ips = set()
        self.ip_tracker = defaultdict(list)  # ip -> [timestamp1, timestamp2, ...]

        # Load currently blocked IPs if audit log exists
        self._load_existing_blocked_ips()

    def _load_existing_blocked_ips(self):
        """Reads existing audit log to maintain blocked status across restarts."""
        if os.path.exists(AUDIT_LOG_PATH):
            try:
                with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
                    for line in f:
                        if "ACTION=BLOCK" in line:
                            parts = line.strip().split(" | ")
                            for part in parts:
                                if part.startswith("IP="):
                                    self.blocked_ips.add(part.split("=")[1])
            except Exception as e:
                print(f"[!] Warning: Could not read audit log: {e}", file=sys.stderr)

    def log_audit_event(self, action: str, ip: str, reason: str, severity: int):
        """Records response actions into persistent audit log."""
        os.makedirs(os.path.dirname(AUDIT_LOG_PATH), exist_ok=True)
        timestamp = datetime.now().isoformat()
        entry = (
            f"TIMESTAMP={timestamp} | ACTION={action} | IP={ip} | "
            f"SEVERITY={severity} | REASON={reason} | DRY_RUN={self.dry_run}\n"
        )
        with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(entry)

    def block_ip(self, ip: str, reason: str, severity: int) -> bool:
        """Executes firewall drop rule or dry-run simulation."""
        if ip in self.whitelist:
            print(f"[*] Whitelist match: {ip} is exempt from automated blocking.")
            return False

        if ip in self.blocked_ips:
            return False

        print(f"\n[!] THREAT DETECTED: Source IP {ip} triggered mitigation!")
        print(f"    Reason   : {reason}")
        print(f"    Severity : {severity} (1=High, 2=Medium, 3=Low)")

        if self.dry_run:
            print(f"    [DRY-RUN] Simulating block: iptables -I INPUT 1 -s {ip} -j DROP")
            self.blocked_ips.add(ip)
            self.log_audit_event("BLOCK", ip, reason, severity)
            print(f"[+] IP {ip} successfully flagged and recorded in blocked log.\n")
            return True

        # Real execution via iptables
        try:
            # Check if rule already exists
            check_cmd = ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"]
            ret = subprocess.run(check_cmd, capture_output=True, text=True)
            if ret.returncode != 0:
                block_cmd = ["iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP"]
                result = subprocess.run(block_cmd, capture_output=True, text=True)
                if result.returncode == 0:
                    print(f"[+] Firewall updated: IP {ip} blocked successfully.")
                    self.blocked_ips.add(ip)
                    self.log_audit_event("BLOCK", ip, reason, severity)
                    return True
                else:
                    print(f"[-] Failed to execute iptables command: {result.stderr.strip()}", file=sys.stderr)
            else:
                self.blocked_ips.add(ip)
        except PermissionError:
            print("[-] Permission denied: iptables requires root/sudo privileges. Falling back to dry-run.", file=sys.stderr)
            self.dry_run = True
            return self.block_ip(ip, reason, severity)
        except FileNotFoundError:
            print("[-] iptables binary not found. Falling back to simulation mode.", file=sys.stderr)
            self.dry_run = True
            return self.block_ip(ip, reason, severity)

        return False

    def unblock_ip(self, ip: str) -> bool:
        """Removes an IP address from the firewall blocklist."""
        print(f"[*] Requesting unblock for IP: {ip}")
        if self.dry_run:
            if ip in self.blocked_ips:
                self.blocked_ips.remove(ip)
            self.log_audit_event("UNBLOCK", ip, "Manual or automated unblock", 0)
            print(f"[+] [DRY-RUN] IP {ip} removed from simulated blocklist.")
            return True

        try:
            unblock_cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
            res = subprocess.run(unblock_cmd, capture_output=True, text=True)
            if res.returncode == 0:
                if ip in self.blocked_ips:
                    self.blocked_ips.remove(ip)
                self.log_audit_event("UNBLOCK", ip, "Manual unblock", 0)
                print(f"[+] Firewall updated: IP {ip} unblocked.")
                return True
            else:
                print(f"[-] Failed to unblock {ip}: {res.stderr.strip()}", file=sys.stderr)
        except Exception as e:
            print(f"[-] Error executing unblock: {e}", file=sys.stderr)
        return False

    def evaluate_alert(self, alert_entry: dict):
        """Analyzes an alert record and triggers response if criteria are met."""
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
        # 1. Severity 1 (Critical / Exploit Attempt / Brute-force burst) -> Immediate Block
        # 2. Repeated alerts exceeding frequency limit within window -> Threshold Block
        if severity == 1:
            self.block_ip(src_ip, f"Critical Severity Alert: {signature}", severity)
        elif len(self.ip_tracker[src_ip]) >= self.frequency_limit:
            self.block_ip(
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
        print(f"[*] Total blocked addresses active: {len(self.blocked_ips)}")

    def follow_log_realtime(self):
        """Continuously tails the log file for incoming real-time alerts."""
        if not os.path.exists(self.log_path):
            print(f"[*] Waiting for log file to be created: {self.log_path}")
            while not os.path.exists(self.log_path):
                time.sleep(1)

        print(f"[*] Real-time intrusion monitoring active on: {self.log_path}")
        print("[*] Press Ctrl+C to terminate.")

        with open(self.log_path, "r", encoding="utf-8") as f:
            # Seek to end of file to read only new alerts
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
        description="Automated Incident Response Daemon for Network Intrusion Detection"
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
        metavar="IP",
        help="Unblock a specific IP address from the firewall and audit log"
    )
    return parser.parse_args()


def main():
    args = parse_arguments()

    # Fallback to sample log if primary does not exist and batch is requested
    target_log = args.log
    if not os.path.exists(target_log) and os.path.exists(FALLBACK_LOG_PATH) and args.batch:
        print(f"[*] Primary log not found. Falling back to sample dataset: {FALLBACK_LOG_PATH}")
        target_log = FALLBACK_LOG_PATH

    # Check privileges if live mitigation requested
    dry_run = args.dry_run
    if not dry_run and os.geteuid() != 0:
        print("[!] Warning: Not running as root (UID != 0). Automatically enabling dry-run mode.")
        dry_run = True

    responder = ThreatResponder(log_path=target_log, dry_run=dry_run)

    if args.unblock:
        responder.unblock_ip(args.unblock)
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
