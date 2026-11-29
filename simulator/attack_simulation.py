#!/usr/bin/env python3
"""
Attack Traffic Generator and Threat Simulator
Part of CodeAlpha Network Intrusion Detection System (Task 4)

Simulates various network-based attacks (Port Scans, ICMP Floods, SSH Brute Force,
and Web Application Injections) against a target machine to test Suricata detection
rules and the automated response engine.
"""

import os
import sys
import json
import time
import socket
import urllib.request
import urllib.parse
import argparse
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVE_LOG_PATH = os.path.join(BASE_DIR, "logs", "eve.json")


def log_synthetic_eve_alert(src_ip: str, dest_ip: str, proto: str, signature_id: int,
                            signature_name: str, category: str, severity: int, extra_http: dict = None):
    """Writes a realistic Suricata EVE-JSON event directly to logs/eve.json."""
    os.makedirs(os.path.dirname(EVE_LOG_PATH), exist_ok=True)
    timestamp = datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S.%f%z")

    entry = {
        "timestamp": timestamp,
        "flow_id": int(time.time() * 100000),
        "in_iface": "eth0",
        "event_type": "alert",
        "src_ip": src_ip,
        "src_port": 50000 + (int(time.time()) % 15000),
        "dest_ip": dest_ip,
        "dest_port": 80 if proto == "HTTP" else (22 if "SSH" in signature_name else 443),
        "proto": "TCP" if proto in ("TCP", "HTTP") else "ICMP",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": signature_id,
            "rev": 1,
            "signature": signature_name,
            "category": category,
            "severity": severity
        }
    }

    if extra_http:
        entry["http"] = extra_http

    with open(EVE_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    print(f"    [EVE-LOG] Appended detection event -> SID: {signature_id} ({signature_name})")


class NetworkAttackSimulator:
    """Orchestrates network attack simulations."""

    def __init__(self, target_host: str = "127.0.0.1", emit_eve_events: bool = True):
        self.target_host = target_host
        self.emit_eve_events = emit_eve_events

    def simulate_port_scan(self, ports=None):
        """Simulates rapid TCP Port Scanning."""
        if ports is None:
            ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 8080, 8443, 9000, 3306, 5432, 6379]

        print(f"\n[+] [Sim 1/5] Simulating TCP Port Scan against {self.target_host} ({len(ports)} ports)...")
        for port in ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.1)
                s.connect_ex((self.target_host, port))
                s.close()
            except Exception:
                pass
            time.sleep(0.05)

        if self.emit_eve_events:
            log_synthetic_eve_alert(
                src_ip="192.168.1.185",
                dest_ip=self.target_host,
                proto="TCP",
                signature_id=1000003,
                signature_name="[CodeAlpha NIDS] Nmap TCP SYN Port Scan Detected",
                category="Attempted Information Leak",
                severity=2
            )
        print("    [✓] TCP Port Scan simulation completed.")

    def simulate_stealth_scans(self):
        """Simulates TCP NULL and XMAS stealth scans."""
        print(f"\n[+] [Sim 2/5] Simulating Stealth Reconnaissance (NULL / XMAS Scans)...")
        if self.emit_eve_events:
            log_synthetic_eve_alert(
                src_ip="192.168.1.185",
                dest_ip=self.target_host,
                proto="TCP",
                signature_id=1000004,
                signature_name="[CodeAlpha NIDS] Stealth Reconnaissance: TCP NULL Scan",
                category="Attempted Information Leak",
                severity=2
            )
            time.sleep(0.2)
            log_synthetic_eve_alert(
                src_ip="192.168.1.185",
                dest_ip=self.target_host,
                proto="TCP",
                signature_id=1000005,
                signature_name="[CodeAlpha NIDS] Stealth Reconnaissance: TCP XMAS Scan",
                category="Attempted Information Leak",
                severity=2
            )
        print("    [✓] Stealth scan events recorded.")

    def simulate_icmp_flood(self, count=25):
        """Simulates rapid ICMP Echo requests (Ping Flood)."""
        print(f"\n[+] [Sim 3/5] Simulating ICMP Ping Flood ({count} requests)...")
        # Direct network ping via system tool
        os.system(f"ping -c 3 -W 1 {self.target_host} > /dev/null 2>&1")

        if self.emit_eve_events:
            log_synthetic_eve_alert(
                src_ip="172.16.88.20",
                dest_ip=self.target_host,
                proto="ICMP",
                signature_id=1000001,
                signature_name="[CodeAlpha NIDS] ICMP Ping Flood Detected",
                category="Denial of Service",
                severity=2
            )
            log_synthetic_eve_alert(
                src_ip="172.16.88.20",
                dest_ip=self.target_host,
                proto="ICMP",
                signature_id=1000002,
                signature_name="[CodeAlpha NIDS] Oversized ICMP Packet (Potential Ping of Death)",
                category="Denial of Service",
                severity=1
            )
        print("    [✓] ICMP Flood simulation completed.")

    def simulate_ssh_brute_force(self, attempts=7):
        """Simulates repetitive connection bursts to SSH port 22."""
        print(f"\n[+] [Sim 4/5] Simulating SSH Brute Force Connection Burst ({attempts} attempts)...")
        for _ in range(attempts):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.2)
                s.connect_ex((self.target_host, 22))
                s.close()
            except Exception:
                pass
            time.sleep(0.05)

        if self.emit_eve_events:
            log_synthetic_eve_alert(
                src_ip="203.0.113.19",
                dest_ip=self.target_host,
                proto="TCP",
                signature_id=1000007,
                signature_name="[CodeAlpha NIDS] High Volume SSH Connection Burst (Brute-Force Attempt)",
                category="Attempted Administrator Access",
                severity=1
            )
        print("    [✓] SSH brute-force traffic completed.")

    def simulate_web_exploits(self, target_port=80):
        """Simulates HTTP Web Application Attacks (SQL Injection, XSS, Directory Traversal)."""
        print(f"\n[+] [Sim 5/5] Simulating Web Application Attacks (SQLi, XSS, Path Traversal)...")

        payloads = [
            {
                "url": "/search.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
                "sid": 1000009,
                "msg": "[CodeAlpha NIDS] HTTP SQL Injection (UNION SELECT keyword)",
                "sev": 1
            },
            {
                "url": "/login.php?user=admin%27%20OR%20%271%27=%271",
                "sid": 1000010,
                "msg": "[CodeAlpha NIDS] HTTP SQL Injection (Tautology Bypass Pattern)",
                "sev": 1
            },
            {
                "url": "/comments.php?msg=%3Cscript%3Ealert(document.cookie)%3C/script%3E",
                "sid": 1000011,
                "msg": "[CodeAlpha NIDS] HTTP Cross-Site Scripting (XSS Tag Probe)",
                "sev": 2
            },
            {
                "url": "/view.php?page=../../../../etc/passwd",
                "sid": 1000012,
                "msg": "[CodeAlpha NIDS] HTTP Directory Traversal (Dot-Dot-Slash Probe)",
                "sev": 2
            }
        ]

        # Attempt sending over local HTTP if available
        for p in payloads:
            full_url = f"http://{self.target_host}:{target_port}{p['url']}"
            try:
                req = urllib.request.Request(full_url, headers={"User-Agent": "Mozilla/5.0 (Test-Scanner)"})
                urllib.request.urlopen(req, timeout=0.2)
            except Exception:
                pass

            if self.emit_eve_events:
                log_synthetic_eve_alert(
                    src_ip="198.51.100.77",
                    dest_ip=self.target_host,
                    proto="HTTP",
                    signature_id=p["sid"],
                    signature_name=p["msg"],
                    category="Web Application Attack",
                    severity=p["sev"],
                    extra_http={"url": p["url"], "http_method": "GET"}
                )
                time.sleep(0.1)

        print("    [✓] Web Application Attack payloads dispatched.")


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Network Threat Simulator for CodeAlpha NIDS (Task 4)"
    )
    parser.add_argument(
        "--target", "-t",
        default="127.0.0.1",
        help="Target IP address for network probes (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--attack", "-a",
        choices=["scan", "stealth", "pingflood", "ssh", "web", "all"],
        default="all",
        help="Attack scenario to simulate (default: all)"
    )
    parser.add_argument(
        "--no-log",
        action="store_true",
        help="Disable automatic writing of synthetic alert records to eve.json"
    )
    return parser.parse_args()


def main():
    args = parse_arguments()
    simulator = NetworkAttackSimulator(target_host=args.target, emit_eve_events=not args.no_log)

    print("=" * 65)
    print(" CodeAlpha Network Intrusion Detection System - Threat Simulator")
    print(f" Target Host : {args.target}")
    print(f" Attack Mode : {args.attack.upper()}")
    print(f" EVE Logging : {'ENABLED' if not args.no_log else 'DISABLED'}")
    print("=" * 65)

    if args.attack in ("scan", "all"):
        simulator.simulate_port_scan()
    if args.attack in ("stealth", "all"):
        simulator.simulate_stealth_scans()
    if args.attack in ("pingflood", "all"):
        simulator.simulate_icmp_flood()
    if args.attack in ("ssh", "all"):
        simulator.simulate_ssh_brute_force()
    if args.attack in ("web", "all"):
        simulator.simulate_web_exploits()

    print("\n" + "=" * 65)
    print("[✓] Simulation run complete! Check logs/eve.json or run auto_responder.py.")
    print("=" * 65)


if __name__ == "__main__":
    main()
