#!/usr/bin/env python3
"""
Stateful Intrusion Prevention Jail & Policy Manager
Part of CodeAlpha Network Intrusion Detection System (Task 4)

Implements dynamic fail2ban-style progressive quarantine:
- Exponential backoff penalty tiers (Temporary -> Extended -> Permanent)
- Background TTL reaper daemon to auto-expire elapsed firewall bans
- Subnet CIDR aggregation (/24 range defense against distributed scans)
- Real-time JSON state export for SOC dashboards and CLI operators
"""

import os
import sys
import json
import time
import ipaddress
import threading
import subprocess
from datetime import datetime
from collections import defaultdict

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUDIT_LOG_PATH = os.path.join(BASE_DIR, "logs", "blocked_ips.log")
JAIL_STATE_PATH = os.path.join(BASE_DIR, "logs", "jail_state.json")

# Default Quarantine Tiers (in seconds)
TIER_1_TTL = 300       # 5 minutes (First offense / reconnaissance)
TIER_2_TTL = 1800      # 30 minutes (Repeated offense / high severity)
TIER_3_TTL = 0         # 0 indicates Permanent / Indefinite drop


class JailRecord:
    """Represents the quarantine state of a single IP or CIDR block."""

    def __init__(self, target: str, strikes: int, tier: int, ttl_seconds: int,
                 reason: str, is_subnet: bool = False):
        self.target = target
        self.strikes = strikes
        self.tier = tier
        self.ttl_seconds = ttl_seconds
        self.banned_at = time.time()
        self.expires_at = (self.banned_at + ttl_seconds) if ttl_seconds > 0 else 0
        self.reason = reason
        self.is_subnet = is_subnet
        self.active = True

    def is_expired(self) -> bool:
        if self.ttl_seconds == 0:
            return False  # Permanent ban
        return time.time() >= self.expires_at

    def remaining_seconds(self) -> int:
        if self.ttl_seconds == 0:
            return -1  # Indefinite
        rem = int(self.expires_at - time.time())
        return max(0, rem)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "strikes": self.strikes,
            "tier": f"Tier {self.tier}" if self.tier < 3 else "Tier 3 (Permanent)",
            "banned_at": datetime.fromtimestamp(self.banned_at).isoformat(),
            "expires_at": datetime.fromtimestamp(self.expires_at).isoformat() if self.expires_at > 0 else "Indefinite",
            "remaining_seconds": self.remaining_seconds(),
            "reason": self.reason,
            "is_subnet": self.is_subnet,
            "active": self.active
        }


class StatefulJailManager:
    """Orchestrates stateful firewall mitigation, expiration, and subnet defense."""

    def __init__(self, dry_run: bool = False, whitelist: set = None, subnet_threshold: int = 3):
        self.dry_run = dry_run
        self.whitelist = whitelist or {"127.0.0.1", "::1", "192.168.1.1", "10.0.0.1"}
        self.subnet_threshold = subnet_threshold

        self.records = {}  # target (str) -> JailRecord
        self.strike_counter = defaultdict(int)  # target -> count
        self.subnet_tracker = defaultdict(set)  # subnet -> {ip1, ip2, ...}
        self.lock = threading.Lock()

        # Start background TTL reaper daemon
        self.reaper_thread = threading.Thread(target=self._reaper_loop, daemon=True)
        self.reaper_thread.start()

    def _get_subnet_24(self, ip_str: str) -> str:
        """Calculates /24 network address for IPv4."""
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.version == 4:
                network = ipaddress.ip_network(f"{ip_str}/24", strict=False)
                return str(network)
        except ValueError:
            pass
        return ""

    def log_audit_event(self, action: str, target: str, reason: str, strikes: int, tier: int, ttl: int):
        """Appends structured audit record to disk."""
        os.makedirs(os.path.dirname(AUDIT_LOG_PATH), exist_ok=True)
        timestamp = datetime.now().isoformat()
        entry = (
            f"TIMESTAMP={timestamp} | ACTION={action} | TARGET={target} | "
            f"STRIKES={strikes} | TIER={tier} | TTL={ttl} | "
            f"REASON={reason} | DRY_RUN={self.dry_run}\n"
        )
        with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(entry)

    def export_state_json(self):
        """Serializes current jail table to JSON for live consumption."""
        os.makedirs(os.path.dirname(JAIL_STATE_PATH), exist_ok=True)
        with self.lock:
            state = [r.to_dict() for r in self.records.values() if r.active]
        with open(JAIL_STATE_PATH, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)

    def execute_firewall_drop(self, target: str) -> bool:
        """Applies iptables DROP rule or logs dry-run output."""
        if self.dry_run:
            print(f"    [JAIL/DRY-RUN] Simulating block: iptables -I INPUT 1 -s {target} -j DROP")
            return True

        try:
            check_cmd = ["iptables", "-C", "INPUT", "-s", target, "-j", "DROP"]
            if subprocess.run(check_cmd, capture_output=True).returncode != 0:
                cmd = ["iptables", "-I", "INPUT", "1", "-s", target, "-j", "DROP"]
                res = subprocess.run(cmd, capture_output=True, text=True)
                if res.returncode == 0:
                    print(f"[+] Firewall updated: Dropping all traffic from {target}")
                    return True
                else:
                    print(f"[-] iptables error: {res.stderr.strip()}", file=sys.stderr)
            else:
                return True
        except Exception as e:
            print(f"[-] Firewall execution failed: {e}", file=sys.stderr)
        return False

    def execute_firewall_unban(self, target: str) -> bool:
        """Removes iptables DROP rule upon quarantine expiry."""
        if self.dry_run:
            print(f"    [JAIL/DRY-RUN] Simulating unban: iptables -D INPUT -s {target} -j DROP")
            return True

        try:
            cmd = ["iptables", "-D", "INPUT", "-s", target, "-j", "DROP"]
            res = subprocess.run(cmd, capture_output=True, text=True)
            return res.returncode == 0
        except Exception as e:
            print(f"[-] Failed to execute unban: {e}", file=sys.stderr)
            return False

    def jail_host(self, ip: str, reason: str, severity: int) -> bool:
        """Enforces tiered quarantine policy and checks for subnet aggregation."""
        if ip in self.whitelist:
            return False

        with self.lock:
            # Check if host is already under active permanent ban
            if ip in self.records and self.records[ip].active and self.records[ip].ttl_seconds == 0:
                return False

            self.strike_counter[ip] += 1
            strikes = self.strike_counter[ip]

            # Determine Tier and TTL
            if severity == 1 and strikes == 1:
                tier = 2
                ttl = TIER_2_TTL
            elif strikes == 1:
                tier = 1
                ttl = TIER_1_TTL
            elif strikes == 2:
                tier = 2
                ttl = TIER_2_TTL
            else:
                tier = 3
                ttl = TIER_3_TTL

            print(f"\n[!] JAIL ENFORCEMENT: {ip}")
            print(f"    Strikes  : {strikes} | Assigned: Tier {tier} ({'Permanent' if ttl == 0 else f'{ttl}s TTL'})")
            print(f"    Trigger  : {reason}")

            # Apply firewall drop
            self.execute_firewall_drop(ip)

            record = JailRecord(
                target=ip,
                strikes=strikes,
                tier=tier,
                ttl_seconds=ttl,
                reason=reason,
                is_subnet=False
            )
            self.records[ip] = record
            self.log_audit_event("BLOCK", ip, reason, strikes, tier, ttl)

            # Subnet /24 Aggregation Defense
            subnet = self._get_subnet_24(ip)
            if subnet and subnet not in self.records:
                self.subnet_tracker[subnet].add(ip)
                if len(self.subnet_tracker[subnet]) >= self.subnet_threshold:
                    escalation_reason = (
                        f"Subnet Escalation: {len(self.subnet_tracker[subnet])} distinct "
                        f"attacking hosts detected from {subnet}"
                    )
                    print(f"\n[🚨] SUBNET ESCALATION DETECTED: {subnet}")
                    print(f"    Mitigating entire /24 range against coordinated distributed attack.")
                    self.execute_firewall_drop(subnet)
                    sub_record = JailRecord(
                        target=subnet,
                        strikes=len(self.subnet_tracker[subnet]),
                        tier=3,
                        ttl_seconds=TIER_2_TTL,  # 30 min subnet quarantine
                        reason=escalation_reason,
                        is_subnet=True
                    )
                    self.records[subnet] = sub_record
                    self.log_audit_event("BLOCK_SUBNET", subnet, escalation_reason, 3, 3, TIER_2_TTL)

        self.export_state_json()
        return True

    def _reaper_loop(self):
        """Continuously reaps expired bans and restores firewall integrity."""
        while True:
            time.sleep(5)
            expired_targets = []
            with self.lock:
                for target, record in self.records.items():
                    if record.active and record.is_expired():
                        expired_targets.append(target)

            for target in expired_targets:
                with self.lock:
                    record = self.records[target]
                    record.active = False
                    print(f"\n[✓] QUARANTINE EXPIRED: Releasing target {target}")
                    self.execute_firewall_unban(target)
                    self.log_audit_event(
                        "UNBLOCK_EXPIRED",
                        target,
                        "TTL window expired cleanly",
                        record.strikes,
                        record.tier,
                        0
                    )
                self.export_state_json()
