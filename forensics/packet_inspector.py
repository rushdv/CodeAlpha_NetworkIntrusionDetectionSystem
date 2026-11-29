#!/usr/bin/env python3
"""
Deep Packet Forensics & MITRE ATT&CK Enrichment Engine
Part of CodeAlpha Network Intrusion Detection System (Task 4)

Provides:
- Standard Wireshark/tcpdump Hex/ASCII packet payload disassembly
- Mathematical Shannon Entropy calculation for shellcode/encryption detection
- Automated enrichment of Suricata EVE-JSON events with MITRE ATT&CK taxonomy
"""

import os
import sys
import math
import json
import base64
from typing import Dict, Any, Tuple

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MITRE_MAP_PATH = os.path.join(BASE_DIR, "rules", "mitre_mapping.json")

# Cached MITRE mapping table
_MITRE_CACHE = None


def load_mitre_mapping() -> Dict[str, Any]:
    """Loads and caches the MITRE ATT&CK SID taxonomy."""
    global _MITRE_CACHE
    if _MITRE_CACHE is None:
        if os.path.exists(MITRE_MAP_PATH):
            try:
                with open(MITRE_MAP_PATH, "r", encoding="utf-8") as f:
                    _MITRE_CACHE = json.load(f).get("mappings", {})
            except Exception:
                _MITRE_CACHE = {}
        else:
            _MITRE_CACHE = {}
    return _MITRE_CACHE


def format_hex_ascii_dump(data: bytes, bytes_per_line: int = 16) -> str:
    """Formats raw byte buffer into canonical Wireshark / tcpdump -XX hex layout."""
    if not data:
        return "[Empty Payload Buffer]"

    lines = []
    length = len(data)

    for offset in range(0, length, bytes_per_line):
        chunk = data[offset:offset + bytes_per_line]

        # Hex representation split into two 8-byte blocks
        hex_bytes = [f"{b:02x}" for b in chunk]
        if len(hex_bytes) > 8:
            hex_part = " ".join(hex_bytes[:8]) + "  " + " ".join(hex_bytes[8:])
        else:
            hex_part = " ".join(hex_bytes)

        # Pad hex part to align ASCII column
        hex_col_width = (bytes_per_line * 3) + 1
        hex_part = hex_part.ljust(hex_col_width)

        # ASCII representation (printable characters only)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)

        lines.append(f"{offset:04x}   {hex_part}  {ascii_part}")

    return "\n".join(lines)


def calculate_shannon_entropy(data: bytes) -> float:
    """
    Computes Shannon Entropy of payload bytes:
    H(X) = -sum(p(x) * log2(p(x)))
    Values approaching 8.0 denote high randomness (encryption/compression/shellcode).
    """
    if not data:
        return 0.0

    entropy = 0.0
    length = len(data)
    frequencies = {}

    for b in data:
        frequencies[b] = frequencies.get(b, 0) + 1

    for count in frequencies.values():
        p_x = count / length
        entropy -= p_x * math.log2(p_x)

    return round(entropy, 3)


def generate_simulated_packet_bytes(event: Dict[str, Any]) -> bytes:
    """Reconstructs realistic packet byte payloads from alert metadata when raw pcap is absent."""
    http_data = event.get("http", {})
    proto = event.get("proto", "TCP")
    sid = str(event.get("alert", {}).get("signature_id", 0))

    if "url" in http_data:
        url = http_data.get("url", "/")
        method = http_data.get("http_method", "GET")
        host = http_data.get("hostname", "192.168.1.50")
        raw = f"{method} {url} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Security-Scanner)\r\nAccept: */*\r\n\r\n"
        return raw.encode("utf-8")

    if proto == "ICMP":
        if sid == "1000002":
            # Oversized Ping of Death pattern (1200 bytes of repeated pattern)
            return (b"\x08\x00\x4d\x5b\x00\x01\x00\x01" + b"X" * 1200)
        return b"\x08\x00\x4d\x5b\x00\x01\x00\x01" + b"abcdefghijklmnopqrstuvwabcdefghi"

    if proto == "TCP":
        if "SSH" in event.get("alert", {}).get("signature", ""):
            return b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n\x00\x00\x01\x24\x0a\x14\x3f"
        # TCP SYN Header representation
        return b"\x14\xeb\x00\x50\x00\x00\x00\x00\x00\x00\x00\x00\x50\x02\x20\x00\x91\x22\x00\x00"

    return b"\x00\x00\x00\x00\x00\x00\x00\x00"


def enrich_alert_with_forensics(event: Dict[str, Any]) -> Dict[str, Any]:
    """Appends MITRE taxonomy and raw packet heuristics to alert dictionary."""
    mitre_db = load_mitre_mapping()
    alert_meta = event.get("alert", {})
    sid = str(alert_meta.get("signature_id", 0))

    mitre_info = mitre_db.get(sid, {
        "tactic_id": "TA0043",
        "tactic": "Reconnaissance",
        "technique_id": "T1595",
        "technique": "Active Scanning",
        "severity_score": 5.0,
        "description": "General suspicious network traffic."
    })

    # Extract or reconstruct packet payload
    raw_payload_bytes = None
    if "payload" in event:
        try:
            raw_payload_bytes = base64.b64decode(event["payload"])
        except Exception:
            pass

    if not raw_payload_bytes:
        raw_payload_bytes = generate_simulated_packet_bytes(event)

    hex_dump = format_hex_ascii_dump(raw_payload_bytes)
    entropy = calculate_shannon_entropy(raw_payload_bytes)

    event["forensics"] = {
        "mitre_tactic": mitre_info.get("tactic"),
        "mitre_tactic_id": mitre_info.get("tactic_id"),
        "mitre_technique": mitre_info.get("technique"),
        "mitre_technique_id": mitre_info.get("technique_id"),
        "cvss_base_score": mitre_info.get("severity_score"),
        "payload_length_bytes": len(raw_payload_bytes),
        "shannon_entropy": entropy,
        "is_high_entropy": entropy >= 7.0,
        "hex_dump": hex_dump
    }

    return event
