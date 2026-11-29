# Network Intrusion Detection & Prevention System (NIDS / IPS)

![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-red.svg)
![Task](https://img.shields.io/badge/CodeAlpha-Task%2004-blue.svg)
![Engine](https://img.shields.io/badge/Engine-Suricata%207.x-orange.svg)
![Taxonomy](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK%20v14-purple.svg)
![Defense](https://img.shields.io/badge/Mitigation-Stateful%20Jail%20IPS-green.svg)
![Forensics](https://img.shields.io/badge/Analysis-Hex%20Disassembly%20%26%20Entropy-blue.svg)

An enterprise-grade **Network Intrusion Detection System (NIDS)** and **Intrusion Prevention System (IPS)** engineered for the **CodeAlpha Cybersecurity Internship Program (Task 4)**. 

Beyond standard signature matching, this system incorporates:
1. **Suricata 7.x Inspection Engine** with 12 custom intrusion signatures.
2. **Stateful Progressive Quarantine (Fail2ban-style Jail)** featuring exponential backoff tiers, background TTL reapers, and `/24` subnet defense.
3. **Deep Packet Forensics & Shannon Entropy Analyzer** generating Wireshark-grade Hex/ASCII disassemblies.
4. **MITRE ATT&CK Framework Taxonomy Alignment** mapping all alerts to enterprise tactics and techniques.
5. **Dual Interface**: A raw terminal operator console (`nids_console.py`) for security engineers, and a high-density **Streamlit SOC Threat Monitoring Dashboard** (`app.py`).

---

## Table of Contents
- [System Architecture](#system-architecture)
- [Enterprise Capabilities](#enterprise-capabilities)
  - [1. Stateful Progressive IPS Jail](#1-stateful-progressive-ips-jail)
  - [2. Deep Packet Forensics & Shannon Entropy](#2-deep-packet-forensics--shannon-entropy)
  - [3. MITRE ATT&CK Taxonomy Mapping](#3-mitre-attck-taxonomy-mapping)
- [Repository Structure](#repository-structure)
- [Detection Rules & MITRE Catalog](#detection-rules--mitre-catalog)
- [Installation & Quickstart](#installation--quickstart)
- [Execution & Usage Guide](#execution--usage-guide)
  - [1. Stateful IPS Auto-Responder](#1-stateful-ips-auto-responder)
  - [2. Raw Terminal Operator Console](#2-raw-terminal-operator-console)
  - [3. Attack Traffic Generator](#3-attack-traffic-generator)
  - [4. Interactive SOC Dashboard](#4-interactive-soc-dashboard)
- [Demonstration & Submission Guide](#demonstration--submission-guide)
- [License](#license)

---

## System Architecture

```mermaid
flowchart TD
    subgraph Ingestion["1. Network Ingestion Layer"]
        LiveNIC["Live Network Interface\n(e.g., eth0 / wlan0)"]
        Simulator["Threat Simulator\n(simulator/attack_simulation.py)"]
    end

    subgraph Inspection["2. Signature & Heuristics Engine"]
        Suricata["Suricata Engine\n(config/suricata.yaml)"]
        LocalRules["Custom Signatures\n(rules/local.rules)"]
        Suricata --- LocalRules
    end

    subgraph Telemetry["3. Telemetry Stream"]
        EVE["EVE-JSON Telemetry\n(logs/eve.json)"]
    end

    subgraph Forensics["4. Deep Forensics & MITRE Taxonomy"]
        Dissector["Hex/ASCII Disassembly & Shannon Entropy\n(forensics/packet_inspector.py)"]
        MitreMap["MITRE ATT&CK Matrix\n(rules/mitre_mapping.json)"]
        EVE --> Dissector
        Dissector --- MitreMap
    end

    subgraph IPS["5. Stateful Jail & Mitigation Engine"]
        AutoResp["Threat Responder\n(response_engine/auto_responder.py)"]
        JailMgr["Progressive Jail Engine\n(response_engine/jail_manager.py)"]
        IPTables["Firewall Drop Rule\n(iptables -I INPUT -s <IP> -j DROP)"]
        Reaper["TTL Reaper Daemon\n(Auto-Unban on Expiry)"]
        JailState["Jail State Export\n(logs/jail_state.json)"]
        
        EVE --> AutoResp
        AutoResp --> JailMgr
        JailMgr --> IPTables
        JailMgr --> Reaper
        JailMgr --> JailState
    end

    subgraph Operations["6. Dual Operator Interface"]
        CLI["Terminal Operator Console\n(operator/nids_console.py)"]
        SOC["Interactive SOC Dashboard\n(dashboard/app.py)"]
        
        Dissector --> CLI
        JailState --> CLI
        Dissector --> SOC
        JailState --> SOC
    end

    LiveNIC --> Suricata
    Simulator --> Suricata
    Simulator -.-> EVE
    Suricata --> EVE
```

---

## Enterprise Capabilities

### 1. Stateful Progressive IPS Jail
Static permanent firewall drops present severe risks (e.g. attacker spoofing legitimate services to cause Self-Denial of Service). This system implements a dynamic state machine:
* **Tier 1 (First Reconnaissance Strike):** 300-second (5 min) temporary quarantine.
* **Tier 2 (Repeated Scan / High Severity):** 1,800-second (30 min) extended block.
* **Tier 3 (Persistent Exploit / 3+ Strikes):** Permanent kernel-level firewall drop.
* **Background TTL Reaper Daemon:** Thread periodically scans elapsed quarantines and cleans up firewall rules automatically.
* **Subnet CIDR Aggregation (/24 Defense):** If $\ge 3$ distinct host IPs from the same `/24` subnet attack within a sliding window, the engine escalates to drop the entire subnet block.

### 2. Deep Packet Forensics & Shannon Entropy
When an alert fires, security analysts require payload-level ground truth:
* **Canonical Hex/ASCII Disassembly:** Converts offending packet bytes into 16-byte aligned Wireshark/tcpdump hex view.
* **Shannon Entropy Calculation:**
  $$H(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$
  Calculates bit-per-byte randomness ($0.0 \le H \le 8.0$) to flag encrypted shellcode or obfuscated exploit payloads.

### 3. MITRE ATT&CK Taxonomy Mapping
Every signature rule maps directly to standard MITRE Enterprise Tactics (Initial Access, Execution, Credential Access, Discovery, Impact) and Techniques (e.g., `T1190`, `T1046`, `T1110.001`).

---

## Repository Structure

```plaintext
CodeAlpha_NetworkIntrusionDetectionSystem/
├── config/
│   └── suricata.yaml               # Suricata configuration & EVE output
├── rules/
│   ├── local.rules                 # Custom detection signatures (12 rules)
│   └── mitre_mapping.json          # MITRE ATT&CK taxonomy database
├── response_engine/
│   ├── auto_responder.py           # Real-time alert follower & IPS daemon
│   └── jail_manager.py             # Stateful progressive quarantine & TTL reaper
├── forensics/
│   └── packet_inspector.py         # Hex dumper, Shannon entropy, & MITRE enricher
├── operator/
│   └── nids_console.py             # Raw ANSI terminal operator monitor
├── dashboard/
│   └── app.py                      # Interactive Streamlit SOC monitor
├── simulator/
│   └── attack_simulation.py        # Threat traffic generator
├── logs/
│   ├── sample_eve.json             # Baseline telemetry dataset
│   └── blocked_ips.log             # Mitigation audit trail
├── requirements.txt                # Python dependencies
├── .gitignore                      # Git artifact exclusions
└── README.md                       # Comprehensive documentation
```

---

## Detection Rules & MITRE Catalog

| SID | Attack Signature | Classification | Severity | MITRE Tactic | MITRE Technique |
| :---: | :--- | :--- | :---: | :--- | :--- |
| **1000001** | ICMP Ping Flood | Denial of Service | Medium (2) | Impact | `T1498.001` (Direct Network Flood) |
| **1000002** | Oversized ICMP (Ping of Death) | Potentially Bad Traffic | Critical (1) | Impact | `T1499.001` (OS Exhaustion Flood) |
| **1000003** | Nmap TCP SYN Port Scan | Attempted Recon | Medium (2) | Discovery | `T1046` (Network Service Discovery) |
| **1000004** | Stealth TCP NULL Scan | Attempted Recon | Medium (2) | Discovery | `T1046` (Stealth Null Scan) |
| **1000005** | Stealth TCP XMAS Scan | Attempted Recon | Medium (2) | Discovery | `T1046` (Stealth Xmas Scan) |
| **1000006** | Stealth TCP FIN Scan | Attempted Recon | Medium (2) | Discovery | `T1046` (Stealth FIN Scan) |
| **1000007** | High Volume SSH Connection Burst | Attempted Admin Access | Critical (1) | Credential Access | `T1110.001` (Password Guessing) |
| **1000008** | High Volume FTP Connection Burst | Attempted Admin Access | Critical (1) | Credential Access | `T1110.001` (Password Guessing) |
| **1000009** | HTTP SQLi (UNION SELECT) | Web App Attack | Critical (1) | Initial Access | `T1190` (Exploit Public-Facing App) |
| **1000010** | HTTP SQLi (Boolean Tautology) | Web App Attack | Critical (1) | Initial Access | `T1190` (Exploit Public-Facing App) |
| **1000011** | HTTP Cross-Site Scripting (XSS) | Web App Attack | Medium (2) | Execution | `T1059.007` (JavaScript Injection) |
| **1000012** | HTTP Directory Traversal (../) | Web App Attack | Medium (2) | Discovery | `T1083` (Path Traversal) |

---

## Installation & Quickstart

```bash
# Clone repository
git clone https://github.com/rushdv/CodeAlpha_NetworkIntrusionDetectionSystem.git
cd CodeAlpha_NetworkIntrusionDetectionSystem

# Setup virtual environment
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## Execution & Usage Guide

### 1. Stateful IPS Auto-Responder
Monitors incoming alerts, applies progressive jail quarantine, and expires elapsed bans:
```bash
# Batch mode analysis against existing logs (safe dry-run mode):
python3 response_engine/auto_responder.py --batch --dry-run --log logs/sample_eve.json

# Real-time IPS monitoring daemon:
python3 response_engine/auto_responder.py --log logs/eve.json
```

### 2. Raw Terminal Operator Console
Dedicated ANSI terminal monitor for security analysts:
```bash
# Stream events with full MITRE taxonomy:
python3 operator/nids_console.py --log logs/sample_eve.json

# Stream events with live Hex/ASCII packet disassembly:
python3 operator/nids_console.py --log logs/sample_eve.json --forensics

# View active stateful jail table with remaining TTL countdowns:
python3 operator/nids_console.py --jail
```

### 3. Attack Traffic Generator
Simulates attack scenarios to test detection rules and IPS defense:
```bash
# Dispatch all test vectors (Port scans, Ping flood, SSH burst, Web exploits):
python3 simulator/attack_simulation.py --attack all
```

### 4. Interactive SOC Dashboard
Launches the browser-based security monitor:
```bash
streamlit run dashboard/app.py
```
Access at `http://localhost:8501` to view metrics, MITRE tactic breakdowns, live packet forensics, and active quarantine timers.

---

## Demonstration & Submission Guide

For your **CodeAlpha Internship Submission**:
1. **GitHub Repository**: [CodeAlpha_NetworkIntrusionDetectionSystem](https://github.com/rushdv/CodeAlpha_NetworkIntrusionDetectionSystem).
2. **Video Presentation (2-3 Minutes)**:
   - Highlight the **Stateful Progressive Jail Engine** (TTL Reaper and Subnet Aggregation).
   - Show the **Raw Terminal Operator Console** (`operator/nids_console.py --forensics`).
   - Demonstrate the **Deep Packet Hex/ASCII Disassembly & Shannon Entropy** on the Streamlit dashboard.
   - Run `simulator/attack_simulation.py` live to show instant detection and jail enforcement.
3. **LinkedIn Post**: Tag `@CodeAlpha`, outline the architectural innovations, and share your repository link.

---

## License

Developed for educational and security engineering research under the **CodeAlpha Cybersecurity Internship Program**.
