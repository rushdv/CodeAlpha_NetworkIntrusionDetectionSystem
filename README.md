# Network Intrusion Detection & Prevention System (NIDS / IPS)

![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-red.svg)
![Task](https://img.shields.io/badge/CodeAlpha-Task%2004-blue.svg)
![Engine](https://img.shields.io/badge/Engine-Suricata%207.x-orange.svg)
![Python](https://img.shields.io/badge/Python-3.9%2B-blue.svg)
![Dashboard](https://img.shields.io/badge/UI-Streamlit-red.svg)
![Defense](https://img.shields.io/badge/Mitigation-iptables%20IPS-green.svg)

An enterprise-grade **Network Intrusion Detection System (NIDS)** and **Intrusion Prevention System (IPS)** built as part of the **CodeAlpha Cybersecurity Internship Program (Task 4)**. This project integrates the **Suricata** inspection engine, custom signature detection rules, a Python-driven automated firewall response daemon, an attack simulation generator, and an interactive **Streamlit SOC Threat Monitoring Dashboard**.

---

## 📑 Table of Contents
- [Project Overview](#-project-overview)
- [System Architecture](#-system-architecture)
- [Core Features](#-core-features)
- [Repository Structure](#-repository-structure)
- [Detection Rules Catalog](#-detection-rules-catalog)
- [Installation & Prerequisites](#-installation--prerequisites)
- [Execution & Usage Guide](#-execution--usage-guide)
  - [1. Running the Automated Threat Responder](#1-running-the-automated-threat-responder)
  - [2. Simulating Attack Traffic](#2-simulating-attack-traffic)
  - [3. Launching the SOC Security Dashboard](#3-launching-the-soc-security-dashboard)
  - [4. Running with Live Suricata Daemon](#4-running-with-live-suricata-daemon)
- [Demonstration & LinkedIn Submission Guide](#-demonstration--linkedin-submission-guide)
- [License & Disclaimer](#-license--disclaimer)

---

## 🎯 Project Overview

Modern enterprise networks face continuous automated reconnaissance, denial-of-service floods, credential stuffing, and web application exploit attempts. A passive detector is often not enough; security operations require real-time detection coupled with automated mitigation.

This project delivers:
1. **Network-Based Intrusion Detection**: High-performance packet inspection using Suricata and signature rulesets.
2. **Custom Detection Signatures**: Hand-crafted rules targeting ICMP floods, stealth TCP scans (SYN, NULL, XMAS), SSH brute-force bursts, and Web attacks (SQLi, XSS, Directory Traversal).
3. **Automated Incident Response (IPS)**: Real-time daemon monitoring the Suricata `eve.json` event telemetry, enforcing severity policies, and issuing `iptables` DROP commands to neutralize attackers.
4. **Interactive SOC Dashboard**: A dark-mode security operations dashboard providing threat distribution analytics, top attacker IP breakdowns, and active firewall audit tracking.
5. **Attack Simulator**: A self-contained simulation tool enabling immediate reproduction and demonstration of attacks without requiring an external multi-machine lab.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    subgraph TrafficSource["1. Network Traffic Source"]
        LiveTraffic["Live Network Interface\n(e.g., eth0 / wlan0)"]
        Simulator["Attack Simulator\n(simulator/attack_simulation.py)"]
    end

    subgraph InspectionEngine["2. Detection & Inspection Engine"]
        Suricata["Suricata NIDS Engine\n(config/suricata.yaml)"]
        CustomRules["Custom Signatures\n(rules/local.rules)"]
        Suricata --- CustomRules
    end

    subgraph TelemetryLogs["3. Telemetry & Log Output"]
        EVE["Extensible Event Format\n(logs/eve.json)"]
        FastLog["Fast Alert Log\n(logs/fast.log)"]
    end

    subgraph DefenseLayer["4. Automated Defense (IPS)"]
        Responder["Automated Threat Responder\n(response_engine/auto_responder.py)"]
        IPTables["Firewall Drop Rule\n(iptables -I INPUT -s <IP> -j DROP)"]
        AuditLog["Mitigation Audit Trail\n(logs/blocked_ips.log)"]
    end

    subgraph VisualizationLayer["5. SOC Monitoring Dashboard"]
        StreamlitApp["Interactive SOC Dashboard\n(dashboard/app.py)"]
    end

    LiveTraffic -->|Packet Stream| Suricata
    Simulator -->|Simulated Probes & Alerts| Suricata
    Simulator -.->|Direct Synthetic Telemetry| EVE

    Suricata -->|Alert Events| EVE
    Suricata -->|Text Alerts| FastLog

    EVE -->|Real-Time Tail| Responder
    Responder -->|Trigger Block| IPTables
    Responder -->|Log Action| AuditLog

    EVE -->|Data Ingestion| StreamlitApp
    AuditLog -->|Active Bans| StreamlitApp
```

---

## ✨ Core Features

* **Custom Suricata Ruleset (`local.rules`)**:
  - Covers multi-layer threats from Layer 3/4 network scans to Layer 7 application exploits.
  - Granular thresholding and event rate limiting to prevent false positives.
* **Intelligent Auto-Responder (`auto_responder.py`)**:
  - Automated threat evaluation engine based on severity levels and frequency windows.
  - Whitelist safeguard to protect internal gateways, loopback, and critical infrastructure.
  - Non-destructive `dry-run` simulation mode for unprivileged test runs.
  - Full audit logging with IP tracking, timestamps, reasons, and unblock capabilities.
* **Multi-Vector Threat Simulator (`attack_simulation.py`)**:
  - Generates SYN scans, NULL scans, XMAS scans, ICMP floods, SSH bursts, and HTTP exploit payloads.
* **Streamlit SOC Operations Dashboard (`app.py`)**:
  - Key Performance Indicators (Total alerts, Critical threats, Unique malicious IPs, Firewall drops).
  - Plotly-powered threat severity donut chart, top attacker IP rankings, and protocol breakdown.
  - Interactive searchable alert log with multi-select severity and protocol filters.
  - Active firewall ban list table with mitigation status.

---

## 📂 Repository Structure

```plaintext
CodeAlpha_NetworkIntrusionDetectionSystem/
├── config/
│   └── suricata.yaml               # Suricata engine configuration & EVE-JSON settings
├── rules/
│   └── local.rules                 # Custom NIDS signature definitions
├── response_engine/
│   └── auto_responder.py           # Automated incident response daemon (IPS)
├── simulator/
│   └── attack_simulation.py        # Threat & attack traffic generator
├── dashboard/
│   └── app.py                      # Streamlit SOC monitoring dashboard
├── logs/
│   ├── sample_eve.json             # Baseline demonstration telemetry dataset
│   └── blocked_ips.log             # Firewall action audit log
├── requirements.txt                # Python dependencies
├── .gitignore                      # Git exclusion rules for runtime logs
└── README.md                       # Complete technical documentation
```

---

## 🔍 Detection Rules Catalog

The custom rules located in [`rules/local.rules`](rules/local.rules) include:

| SID | Attack Vector | Detection Signature | Classification | Severity |
| :---: | :--- | :--- | :--- | :---: |
| **1000001** | ICMP Flood | Rapid Echo requests exceeding 20 pkts/5s | Denial of Service | Medium (2) |
| **1000002** | Ping of Death | Oversized ICMP payload (`dsize > 1000`) | Potentially Bad Traffic | Critical (1) |
| **1000003** | Port Scanning | Nmap TCP SYN scan burst (>15 ports/3s) | Attempted Information Leak | Medium (2) |
| **1000004** | Stealth Scan | TCP NULL scan (no flags set) | Attempted Information Leak | Medium (2) |
| **1000005** | Stealth Scan | TCP XMAS scan (FIN, PUSH, URG flags) | Attempted Information Leak | Medium (2) |
| **1000006** | Stealth Scan | TCP FIN scan | Attempted Information Leak | Medium (2) |
| **1000007** | Brute Force | High-frequency SSH connection attempts | Attempted Administrator Access | Critical (1) |
| **1000008** | Brute Force | High-frequency FTP connection attempts | Attempted Administrator Access | Critical (1) |
| **1000009** | SQL Injection | HTTP URI contains `UNION SELECT` | Web Application Attack | Critical (1) |
| **1000010** | SQL Injection | Boolean tautology bypass (`' OR '1'='1`) | Web Application Attack | Critical (1) |
| **1000011** | Cross-Site Scripting | `<script>` tag or encoded tag in HTTP URI | Web Application Attack | Medium (2) |
| **1000012** | Path Traversal | Directory traversal pattern (`../`) in URI | Web Application Attack | Medium (2) |

---

## 📦 Installation & Prerequisites

### 1. Operating System
- Linux (Fedora, Ubuntu, Debian, Arch, or CentOS/RHEL).

### 2. Install Suricata (Optional for live capture, or use sample logs)
```bash
# On Fedora / RHEL:
sudo dnf install -y suricata

# On Ubuntu / Debian:
sudo apt update && sudo apt install -y suricata
```

### 3. Install Python Dependencies
Set up a virtual environment and install the required visualization libraries:
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## 🚀 Execution & Usage Guide

### 1. Running the Automated Threat Responder
The response engine monitors detection telemetry and mitigates malicious hosts:

```bash
# Batch mode analysis against existing logs (safe dry-run mode):
python3 response_engine/auto_responder.py --batch --dry-run --log logs/sample_eve.json

# Real-time monitoring mode:
python3 response_engine/auto_responder.py --log logs/eve.json

# Live IPS mode with real firewall blocking (requires root privileges):
sudo python3 response_engine/auto_responder.py --log logs/eve.json
```

### 2. Simulating Attack Traffic
Generate realistic attack traffic and test detection rules:

```bash
# Run all simulated attacks (Port scans, ICMP flood, SSH bursts, Web attacks):
python3 simulator/attack_simulation.py --attack all

# Simulate specific attack scenarios:
python3 simulator/attack_simulation.py --attack scan
python3 simulator/attack_simulation.py --attack pingflood
python3 simulator/attack_simulation.py --attack ssh
python3 simulator/attack_simulation.py --attack web
```

### 3. Launching the SOC Security Dashboard
Start the real-time Streamlit visualization interface:

```bash
streamlit run dashboard/app.py
```
Open your browser at `http://localhost:8501` to view live telemetry, graphs, and the firewall mitigation table.

### 4. Running with Live Suricata Daemon
To run Suricata on a live interface using the custom configuration:

```bash
sudo suricata -c config/suricata.yaml -i eth0 -l logs/
```

---

## 📹 Demonstration & LinkedIn Submission Guide

To fulfill the CodeAlpha internship submission criteria:

1. **GitHub Repository**: Ensure the repository is named `CodeAlpha_NetworkIntrusionDetectionSystem`.
2. **Video Recording (2-3 Minutes)**:
   - **Introduction**: Introduce yourself, the CodeAlpha Cybersecurity Internship, and Task 4 (Network Intrusion Detection System).
   - **Custom Rules**: Briefly show [`rules/local.rules`](rules/local.rules) and explain the signatures (ICMP flood, Nmap scans, SQLi).
   - **Threat Simulation & Responder**: Run `attack_simulation.py` and show `auto_responder.py` detecting threats and executing IP drops.
   - **SOC Dashboard**: Showcase `dashboard/app.py` in the browser, highlighting metrics, charts, and the active ban table.
3. **LinkedIn Post**:
   - Tag `@CodeAlpha`.
   - Include a concise explanation, screenshots/video clip, and your GitHub repository link.
4. **Form Submission**: Submit the GitHub repository and LinkedIn post links through the official CodeAlpha submission form.

---

## ⚖️ License & Disclaimer

This project is developed for educational and cybersecurity research purposes under the **CodeAlpha Internship Program**. Unauthorized scanning or attack simulation against networks without explicit authorization is strictly prohibited.
