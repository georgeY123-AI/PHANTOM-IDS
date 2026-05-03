<div align="center">

<!-- BANNER -->
<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:0d0d0d,50:1a0a00,100:ff3c00&height=200&section=header&text=PHANTOM%20IDS&fontSize=72&fontColor=ff6b35&fontAlignY=40&desc=Passive%20Hybrid%20Adaptive%20Network%20Threat%20Monitor&descAlignY=65&descColor=ff9966&animation=fadeIn&fontStyle=bold"/>

<!-- BADGES ROW 1 -->
<p>
  <img src="https://img.shields.io/badge/Status-Fully%20Operational-brightgreen?style=for-the-badge&logo=checkmarx&logoColor=white"/>
  <img src="https://img.shields.io/badge/Version-3.0-ff6b35?style=for-the-badge&logo=git&logoColor=white"/>
  <img src="https://img.shields.io/badge/Type-Academic%20Research-blueviolet?style=for-the-badge&logo=academia&logoColor=white"/>
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge&logo=opensourceinitiative&logoColor=white"/>
</p>

<!-- BADGES ROW 2 -->
<p>
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white"/>
  <img src="https://img.shields.io/badge/.NET-8.0-512BD4?style=for-the-badge&logo=dotnet&logoColor=white"/>
  <img src="https://img.shields.io/badge/LightGBM-ML%20Engine-02569B?style=for-the-badge&logo=microsoft&logoColor=white"/>
  <img src="https://img.shields.io/badge/MongoDB-Atlas-47A248?style=for-the-badge&logo=mongodb&logoColor=white"/>
  <img src="https://img.shields.io/badge/Docker-Containerized-2496ED?style=for-the-badge&logo=docker&logoColor=white"/>
</p>

<!-- LINKS -->
<p>
  <a href="https://drive.google.com/file/d/1JFC34gRYurLU725WvgWxU3UpOlaJyYaY/view?usp=sharing">
    <img src="https://img.shields.io/badge/▶%20DEMO%20VIDEO-Watch%20Live%20Detection-ff3c00?style=for-the-badge&logo=youtube&logoColor=white"/>
  </a>
  &nbsp;
  <a href="https://drive.google.com/file/d/14c7I4CDCi8aUKvfBVA9Grk7k7j4gtg2D/view?usp=sharing">
    <img src="https://img.shields.io/badge/📄%20FULL%20DOCS-Complete%20Documentation-0066ff?style=for-the-badge&logo=googledrive&logoColor=white"/>
  </a>
</p>

---

> **A production-grade Hybrid Intrusion Detection & Prevention System** that fuses a real-time `.NET 8 Snort Signature Engine` with a `LightGBM ML Flow Classifier` into a unified SOC Dashboard — detecting 5 attack classes at sub-millisecond to 8-second latency across a live VMware lab network.

---

</div>

<!-- DEMO VIDEO SECTION -->
## 🎬 Live Demo

<div align="center">

[![PHANTOM IDS Demo](https://img.shields.io/badge/▶%20Click%20to%20Watch%20-Full%20Live%20Detection%20Demo-ff3c00?style=for-the-badge&logo=youtube&logoColor=white&labelColor=1a0000)](https://drive.google.com/file/d/1JFC34gRYurLU725WvgWxU3UpOlaJyYaY/view?usp=sharing)

*Watch real-time detection of DOS floods, port scans, brute force attacks, and ARP spoofing on a live 3-VM network*

</div>

---

## 🧠 What is PHANTOM IDS?

PHANTOM IDS is a **hybrid network intrusion detection and prevention system** built from scratch as an academic research project. It operates **two fully independent detection engines simultaneously** on live traffic — catching known threats in under 1ms via Snort rules, and catching behavioral anomalies in 8-second flow windows via a trained LightGBM model.

The system goes far beyond a typical research prototype: it features automatic IP blocking via `iptables`, a real-time SOC dashboard with WebSocket streaming, MongoDB-backed alert persistence, Docker containerization, and enterprise-grade Clean Architecture in the .NET layer.

---

## ✨ Key Features

<table>
<tr>
<td width="50%">

### 🔴 Dual Detection Engines
- **< 1ms** — `.NET 8` Snort signature engine, per-packet
- **8s windows** — `LightGBM` ML flow classifier
- Both run **simultaneously**, independently
- Signature hits clear the ML buffer for fresh detection

### 🧬 5 Attack Classes
| Label | Class | Description |
|-------|-------|-------------|
| `NORMAL` | Baseline | Legitimate user activity |
| `DOS` | ⚡ Denial of Service | SYN floods, ACK floods, Slowloris |
| `RECON` | 🔍 Reconnaissance | Nmap scans, service enumeration |
| `BRUTE` | 🔑 Brute Force | SSH/FTP/HTTP credential attacks |
| `ARP_SPOOF` | 🕸️ ARP Poisoning | Cache poisoning, MITM, identity takeover |

</td>
<td width="50%">

### 🛡️ Multi-Layer Detection
- **SYN Flood Detector** — 4 methods: SRC_RATE, PORT_RATE, HALF_OPEN, ADAPTIVE
- **ACK Attack Detector** — ACK_FLOOD, ACK_SCAN, FLAG_ANOMALY
- **Fragment Analyzer** — FRAG_TINY, OVERLAP (Teardrop), FRAG_FLOOD, TIMEOUT
- **Adaptive Z-Score Engine** — learns baseline, flags N-sigma deviations

### 🚫 IPS Auto-Blocking
- Automatic `iptables FORWARD DROP` on HIGH/CRITICAL alerts
- Configurable auto-unblock TTL (default 300s)
- Whitelist protection for trusted IPs
- REST API + dashboard toggle for IDS ↔ IPS mode

</td>
</tr>
</table>

---

## 🏗️ System Architecture

```
╔══════════════════════════════════════════════════════════════════════════╗
║                         PHANTOM IDS v3.0                                ║
╠══════════════════════════╦═══════════════════════╦═══════════════════════╣
║   .NET Signature Engine  ║   Python ML Layer     ║   SOC Dashboard       ║
║   (C# / SharpPcap)       ║   (Scapy / LightGBM)  ║   (Flask-SocketIO)    ║
╠══════════════════════════╬═══════════════════════╬═══════════════════════╣
║ PacketCaptureService     ║ dd3.py (Orchestrator) ║ app.py (port 5000)    ║
║ SignatureDetectionService║ realtime_predictor.py ║ index.html (SOC UI)   ║
║ FlowFeatureExtractor     ║ syn_detector.py       ║ WebSocket streaming   ║
║ MlForwarderService       ║ ack_detector.py       ║ MongoDB Atlas alerts  ║
║ AlertDispatcherService   ║ frag_analyzer.py      ║ IDS ↔ IPS toggle      ║
║ RulesSyncService (7-day) ║ sliding_window.py     ║ IP block management   ║
╠══════════════════════════╬═══════════════════════╬═══════════════════════╣
║ MongoDB (Snort rules)    ║ LightGBM .pkl model   ║ MongoDB Atlas (alerts)║
║ Emerging Threats feed    ║ 60 engineered features║ Socket.IO 4.7.2       ║
╚══════════════════════════╩═══════════════════════╩═══════════════════════╝
```

### Detection Pipeline Flow

```
RAW PACKET (eth1 — promiscuous mode)
│
├─► 1. .NET Signature Engine    < 1ms   → Snort rule match → ALERT
│
├─► 2. SYN Flood Detector       < 0.1ms → Rate/ratio analysis → ALERT
│
├─► 3. ACK Attack Detector      < 0.1ms → Flag anomaly + rate → ALERT
│
├─► 4. Fragment Analyzer        < 1ms   → Reassembly + evasion → ALERT
│
└─► 5. Flow Tracker (8s window) → CSV → LightGBM → Majority Vote → ALERT
                                          ↑
                               60 engineered features
                               PowerTransformer + log1p
```

---

## 📐 Machine Learning Pipeline

### 60-Feature Schema

The ML model operates on **60 carefully engineered features** across 5 categories:

| Category | Features | Key Discriminators |
|----------|----------|-------------------|
| **Packet Volume & Rate** | 10 | `Rate`, `Tot_sum`, `fwd/bwd_packetss` |
| **TCP Flags** | 5 | `syn_flag_number`, `ack_flag_number`, `rst_flag_number` |
| **Packet Size Stats** | 8 | `min_packet_length`, `payload_size_entropy` |
| **Behavioral Discriminators** | 12 | `dst_port_entropy`, `syn_ack_ratio`, `handshake_complete_ratio`, `pkt_burst_count` |
| **ARP-Specific** | 8 | `epsilon_1_arp_reply_ratio` (ε₁), `epsilon_2_sender_ip_density` (ε₂), `arp_flux_score` |

### ε₁ and ε₂ — ARP Spoofing Detectors

```
ε₁ = ARP_replies / (ARP_requests + 1)       → Normal: 0.5–1.5  |  Spoofer: 5.0–50+
ε₂ = unique_sender_IPs / total_ARP_packets  → Normal: 0.03–0.10 | Spoofer: 0.15–0.60
```

These two epsilon features are the **primary discriminators for ARP_SPOOF** — a spoofer sending unsolicited replies (high ε₁) while claiming multiple IP identities from one MAC (high ε₂) cannot evade both simultaneously.

### Dataset & Training

| Class | Real Flows | Generation Method |
|-------|-----------|-------------------|
| `DOS` | ~762,000 | `hping3`, `nping`, `slowhttptest`, custom Scapy scripts |
| `NORMAL` | ~300,000 | `curl`, `wget`, `SSH`, `FTP`, `DNS`, `HTTPS` |
| `RECON` | ~300,000 | `nmap` (SYN/ACK/FIN/Xmas/NULL/UDP/service detection) |
| `BRUTE` | ~210,000 | `hydra`, `patator` against SSH/FTP/HTTP |
| `ARP_SPOOF` | ~283,000 | Custom `arpspoof` — 20 attack types × 60 rounds |

Synthetic augmentation via **REaLTabFormer** (NORMAL) and **TabularARGN / mostlyai** (ARP_SPOOF) with quality validation:

```
KL Divergence < 0.01  ✅    Hellinger Distance < 0.05  ✅    Jensen-Shannon < 0.005  ✅
```

---

## 🔧 .NET Signature Engine

Built with `.NET 8` Worker Service following **Clean Architecture** (Core / Infrastructure / Worker):

```
SignatureIDS/
├── SignatureIDS.Core/           — Domain entities, DTOs, interfaces (zero NuGet deps)
├── SignatureIDS.Infrastructure/ — MongoDB repos, SharpPcap, HTTP clients, services
└── SignatureIDS.Worker/         — DI wiring, Serilog logging, background service
```

**Key components:**

| Service | Responsibility |
|---------|---------------|
| `PacketCaptureService` | SharpPcap raw capture → `PacketHeaders` DTO |
| `SignatureDetectionService` | Whitelist filter → Snort content-bearing rule matching |
| `RulesSyncService` | Downloads Emerging Threats archive, parses 11 rule categories, stores in MongoDB |
| `FlowFeatureExtractor` | Aggregates 8s packet buffer → 60 ML features |
| `AlertDispatcherService` | HTTP POST to Flask dashboard (StringContent fix for threading-mode Flask) |
| `MlForwarderService` | CSV → POST to `realtime_predictor.py` → `MlResult` |

---

## 🖥️ SOC Dashboard

<div align="center">

| Feature | Details |
|---------|---------|
| **Real-Time Alerts** | WebSocket streaming via Socket.IO 4.7.2 |
| **Threat Display** | Color-coded by class: 🔴 DOS · 🔵 RECON · 🟡 BRUTE · 🟣 ARP |
| **Live Detection Feed** | SYN/ACK/FRAG sub-type alerts with severity badges |
| **IDS ↔ IPS Toggle** | One-click mode switch, persisted to `ids_config.yaml` |
| **Block Management** | View active iptables blocks, manual unblock, auto-TTL countdown |
| **Alert History** | Full scrollable table with source, type, IPs, protocol, priority |
| **MongoDB Persistence** | All alerts stored in `PHANTOM_IDS.phantom_alerts` collection |
| **Rules Counter** | Live count of loaded Snort signatures from MongoDB |

</div>

---

## 🌐 Network Lab Environment

```
┌────────────────────────────────────────────────────────────────────┐
│                       VMware Lab (192.168.10.0/24)                 │
│                                                                    │
│  ┌──────────────┐    VMnet2 LAN     ┌──────────────────────────┐  │
│  │ Kali Attacker│◄─────────────────►│   Kali IDS (PHANTOM)     │  │
│  │ 192.168.10.10│                   │   192.168.10.50          │  │
│  │              │                   │   eth1 ← promiscuous     │  │
│  └──────────────┘                   │   br0  ← passive tap     │  │
│         │                           │                          │  │
│         ▼                           │   Ports:                 │  │
│  ┌──────────────┐                   │   :5000 SOC Dashboard    │  │
│  │Debian Victim │                   │   :5001 ML API           │  │
│  │ 192.168.10.20│                   └──────────────────────────┘  │
│  │ Flask :5000  │                                                  │
│  │ FTP   :21    │                                                  │
│  │ SSH   :22    │                                                  │
│  └──────────────┘                                                  │
└────────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start

### Prerequisites

```bash
# IDS Machine (Kali Linux 192.168.10.50)
sudo apt install python3 python3-pip bridge-utils docker.io

# Python dependencies
pip install scapy lightgbm flask flask-socketio pymongo joblib pandas scikit-learn pyyaml --break-system-packages

# .NET 8 (for Signature Engine)
# See: https://dotnet.microsoft.com/download/dotnet/8.0
```

### 1. Initial Setup (run once)

```bash
cd /home/kali/IDS_Project

# Configure the bridge (persists across reboots)
sudo python3 scripts/setup_bridge.py
```

### 2. Start Everything

```bash
# One command starts the full pipeline:
# Bridge → Noise Filter → Dashboard → ML API → SignatureIDS Docker → dd3.py
sudo bash scripts/start_ids.sh
```

### 3. Access the Dashboard

```
http://192.168.10.50:5000
```

### 4. Stop

```bash
sudo bash scripts/stop_ids.sh
```

### Manual Startup (for debugging)

```bash
# Terminal 1 — Dashboard
cd dashboard && python3 app.py

# Terminal 2 — ML Inference API
python3 core/realtime_predictor.py

# Terminal 3 — Signature Engine (Docker)
cd signature_engine && docker compose up worker

# Terminal 4 — Flow Extractor + DoS Detection
sudo python3 core/dd3.py -i eth1 --mode live
```

---

## 📁 Project Structure

```
IDS_Project/
│
├── core/
│   ├── dd3.py                    # PHANTOM IDS Orchestrator v3 (live capture + DoS)
│   ├── dd1_fixed.py              # Dataset Capture Script v3 (labeled training)
│   └── realtime_predictor.py     # LightGBM ML Inference API (Flask :5001)
│
├── detection/
│   ├── sliding_window.py         # SlidingWindow + AdaptiveSlidingWindow (Z-score)
│   ├── syn_detector.py           # SYN flood (SRC_RATE / PORT_RATE / HALF_OPEN / ADAPTIVE)
│   ├── ack_detector.py           # ACK flood / scan / flag anomaly
│   └── frag_analyzer.py          # IP fragmentation (6 subtypes)
│
├── prevention/
│   ├── ips_blocker.py            # iptables FORWARD DROP auto-blocking
│   └── mode_controller.py        # IDS ↔ IPS mode state + file watcher
│
├── dashboard/
│   ├── app.py                    # Flask-SocketIO SOC dashboard (:5000)
│   └── templates/index.html      # Real-time SOC frontend (dark theme)
│
├── signature_engine/             # .NET 8 Worker Service (Clean Architecture)
│   ├── SignatureIDS.Core/        — Domain entities, interfaces
│   ├── SignatureIDS.Infrastructure/ — Services, MongoDB, SharpPcap
│   ├── SignatureIDS.Worker/      — DI wiring, background service
│   └── docker-compose.yml
│
├── config/ids_config.yaml        # Central config (live-editable)
├── models/lightgbm_pipeline.pkl  # Trained model + PowerTransformer
├── db/whitelist.txt              # Trusted IPs (never blocked)
└── scripts/
    ├── start_ids.sh              # Full pipeline startup
    ├── stop_ids.sh               # Clean shutdown
    └── setup_bridge.py           # br0 bridge configuration
```

---

## ⚙️ Configuration

All thresholds are live-editable in `config/ids_config.yaml` — most changes take effect on the next packet **without restart**:

```yaml
mode:
  current_mode: ids         # switch to "ips" for auto-blocking

syn_detector:
  src_rate_threshold: 100   # SYNs/5s from one source → CRITICAL
  port_rate_threshold: 200  # SYNs/5s to one port → CRITICAL
  half_open_ratio: 10.0     # SYN/completion ratio → HIGH

ack_detector:
  ack_rate_threshold: 500   # ACKs/5s from one source → CRITICAL
  scan_port_threshold: 15   # unique ports ACK'd in 10s → HIGH

ips_blocker:
  block_duration: 300       # auto-unblock after 5 minutes
  min_severity: HIGH        # minimum severity to trigger block
```

---

## 📊 Detection Thresholds Reference

| Detector | Metric | Threshold | Severity |
|----------|--------|-----------|----------|
| SYN | SYNs/5s from one source | **100** | 🔴 CRITICAL |
| SYN | SYNs/5s to one port | **200** | 🔴 CRITICAL |
| SYN | SYN/completion ratio | **10:1** | 🟠 HIGH |
| SYN | Z-score deviation | **3.0σ** | 🟠 HIGH |
| ACK | ACKs/5s from one source | **500** | 🔴 CRITICAL |
| ACK | Distinct ports/10s | **15** | 🟠 HIGH |
| ACK | Xmas/NULL/FIN flags | **any** | 🟠 HIGH |
| FRAG | Fragments/min from source | **50** | 🟠 HIGH |
| FRAG | Reassembly timeout | **60s** | 🟡 MEDIUM |
| IPS | Min confidence to block | **85%** | — |
| IPS | Auto-unblock TTL | **300s** | — |

---

## 🔬 Key Engineering Decisions

<details>
<summary><b>Why <code>async_mode='threading'</code> instead of eventlet?</b></summary>

Eventlet monkey-patches Python's standard library for cooperative multitasking. This is incompatible with C#'s `HttpClient`, which uses chunked transfer encoding by default. When the .NET Signature Engine POSTs alerts to the Flask dashboard, eventlet fails to process chunked request bodies (resulting in 0-byte bodies on the server). Threading mode uses native OS threads and handles chunked transfers correctly.

Additionally, `StringContent` with an explicit `Content-Length` header is required in `AlertDispatcherService.cs` — `PostAsJsonAsync` would send chunked encoding which breaks Flask threading mode.

</details>

<details>
<summary><b>Why hash-based flow-key sharding in dd3.py?</b></summary>

The original `dd2.py` used a single shared `Queue` for 4 worker processes. Python gives each packet to whichever worker asks first — meaning packets from the same TCP flow were split across workers. Worker 1 saw the SYN, Worker 2 saw the data packets, Worker 3 saw the FIN. Every flow record was corrupted (wrong packet counts, wrong flag totals, wrong byte sums).

The fix: compute `hash(sorted_5_tuple) % NUM_PROCESSES` for each packet and route it to a dedicated per-worker queue. All packets from the same flow always reach the same worker, guaranteeing correct bidirectional flow assembly.

</details>

<details>
<summary><b>Why are IPS blocks sometimes ineffective in the lab?</b></summary>

VMware's virtual switches deliver frames directly to all NICs on the same port group. The `iptables FORWARD` chain only affects packets that traverse the bridge's forwarding path. Direct L2 VM-to-VM traffic on the same virtual switch bypasses this path entirely. This is expected behavior for a passive bridge deployment — true inline deployment (where the IDS sits physically between source and destination with traffic forced through it) would be required for real blocking in production.

</details>

<details>
<summary><b>Why was the ARP synthesis gate the critical ARP bug?</b></summary>

`_synthesize_arp_flows()` had an `has_ip` guard that suppressed synthesis when any IP traffic co-occurred with ARP packets. But `arpspoof` always produces concurrent IP relay traffic (forwarding real packets between attacker and victim). So every real ARP spoofing attack was silently dropped before ML inference. Removing the guard entirely fixed detection.

</details>

---

## 🗺️ Roadmap

### Immediate
- [ ] Phase 2: Forensic PCAP Logger (JSON structured logging, ring buffer)
- [ ] Remove ML confidence threshold after final model retrain
- [ ] CIC-2023 external dataset integration

### Medium Term
- [ ] C acceleration modules (Robin Hood hash table, Aho-Corasick in C)
- [ ] TLS/JA3 fingerprinting for encrypted traffic behavioral analysis
- [ ] Per-flow probability output (replace majority voting)
- [ ] Dashboard authentication (API key / token)

### Long Term
- [ ] Online learning with River library (incremental model updates)
- [ ] OCSVM / Isolation Forest "UNKNOWN" 6th class
- [ ] Distributed architecture (separate capture / inference / dashboard nodes)
- [ ] Threat Intelligence feed integration (Emerging Threats IP reputation)

---

## 📄 Documentation

<div align="center">

[![Full Documentation](https://img.shields.io/badge/📄%20Complete%20Technical%20Documentation-80%2B%20Pages%20|%20All%20Components%20Covered-0066ff?style=for-the-badge&logo=googledrive&logoColor=white)](https://drive.google.com/file/d/14c7I4CDCi8aUKvfBVA9Grk7k7j4gtg2D/view?usp=sharing)

The full documentation covers every component, every design decision, every debugging session, and every trade-off — 80+ pages including:

</div>

- Complete 60-feature schema with derivation rationale for each feature
- ARP spoofing ε₁/ε₂ mathematical proof of distribution preservation
- CIC-2023 external dataset integration methodology
- REaLTabFormer + TabularARGN synthetic augmentation debugging log
- Full `.NET` Clean Architecture walkthrough (all 15 services)
- VMware lab topology and connectivity validation procedures
- End-to-end validation procedure for all 5 attack classes
- Known issues, workarounds, and enterprise deployment considerations

---

## 🛠️ Tech Stack

<div align="center">

| Layer | Technology |
|-------|-----------|
| **Packet Capture (Python)** | Scapy |
| **Packet Capture (.NET)** | SharpPcap 6.3.1 + PacketDotNet 1.4.8 |
| **ML Model** | LightGBM + scikit-learn 1.8.0 + PowerTransformer |
| **Synthetic Data** | REaLTabFormer (NORMAL) + TabularARGN/mostlyai (ARP) |
| **Dashboard Backend** | Flask-SocketIO 5.6.1 (`async_mode='threading'`) |
| **Dashboard Frontend** | Vanilla JS + Socket.IO 4.7.2 |
| **Database** | MongoDB Atlas (alerts + rules) |
| **.NET Runtime** | .NET 8 Worker Service |
| **Containerization** | Docker 29.3.1 + docker-compose |
| **IPS Engine** | iptables (FORWARD chain) |
| **Rule Feed** | Emerging Threats (free tier, 7-day sync) |
| **Lab Environment** | VMware Workstation — 3-VM VLAN |

</div>

---

## 👤 Author

<div align="center">

**George** ([@moameddtaha](https://github.com/moameddtaha))

*Academic / Research Project — April 2026*

<br/>

[![Demo Video](https://img.shields.io/badge/▶%20Demo%20Video-Watch%20Now-ff3c00?style=for-the-badge&logo=youtube&logoColor=white)](https://drive.google.com/file/d/1JFC34gRYurLU725WvgWxU3UpOlaJyYaY/view?usp=sharing)
&nbsp;&nbsp;
[![Full Docs](https://img.shields.io/badge/📄%20Full%20Docs-Read%20Now-0066ff?style=for-the-badge&logo=googledrive&logoColor=white)](https://drive.google.com/file/d/14c7I4CDCi8aUKvfBVA9Grk7k7j4gtg2D/view?usp=sharing)

</div>

---

<div align="center">

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:ff3c00,50:1a0a00,100:0d0d0d&height=120&section=footer&animation=fadeIn"/>

**PHANTOM IDS** — *Built with precision. Documented with honesty. Deployed for real.*

</div>
