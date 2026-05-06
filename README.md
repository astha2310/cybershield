# 🛡️ CyberShield — Automated SOC Platform

**Built by Astha Patel | Security Analyst**

> A fully automated Security Operations Center platform that ingests live threat intelligence, detects malicious activity in real time, automatically responds to threats, and displays everything on a live SOC dashboard.

![CyberShield Dashboard](dashboard_screenshot.tiff)

---

## 🚀 What CyberShield Does

CyberShield is a complete end-to-end security operations platform with 5 components working together:

| Component | Description |
|-----------|-------------|
| **Threat Intelligence Engine** | Pulls live IOCs from 3 real threat feeds every hour |
| **Attack Detection Engine** | Cross-references network activity against 75,000+ threat indicators |
| **Automated Incident Response** | Auto-creates incidents, blocks IPs, logs all events |
| **Live SOC Dashboard** | Real-time browser dashboard auto-refreshing every 30 seconds |
| **PDF Report Generator** | Auto-generates professional incident reports |

---

## 📊 Platform Statistics

- **75,509+** real threat indicators in database
- **48,074** malicious IPs tracked
- **27,391** malicious domains tracked
- **3 live threat feeds** integrated
- **100%** detection rate on simulated attacks

---

## 🔗 Threat Intelligence Sources

| Feed | Type | Indicators |
|------|------|------------|
| URLhaus (Abuse.ch) | Malware distribution URLs | 75,330+ |
| AlienVault OTX | Multi-type threat intelligence | 164+ |
| Feodo Tracker (Abuse.ch) | Banking Trojan C2 servers | 15+ |

---

## 🛠️ Tech Stack

- **Python 3** — Core platform
- **Flask** — Web dashboard
- **SQLite** — Threat intelligence database
- **AlienVault OTX API** — Threat feed
- **URLhaus API** — Malware URL feed
- **Feodo Tracker** — Banking trojan feed
- **Colorama** — Terminal output
- **ReportLab** — PDF generation

---

## ⚙️ How To Run

### 1. Clone the repository
```bash
git clone https://github.com/astha2310/cybershield.git
cd cybershield
```

### 2. Install dependencies
```bash
pip3 install flask requests scapy colorama reportlab python-dotenv schedule
```

### 3. Initialize the database
```bash
python3 threat_intel/database.py
```

### 4. Pull live threat intelligence
```bash
python3 threat_intel/feed_collector.py
```

### 5. Run the detection engine
```bash
python3 detection/detector.py
```

### 6. Launch the SOC dashboard
```bash
python3 dashboard/app.py
```

### 7. Open your browser
```
http://127.0.0.1:8080
```

---

## 📁 Project Structure

```
cybershield/
├── threat_intel/
│   ├── database.py          # SQLite database engine
│   └── feed_collector.py    # Live threat feed collector
├── detection/
│   └── detector.py          # Attack detection engine
├── dashboard/
│   └── app.py               # Flask SOC dashboard
├── response/                # Incident response playbooks
├── data/
│   └── cybershield.db       # Threat intelligence database
├── logs/
│   └── detections.log       # Detection event logs
└── README.md
```

---

## 🎯 Detection Capabilities

- ✅ Known malicious IP detection
- ✅ Malicious domain detection
- ✅ Banking Trojan C2 server identification
- ✅ Malware distribution URL detection
- ✅ Automated IP blocking
- ✅ Incident ID generation and tracking
- ✅ Real-time event logging

---

## 📸 Dashboard Preview

The live SOC dashboard shows:
- Real-time threat indicator counts
- Recent incident timeline
- Blocked IP list with timestamps
- Threat feed source breakdown
- Latest threat indicators feed
- Severity breakdown chart

---

## ⚠️ Disclaimer

CyberShield is built for educational purposes and authorized security research only. All threat intelligence data is sourced from public feeds. Do not use against systems you do not own or have explicit permission to test.

---

## 🔗 Related Projects

- [Home Lab SIEM](https://github.com/astha2310/home-lab-siem) — ELK Stack security monitoring with 26,000+ real events
- [Vulnerability Scanner](https://github.com/astha2310/vulnerability-scanner) — Automated CVE scanner with PDF reports

---

*Built by Astha Patel | M.S. Information Technology, Arizona State University | Security Analyst*
