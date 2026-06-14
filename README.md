CyberShield — Automated SOC Platform
Built by Astha Patel | M.S. Information Technology, Arizona State University

Why I Built This
I kept reading about how enterprise SOC teams work — threat feeds, detection engines, incident response pipelines — and I wanted to actually build one, not just study it. Most beginner security projects use static, fake data. I wanted something that pulled real threat intelligence from the same sources that real analysts use.
CyberShield is the result. It is a fully functioning SOC platform that ingests live malicious indicators, detects threats in real time, auto-generates incidents, and displays everything on a live dashboard.

What It Does
CyberShield has five components that work together end to end:
ComponentWhat It DoesThreat Intelligence EnginePulls live IOCs from 3 real industry feeds every hourAttack Detection EngineCross-references submitted IPs and domains against 150,000+ threat indicatorsAutomated Incident ResponseAuto-creates incidents with unique IDs, logs all detections, supports firewall API integrationLive SOC DashboardFlask-based dashboard that auto-refreshes every 30 secondsPDF Report GeneratorAuto-generates professional incident reports

The Data Is Real
This is not simulated data. CyberShield pulls from:

URLhaus (Abuse.ch) — Active malware distribution URLs
AlienVault OTX — Multi-type threat intelligence from a global community
Feodo Tracker (Abuse.ch) — Banking Trojan command and control servers

These are the same feeds used by real enterprise SOC teams. The database currently holds 150,000+ live malicious indicators.

Tech Stack

Python 3
Flask (SOC dashboard)
SQLite (threat intelligence database)
AlienVault OTX API
URLhaus API
Feodo Tracker
ReportLab (PDF generation)


How to Run It
bash# Clone the repo
git clone https://github.com/astha2310/cybershield.git
cd cybershield

# Install dependencies
pip3 install flask requests colorama reportlab python-dotenv schedule

# Initialize the database
python3 threat_intel/database.py

# Pull live threat intelligence
python3 threat_intel/feed_collector.py

# Run the detection engine
python3 detection/detector.py

# Launch the SOC dashboard
python3 dashboard/app.py

# Open in browser
http://127.0.0.1:8080

Project Structure
cybershield/
├── threat_intel/
│   ├── database.py          # SQLite schema and initialization
│   └── feed_collector.py    # Live feed ingestion from 3 APIs
├── detection/
│   └── detector.py          # Detection engine with IOC cross-reference
├── dashboard/
│   └── app.py               # Flask SOC dashboard
├── data/
│   └── cybershield.db       # Live threat intelligence database
├── logs/
│   └── detections.log       # All detection events
└── README.md

What I Learned
Building this taught me things that no course covers. Pulling from live APIs means dealing with inconsistent data formats, rate limits, and feeds that go down without warning. The detection engine needed to be fast enough to cross-reference submissions against 150,000+ records without bottlenecking. I also learned how real SOC dashboards are designed not just to display data, but to show the right thing at the right time so analysts can make decisions quickly.
The most surprising discovery: the overlap between feeds is smaller than you would expect. AlienVault, URLhaus, and Feodo Tracker rarely flag the same indicators. Real threat coverage requires multiple sources.

What Could Be Added Next

SIEM integration (forward detections to ELK or Splunk)
Email alerting for high-severity incidents
Automated firewall rule generation from confirmed IOCs
IP geolocation visualization on the dashboard
Historical trend analysis across detection periods


Disclaimer
CyberShield is built for educational purposes and authorized security research only. All threat data is sourced from public feeds. Do not use against systems you do not own.

Astha Patel | github.com/astha2310 | linkedin.com/in/asthap23
