# CyberShield - Threat Intelligence Feed Collector
# By Astha Patel

import requests
import os
import sys
from datetime import datetime
from urllib.parse import urlparse
from colorama import Fore, init

init(autoreset=True)

sys.path.append(os.path.expanduser('~/cybershield'))
from threat_intel.database import get_connection

OTX_API_KEY = "2960cec4f434d9c01ad1c5c6002a7ddf745830194b3bf982c8fe56e697dea630"

def print_banner():
    print(Fore.CYAN + "=" * 60)
    print(Fore.CYAN + "   CYBERSHIELD THREAT INTELLIGENCE ENGINE")
    print(Fore.CYAN + "   By Astha Patel | Security Analyst")
    print(Fore.CYAN + f"   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(Fore.CYAN + "=" * 60)

def save_indicator(indicator, indicator_type, threat_type, source, severity, description):
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""INSERT OR IGNORE INTO threat_indicators 
            (indicator, indicator_type, threat_type, source, severity, description)
            VALUES (?, ?, ?, ?, ?, ?)""",
            (indicator, indicator_type, threat_type, source, severity, description))
        conn.commit()
        return cursor.rowcount > 0
    except:
        return False
    finally:
        conn.close()

def fetch_feodo_tracker():
    print(f"\n{Fore.YELLOW}[*] Fetching from Feodo Tracker...")
    count = 0
    try:
        response = requests.get("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", timeout=15)
        if response.status_code == 200:
            for line in response.text.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    if save_indicator(line, "ip", "Banking Trojan C2", "Feodo Tracker", "HIGH", "C2 server for banking trojans"):
                        count += 1
            print(f"{Fore.GREEN}[+] Feodo Tracker: {count} new IPs added")
        else:
            print(f"{Fore.RED}[!] Feodo Tracker status: {response.status_code}")
    except Exception as e:
        print(f"{Fore.RED}[!] Feodo Tracker error: {e}")
    return count

def fetch_urlhaus():
    print(f"\n{Fore.YELLOW}[*] Fetching from URLhaus...")
    count = 0
    try:
        response = requests.get("https://urlhaus.abuse.ch/downloads/text/", timeout=15)
        if response.status_code == 200:
            for line in response.text.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    try:
                        parsed = urlparse(line)
                        host = parsed.netloc or parsed.path
                        if host:
                            itype = "ip" if host[0].isdigit() else "domain"
                            if save_indicator(host, itype, "Malware Distribution", "URLhaus", "CRITICAL", "Active malware URL"):
                                count += 1
                    except:
                        pass
            print(f"{Fore.GREEN}[+] URLhaus: {count} new hosts added")
        else:
            print(f"{Fore.RED}[!] URLhaus status: {response.status_code}")
    except Exception as e:
        print(f"{Fore.RED}[!] URLhaus error: {e}")
    return count

def fetch_otx():
    print(f"\n{Fore.YELLOW}[*] Fetching from AlienVault OTX...")
    headers = {"X-OTX-API-KEY": OTX_API_KEY}
    count = 0
    try:
        response = requests.get("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=10", headers=headers, timeout=15)
        if response.status_code == 200:
            for pulse in response.json().get("results", []):
                pulse_name = pulse.get("name", "Unknown")
                for ind in pulse.get("indicators", [])[:20]:
                    itype = ind.get("type", "").lower()
                    ivalue = ind.get("indicator", "")
                    if itype in ["ipv4", "ipv6"]:
                        ind_type = "ip"
                    elif itype in ["domain", "hostname"]:
                        ind_type = "domain"
                    else:
                        continue
                    if save_indicator(ivalue, ind_type, pulse_name[:50], "AlienVault OTX", "HIGH", f"OTX: {pulse_name[:100]}"):
                        count += 1
            print(f"{Fore.GREEN}[+] OTX: {count} new indicators added")
        else:
            print(f"{Fore.RED}[!] OTX status: {response.status_code}")
    except Exception as e:
        print(f"{Fore.RED}[!] OTX error: {e}")
    return count

def fetch_all_feeds():
    print_banner()
    total = 0
    total += fetch_feodo_tracker()
    total += fetch_urlhaus()
    total += fetch_otx()
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM threat_indicators")
    db_total = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM threat_indicators WHERE indicator_type='ip'")
    ip_total = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM threat_indicators WHERE indicator_type='domain'")
    domain_total = cursor.fetchone()[0]
    conn.close()
    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"{Fore.GREEN}[+] Done! New indicators added: {total}")
    print(f"{Fore.GREEN}[+] Total in database: {db_total}")
    print(f"{Fore.GREEN}[+] Malicious IPs: {ip_total}")
    print(f"{Fore.GREEN}[+] Malicious Domains: {domain_total}")
    print(f"{Fore.CYAN}{'='*60}")
    return total

if __name__ == "__main__":
    fetch_all_feeds()
