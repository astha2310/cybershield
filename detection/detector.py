# CyberShield - Attack Detection Engine
# By Astha Patel

import sqlite3
import os
import sys
import uuid
from datetime import datetime
from colorama import Fore, init

init(autoreset=True)

sys.path.append(os.path.expanduser('~/cybershield'))
from threat_intel.database import get_connection

LOG_PATH = os.path.expanduser('~/cybershield/logs/detections.log')

def log_event(message):
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, 'a') as f:
        f.write(f"[{timestamp}] {message}\n")

def check_ip_reputation(ip_address):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT indicator, threat_type, severity, source, description
        FROM threat_indicators
        WHERE indicator = ? AND indicator_type = 'ip' AND active = 1
    ''', (ip_address,))
    result = cursor.fetchone()
    conn.close()
    return result

def check_domain_reputation(domain):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT indicator, threat_type, severity, source, description
        FROM threat_indicators
        WHERE indicator = ? AND indicator_type = 'domain' AND active = 1
    ''', (domain,))
    result = cursor.fetchone()
    conn.close()
    return result

def create_incident(source_ip, attack_type, severity, description, destination_ip="127.0.0.1"):
    incident_id = f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}-{str(uuid.uuid4())[:8].upper()}"
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute('''
            INSERT INTO incidents
            (incident_id, source_ip, destination_ip, attack_type, severity, description, status)
            VALUES (?, ?, ?, ?, ?, ?, 'OPEN')
        ''', (incident_id, source_ip, destination_ip, attack_type, severity, description))
        conn.commit()
        print(f"{Fore.RED}[!!!] INCIDENT CREATED: {incident_id}")
        print(f"{Fore.RED}      Source IP: {source_ip}")
        print(f"{Fore.RED}      Attack Type: {attack_type}")
        print(f"{Fore.RED}      Severity: {severity}")
        log_event(f"INCIDENT {incident_id}: {attack_type} from {source_ip} - {severity}")
        return incident_id
    except Exception as e:
        print(f"{Fore.RED}[!] Error creating incident: {e}")
        return None
    finally:
        conn.close()

def block_ip(ip_address, reason):
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute('''
            INSERT OR IGNORE INTO blocked_ips (ip_address, reason)
            VALUES (?, ?)
        ''', (ip_address, reason))
        conn.commit()
        print(f"{Fore.RED}[!] IP BLOCKED: {ip_address}")
        print(f"{Fore.RED}    Reason: {reason}")
        log_event(f"BLOCKED IP: {ip_address} - {reason}")
        return True
    except Exception as e:
        print(f"{Fore.RED}[!] Error blocking IP: {e}")
        return False
    finally:
        conn.close()

def analyze_connection(source_ip, domain=None):
    print(f"\n{Fore.YELLOW}[*] Analyzing: {source_ip}...")
    threat_detected = False
    incident_id = None

    ip_threat = check_ip_reputation(source_ip)
    if ip_threat:
        threat_detected = True
        print(f"{Fore.RED}[!!!] THREAT DETECTED!")
        print(f"{Fore.RED}      IP: {source_ip}")
        print(f"{Fore.RED}      Type: {ip_threat[1]}")
        print(f"{Fore.RED}      Severity: {ip_threat[2]}")
        print(f"{Fore.RED}      Source: {ip_threat[3]}")
        incident_id = create_incident(
            source_ip=source_ip,
            attack_type=ip_threat[1],
            severity=ip_threat[2],
            description=f"Known malicious IP. {ip_threat[4]}"
        )
        block_ip(source_ip, f"Known {ip_threat[1]} server")

    if domain:
        domain_threat = check_domain_reputation(domain)
        if domain_threat:
            threat_detected = True
            print(f"{Fore.RED}[!!!] MALICIOUS DOMAIN DETECTED!")
            print(f"{Fore.RED}      Domain: {domain}")
            print(f"{Fore.RED}      Type: {domain_threat[1]}")
            incident_id = create_incident(
                source_ip=source_ip,
                attack_type=f"Malicious Domain: {domain}",
                severity=domain_threat[2],
                description=f"Connection to known malicious domain: {domain}"
            )

    if not threat_detected:
        print(f"{Fore.GREEN}[+] {source_ip} — CLEAN, no threats detected")

    return threat_detected, incident_id

def run_detection_test():
    print(Fore.CYAN + "=" * 60)
    print(Fore.CYAN + "   CYBERSHIELD DETECTION ENGINE TEST")
    print(Fore.CYAN + f"   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(Fore.CYAN + "=" * 60)

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT indicator FROM threat_indicators WHERE indicator_type='ip' LIMIT 3")
    real_malicious_ips = [row[0] for row in cursor.fetchall()]
    cursor.execute("SELECT indicator FROM threat_indicators WHERE indicator_type='domain' LIMIT 2")
    real_malicious_domains = [row[0] for row in cursor.fetchall()]
    conn.close()

    print(f"\n{Fore.YELLOW}[*] Test 1 — Clean IP (Google DNS):")
    analyze_connection("8.8.8.8")

    print(f"\n{Fore.YELLOW}[*] Test 2 — Known malicious IPs from database:")
    for ip in real_malicious_ips:
        analyze_connection(ip)

    print(f"\n{Fore.YELLOW}[*] Test 3 — Known malicious domains:")
    for domain in real_malicious_domains:
        analyze_connection("1.2.3.4", domain=domain)

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM incidents")
    incidents = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM blocked_ips")
    blocked = cursor.fetchone()[0]
    conn.close()

    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"{Fore.GREEN}[+] Detection test complete!")
    print(f"{Fore.GREEN}[+] Incidents created: {incidents}")
    print(f"{Fore.GREEN}[+] IPs blocked: {blocked}")
    print(f"{Fore.CYAN}{'='*60}")

if __name__ == "__main__":
    run_detection_test()
