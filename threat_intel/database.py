# CyberShield - Database Engine
# By Astha Patel

import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.expanduser('~/cybershield/data/cybershield.db')

def init_database():
    print("[*] Initializing CyberShield database...")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS threat_indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            indicator TEXT NOT NULL,
            indicator_type TEXT NOT NULL,
            threat_type TEXT,
            source TEXT,
            severity TEXT DEFAULT 'MEDIUM',
            description TEXT,
            first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            active INTEGER DEFAULT 1
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT UNIQUE,
            source_ip TEXT,
            destination_ip TEXT,
            attack_type TEXT,
            severity TEXT,
            description TEXT,
            status TEXT DEFAULT 'OPEN',
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            resolved_at TIMESTAMP,
            actions_taken TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE,
            reason TEXT,
            blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            blocked_by TEXT DEFAULT 'CyberShield'
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS threat_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            stat_date TEXT,
            total_indicators INTEGER DEFAULT 0,
            malicious_ips INTEGER DEFAULT 0,
            malicious_domains INTEGER DEFAULT 0,
            incidents_detected INTEGER DEFAULT 0,
            ips_blocked INTEGER DEFAULT 0
        )
    ''')
    
    conn.commit()
    conn.close()
    print("[+] Database initialized successfully!")
    print(f"[+] Location: {DB_PATH}")
    return True

def get_connection():
    return sqlite3.connect(DB_PATH)

def get_stats():
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM threat_indicators WHERE active=1")
    total = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM threat_indicators WHERE indicator_type='ip' AND active=1")
    ips = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM threat_indicators WHERE indicator_type='domain' AND active=1")
    domains = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM incidents")
    incidents = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM blocked_ips")
    blocked = cursor.fetchone()[0]
    
    conn.close()
    
    return {
        'total_indicators': total,
        'malicious_ips': ips,
        'malicious_domains': domains,
        'total_incidents': incidents,
        'blocked_ips': blocked
    }

if __name__ == "__main__":
    init_database()
    stats = get_stats()
    print(f"\n[+] Database Stats:")
    for key, value in stats.items():
        print(f"    {key}: {value}")
