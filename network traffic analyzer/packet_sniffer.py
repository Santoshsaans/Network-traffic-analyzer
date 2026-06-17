from scapy.all import *
from datetime import datetime
import csv
import os
import threading
from collections import defaultdict
from shared import (
    packets, stats, alerts, 
    ip_connection_count, ip_port_scan, failed_auth_attempts,
    packet_lock, stats_lock, alert_lock,
    MAX_PACKETS, MAX_ALERTS
)

# ==========================================
# CONFIGURATION
# ==========================================
FILTER_MODE = "ALL"  # Options: ALL, TCP, UDP, DNS, WEB, HTTP, HTTPS
INTERFACE = None  # None for default, or specify like "eth0"

# Phase 4 & 5: Detection thresholds
PORT_SCAN_THRESHOLD = 20
BRUTE_FORCE_THRESHOLD = 5
LARGE_PACKET_THRESHOLD = 1500
SYN_FLOOD_THRESHOLD = 100

# ==========================================
# COMMON PORTS & SERVICES
# ==========================================
COMMON_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MYSQL", 3389: "RDP",
    5900: "VNC", 8080: "HTTP-ALT", 8443: "HTTPS-ALT",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP",
    161: "SNMP", 162: "SNMP-TRAP", 389: "LDAP", 636: "LDAPS",
    1433: "MSSQL", 1521: "ORACLE", 5432: "POSTGRESQL"
}

# ==========================================
# CSV INITIALIZATION
# ==========================================
CSV_FILE = "traffic_log.csv"
CSV_HEADERS = [
    "Time", "Source IP", "Destination IP", "Protocol", 
    "Source Port", "Destination Port", "Service", 
    "DNS Domain", "Packet Size", "Flag"
]

if not os.path.exists(CSV_FILE):
    with open(CSV_FILE, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(CSV_HEADERS)

# ==========================================
# DETECTION FUNCTIONS (Phase 4 & 5)
# ==========================================

def detect_port_scan(src_ip, dst_port, timestamp):
    """Detect port scanning attempts"""
    current_time = datetime.now()
    ip_port_scan[src_ip].add(dst_port)
    
    if len(ip_port_scan[src_ip]) >= PORT_SCAN_THRESHOLD:
        alert = {
            'timestamp': timestamp,
            'type': 'PORT_SCAN',
            'source_ip': src_ip,
            'message': f"Port scan detected from {src_ip} - {len(ip_port_scan[src_ip])} unique ports",
            'severity': 'HIGH',
            'destination_ip': 'Multiple',
            'packet_size': 0
        }
        add_alert(alert)
        ip_port_scan[src_ip].clear()

def detect_brute_force(src_ip, dst_port, packet):
    """Detect brute force attempts"""
    if dst_port in [22, 21, 3389, 5900] and packet.haslayer(TCP):
        ip_connection_count[src_ip] += 1
        
        if packet[TCP].flags == "S":
            failed_auth_attempts[src_ip] += 1
            
            if failed_auth_attempts[src_ip] >= BRUTE_FORCE_THRESHOLD:
                alert = {
                    'timestamp': datetime.now().strftime("%H:%M:%S"),
                    'type': 'BRUTE_FORCE',
                    'source_ip': src_ip,
                    'message': f"Brute force attack from {src_ip} on port {dst_port}",
                    'severity': 'CRITICAL',
                    'destination_ip': packet[IP].dst,
                    'packet_size': len(packet)
                }
                add_alert(alert)
                failed_auth_attempts[src_ip] = 0

def detect_suspicious_traffic(src_ip, dst_ip, protocol, packet_size, flags):
    """Detect various suspicious traffic patterns"""
    alerts_detected = []
    timestamp = datetime.now().strftime("%H:%M:%S")
    
    # Large packet detection
    if packet_size > LARGE_PACKET_THRESHOLD:
        alerts_detected.append({
            'timestamp': timestamp,
            'type': 'LARGE_PACKET',
            'source_ip': src_ip,
            'message': f"Large packet ({packet_size} bytes) from {src_ip} to {dst_ip}",
            'severity': 'MEDIUM',
            'destination_ip': dst_ip,
            'packet_size': packet_size
        })
    
    # SYN flood detection
    if flags == "S":
        with stats_lock:
            stats['syn_count'] += 1
            if stats['syn_count'] > SYN_FLOOD_THRESHOLD:
                alerts_detected.append({
                    'timestamp': timestamp,
                    'type': 'SYN_FLOOD',
                    'source_ip': src_ip,
                    'message': f"SYN flood from {src_ip} - {stats['syn_count']} SYN packets",
                    'severity': 'HIGH',
                    'destination_ip': dst_ip,
                    'packet_size': packet_size
                })
    
    # ICMP tunneling
    if protocol == "ICMP" and packet_size > 500:
        alerts_detected.append({
            'timestamp': timestamp,
            'type': 'ICMP_TUNNEL',
            'source_ip': src_ip,
            'message': f"Suspicious ICMP traffic ({packet_size} bytes) from {src_ip}",
            'severity': 'MEDIUM',
            'destination_ip': dst_ip,
            'packet_size': packet_size
        })
    
    return alerts_detected

def add_alert(alert):
    """Add alert to shared list"""
    with alert_lock:
        alerts.append(alert)
        if len(alerts) > MAX_ALERTS:
            alerts.pop(0)
    print(f"🚨 ALERT: {alert['type']} - {alert['message']}")

# ==========================================
# PACKET HANDLER
# ==========================================
def packet_callback(packet):
    if IP not in packet:
        return
    
    # Update packet count
    with stats_lock:
        stats['packet_count'] += 1
    
    # Extract basic info
    timestamp = datetime.now().strftime("%H:%M:%S")
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    packet_size = len(packet)
    
    # Top talkers
    with stats_lock:
        stats['top_talkers'][src_ip] += 1
    
    # Initialize variables
    protocol = "OTHER"
    src_port = "-"
    dst_port = "-"
    service = "Unknown"
    dns_domain = "-"
    flag = "NORMAL"
    flags = ""
    
    # DNS Analysis
    if packet.haslayer(DNSQR):
        try:
            dns_domain = packet[DNSQR].qname.decode()
            with stats_lock:
                stats['dns_count'] += 1
            flag = "DNS_QUERY"
        except:
            pass
    
    # TCP Analysis
    if packet.haslayer(TCP):
        protocol = "TCP"
        with stats_lock:
            stats['tcp_count'] += 1
        
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        flags = packet[TCP].flags
        
        service = COMMON_PORTS.get(dst_port, "Unknown")
        
        # HTTP/HTTPS detection
        if dst_port == 80 or src_port == 80:
            with stats_lock:
                stats['http_count'] += 1
            flag = "WEB_TRAFFIC"
        elif dst_port == 443 or src_port == 443:
            with stats_lock:
                stats['https_count'] += 1
            flag = "ENCRYPTED_TRAFFIC"
        
        # SYN detection
        if flags == "S":
            flag = "SYN_PACKET"
        
        # Phase 4 & 5 detections
        detect_port_scan(src_ip, dst_port, timestamp)
        detect_brute_force(src_ip, dst_port, packet)
        
        alerts_list = detect_suspicious_traffic(
            src_ip, dst_ip, protocol, packet_size, flags
        )
        for alert in alerts_list:
            add_alert(alert)
    
    # UDP Analysis
    elif packet.haslayer(UDP):
        protocol = "UDP"
        with stats_lock:
            stats['udp_count'] += 1
        
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        service = COMMON_PORTS.get(dst_port, "Unknown")
        
        if dns_domain != "-":
            flag = "DNS_QUERY"
    
    # ICMP Analysis
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
        with stats_lock:
            stats['icmp_count'] += 1
        flag = "ICMP"
    
    else:
        with stats_lock:
            stats['other_count'] += 1
    
    # Filtering
    if FILTER_MODE == "TCP" and protocol != "TCP":
        return
    if FILTER_MODE == "UDP" and protocol != "UDP":
        return
    if FILTER_MODE == "DNS" and dns_domain == "-":
        return
    if FILTER_MODE == "WEB" and service not in ["HTTP", "HTTPS"]:
        return
    if FILTER_MODE == "HTTP" and service != "HTTP":
        return
    if FILTER_MODE == "HTTPS" and service != "HTTPS":
        return
    
    # Save to CSV
    with open(CSV_FILE, "a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            timestamp, src_ip, dst_ip, protocol,
            src_port, dst_port, service,
            dns_domain, packet_size, flag
        ])
    
    # Update shared packets
    packet_info = {
        "time": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "service": service,
        "dns_domain": dns_domain,
        "size": packet_size,
        "flag": flag
    }
    
    with packet_lock:
        packets.append(packet_info)
        if len(packets) > MAX_PACKETS:
            packets.pop(0)
    
    # Console output (every 10 packets)
    if stats['packet_count'] % 10 == 0:
        print(f"\n📊 Packet #{stats['packet_count']} | {timestamp} | {src_ip} -> {dst_ip} | {protocol} | {service} | {flag}")
        
        with stats_lock:
            if stats['top_talkers']:
                top_ip = max(stats['top_talkers'], key=stats['top_talkers'].get)
                print(f"   👤 Top Talker: {top_ip} ({stats['top_talkers'][top_ip]} packets)")
        
        with alert_lock:
            if alerts:
                print(f"   🚨 Alerts: {len(alerts)} total")

# ==========================================
# START SNIFFING
# ==========================================
def start_sniffing():
    print("="*60)
    print("🔍 NETWORK TRAFFIC ANALYZER - PHASE 5")
    print("="*60)
    print(f"📡 Filter Mode: {FILTER_MODE}")
    print(f"🌐 Interface: {INTERFACE or 'Default'}")
    print(f"🚨 Port Scan Threshold: {PORT_SCAN_THRESHOLD} ports")
    print(f"🔐 Brute Force Threshold: {BRUTE_FORCE_THRESHOLD} attempts")
    print("="*60)
    print("Press Ctrl+C to stop\n")
    
    try:
        sniff(prn=packet_callback, store=False, iface=INTERFACE)
    except KeyboardInterrupt:
        print("\n\n📋 Sniffing stopped by user")
        print_stats()
    except Exception as e:
        print(f"❌ Error starting sniffer: {e}")
        print("Try running with administrative/root privileges")

def print_stats():
    """Print final statistics"""
    print("\n" + "="*60)
    print("📊 FINAL STATISTICS")
    print("="*60)
    with stats_lock:
        print(f"Total Packets: {stats['packet_count']}")
        print(f"TCP: {stats['tcp_count']} | UDP: {stats['udp_count']} | ICMP: {stats['icmp_count']} | Other: {stats['other_count']}")
        print(f"DNS: {stats['dns_count']} | HTTP: {stats['http_count']} | HTTPS: {stats['https_count']}")
        
        if stats['top_talkers']:
            print("\n🏆 Top Talkers:")
            sorted_talkers = sorted(stats['top_talkers'].items(), key=lambda x: x[1], reverse=True)[:5]
            for ip, count in sorted_talkers:
                print(f"   {ip}: {count} packets")
    
    with alert_lock:
        if alerts:
            print(f"\n🚨 Alerts Generated: {len(alerts)}")
            print("Recent alerts:")
            for alert in alerts[-5:]:
                print(f"   [{alert['severity']}] {alert['type']}: {alert['message']}")
    
    print("="*60)

if __name__ == "__main__":
    start_sniffing()