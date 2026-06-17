# shared.py - Shared memory between modules
from collections import defaultdict

# Shared packet list for Flask
packets = []
MAX_PACKETS = 1000

# Statistics
stats = {
    'packet_count': 0,
    'tcp_count': 0,
    'udp_count': 0,
    'icmp_count': 0,
    'other_count': 0,
    'dns_count': 0,
    'http_count': 0,
    'https_count': 0,
    'syn_count': 0,
    'top_talkers': defaultdict(int)
}

# Phase 4: Detection alerts
alerts = []
MAX_ALERTS = 100

# Suspicious IP tracking for brute force/port scan
ip_connection_count = defaultdict(int)
ip_port_scan = defaultdict(set)
failed_auth_attempts = defaultdict(int)

# Lock for thread safety
from threading import Lock
packet_lock = Lock()
stats_lock = Lock()
alert_lock = Lock()