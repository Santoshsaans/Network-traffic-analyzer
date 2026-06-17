# 🔍 Network Traffic Analyzer

[![Python](https://img.shields.io/badge/Python-3.7+-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-2.3.3-green.svg)](https://flask.palletsprojects.com/)
[![Scapy](https://img.shields.io/badge/Scapy-2.5.0-orange.svg)](https://scapy.readthedocs.io/)

A **real-time network traffic analyzer** with security threat detection, live dashboard, and WebSocket updates.

---

## 📋 Table of Contents

- [About The Project](#-about-the-project)
- [Features](#-features)
- [Technologies Used](#-technologies-used)
- [Project Structure](#-project-structure)
- [Installation](#-installation)
- [How It Works](#-how-it-works)
- [Security Alerts](#-security-alerts)
- [Screenshots](#-screenshots)
- [Use Cases](#-use-cases)
- [Contributing](#-contributing)
- [Contact](#-contact)
- [Acknowledgments](#-acknowledgments)

---

## 🎯 About The Project

This project is a **Network Traffic Analyzer** built with Python that captures live network packets, analyzes protocols, detects security threats, and displays everything on a beautiful real-time dashboard.

---

## 🚀 Features

### 📡 Packet Capture & Analysis
- ✅ Live packet capture using Scapy
- ✅ Protocol detection (TCP, UDP, ICMP)
- ✅ Service detection (HTTP, HTTPS, DNS, SSH, FTP)
- ✅ Source and destination IP tracking
- ✅ Packet size monitoring

### 🚨 Security Threat Detection
| Alert Type | Severity | Description |
|------------|----------|-------------|
| Port Scan | HIGH | Multiple ports scanned by single IP |
| Brute Force | CRITICAL | Multiple failed login attempts |
| Large Packet | MEDIUM | Unusually large data packet |
| SYN Flood | HIGH | Denial of Service attempt |
| ICMP Tunnel | MEDIUM | Suspicious ICMP traffic |

### 📊 Live Dashboard
- Real-time statistics and charts
- WebSocket-based live updates (no page refresh!)
- Professional dark theme UI
- Packet viewer with filters
- Security alerts monitoring
- Analytics and top talkers

---

## 🛠️ Technologies Used

| Technology | Purpose |
|------------|---------|
| **Python 3.7+** | Core programming language |
| **Flask** | Web framework for serving pages |
| **Socket.IO** | Real-time WebSocket communication |
| **Scapy** | Packet capture and manipulation |
| **Chart.js** | Charts and visualizations |
| **HTML/CSS/JS** | Frontend interface |

---

## 📁 Project Structure
network_traffic_analyzer/
│
├── run.py # Main entry point
├── app.py # Flask web server
├── packet_sniffer.py # Packet capture engine
├── shared.py # Shared memory
├── requirements.txt # Dependencies
├── README.md # Documentation
│
├── templates/ # Web pages
│ ├── dashboard.html
│ ├── packets.html
│ ├── alerts.html
│ └── analytics.html
│
└── screenshots/ # Screenshots
├── dashboard.png
├── alerts.png
└── packets.png


---

# ============================================
# STEP 1: INSTALL PYTHON (if not installed)
# ============================================
# Download Python from: https://www.python.org/downloads/
# During installation, CHECK ✅ "Add Python to PATH"

# ============================================
# STEP 2: OPEN COMMAND PROMPT AS ADMINISTRATOR
# ============================================
# Press Windows Key, type "cmd", right-click, select "Run as Administrator"

# ============================================
# STEP 3: DOWNLOAD THE PROJECT
# ============================================
git clone https://github.com/YOUR_USERNAME/network-traffic-analyzer.git
cd network-traffic-analyzer

# ============================================
# STEP 4: INSTALL PYTHON DEPENDENCIES
# ============================================
pip install -r requirements.txt

# If pip not found, use this:
python -m pip install -r requirements.txt

# ============================================
# STEP 5: INSTALL NPCAP (REQUIRED FOR PACKET CAPTURE)
# ============================================
# Download from: https://npcap.com/
# Run installer
# CHECK ✅ "Install in WinPcap API-compatible Mode"
# Click Install
# RESTART YOUR COMPUTER

# ============================================
# STEP 6: RUN THE APPLICATION
# ============================================
python run.py

# ============================================
# STEP 7: OPEN DASHBOARD IN BROWSER
# ============================================
# Open browser and go to: http://localhost:5000
