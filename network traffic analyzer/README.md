# 🔍 Network Traffic Analyzer

[![Python](https://img.shields.io/badge/Python-3.7+-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-2.3.3-green.svg)](https://flask.palletsprojects.com/)
[![Scapy](https://img.shields.io/badge/Scapy-2.5.0-orange.svg)](https://scapy.readthedocs.io/)

A **real-time network traffic analyzer** with security threat detection, live dashboard, and WebSocket updates.

> 🔐 Monitor your network traffic, detect security threats, and visualize data in real-time!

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

### Why I Built This
- To understand how network traffic works
- To learn about cybersecurity and threat detection
- To create a tool that can help monitor network security
- To practice Python, Flask, and WebSocket development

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

### 🎯 Additional Features
- CSV logging for data persistence
- Thread-safe data handling
- Responsive web design
- Filter by IP, Protocol, Service

---

## 🛠️ Technologies Used

### Backend
| Technology | Purpose |
|------------|---------|
| **Python 3.7+** | Core programming language |
| **Flask** | Web framework for serving pages |
| **Socket.IO** | Real-time WebSocket communication |
| **Scapy** | Packet capture and manipulation |
| **Threading** | Concurrent packet capture & web serving |

### Frontend
| Technology | Purpose |
|------------|---------|
| **HTML5** | Page structure |
| **CSS3** | Styling and dark theme |
| **JavaScript** | Interactive features |
| **Chart.js** | Charts and visualizations |
| **Socket.IO Client** | Real-time updates |

### Tools
| Tool | Purpose |
|------|---------|
| **Git** | Version control |
| **GitHub** | Code hosting |
| **VS Code** | Development environment |

---

## 📁 Project Structure
