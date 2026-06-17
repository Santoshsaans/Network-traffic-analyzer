from flask import Flask, render_template, request, jsonify, Response
from flask_socketio import SocketIO, emit
from shared import packets, stats, alerts, packet_lock, stats_lock, alert_lock
import csv
import threading
import time
import json
from collections import defaultdict
from datetime import datetime, timedelta

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

CSV_FILE = "traffic_log.csv"

# Historical data for graphs (last 60 seconds)
history = {
    'timestamps': [],
    'packet_rate': [],
    'protocol_distribution': defaultdict(int),
    'top_talkers': defaultdict(int),
    'alert_timeline': []
}

# ==========================================
# LOAD PACKETS FROM CSV
# ==========================================
def load_packets(limit=200):
    """Load packets from CSV file"""
    loaded_packets = []
    
    try:
        with open(CSV_FILE, "r") as file:
            reader = csv.reader(file)
            headers = next(reader)  # Skip header
            
            for row in reader:
                if len(row) < 8:
                    continue
                
                packet = {
                    "time": row[0],
                    "src_ip": row[1],
                    "dst_ip": row[2],
                    "protocol": row[3],
                    "src_port": row[4],
                    "dst_port": row[5],
                    "service": row[6] if len(row) > 6 else "N/A",
                    "dns_domain": row[7] if len(row) > 7 else "-",
                    "size": int(row[8]) if len(row) > 8 and row[8].isdigit() else 0,
                    "flag": row[9] if len(row) > 9 else "NORMAL"
                }
                loaded_packets.append(packet)
                
                # Limit to prevent memory issues
                if len(loaded_packets) >= limit:
                    break
    
    except FileNotFoundError:
        print("⚠️ CSV file not found - no packets loaded")
    except Exception as e:
        print(f"❌ Error reading CSV: {e}")
    
    return loaded_packets

# ==========================================
# UPDATE HISTORICAL DATA
# ==========================================
def update_history():
    """Update historical data for graphs"""
    current_time = datetime.now()
    
    with packet_lock:
        recent_packets = packets[-100:] if packets else []
    
    # Update timestamp
    history['timestamps'].append(current_time.strftime("%H:%M:%S"))
    if len(history['timestamps']) > 60:
        history['timestamps'].pop(0)
    
    # Calculate packet rate (last 5 seconds)
    rate = len(recent_packets) if recent_packets else 0
    history['packet_rate'].append(rate)
    if len(history['packet_rate']) > 60:
        history['packet_rate'].pop(0)
    
    # Update protocol distribution
    with stats_lock:
        history['protocol_distribution'] = {
            'TCP': stats['tcp_count'],
            'UDP': stats['udp_count'],
            'ICMP': stats['icmp_count'],
            'Other': stats['other_count']
        }
        
        # Update top talkers
        sorted_talkers = sorted(stats['top_talkers'].items(), 
                               key=lambda x: x[1], reverse=True)[:10]
        history['top_talkers'] = dict(sorted_talkers)
    
    # Update alert timeline
    with alert_lock:
        recent_alerts = alerts[-20:] if alerts else []
        alert_timeline = []
        for alert in recent_alerts:
            alert_timeline.append({
                'time': alert.get('timestamp', current_time.strftime("%H:%M:%S")),
                'type': alert.get('type', 'Unknown'),
                'severity': alert.get('severity', 'MEDIUM')
            })
        history['alert_timeline'] = alert_timeline

# ==========================================
# WEBSOCKET EVENTS
# ==========================================
@socketio.on('connect')
def handle_connect():
    """Client connected - send initial data"""
    print('✅ Client connected')
    
    # Send initial stats
    send_stats_update()
    
    # Send latest packets
    with packet_lock:
        latest_packets = packets[-50:] if packets else []
    socketio.emit('packet_update', {
        'packets': latest_packets,
        'total': len(packets)
    })
    
    # Send alerts
    with alert_lock:
        socketio.emit('alert_update', {
            'alerts': alerts[-20:] if alerts else [],
            'count': len(alerts)
        })

@socketio.on('disconnect')
def handle_disconnect():
    print('❌ Client disconnected')

def send_stats_update():
    """Send statistics update to all clients"""
    with stats_lock:
        stats_data = {
            'packet_count': stats['packet_count'],
            'tcp_count': stats['tcp_count'],
            'udp_count': stats['udp_count'],
            'icmp_count': stats['icmp_count'],
            'dns_count': stats['dns_count'],
            'http_count': stats['http_count'],
            'https_count': stats['https_count'],
            'syn_count': stats['syn_count'],
            'top_talkers': dict(sorted(stats['top_talkers'].items(), 
                                      key=lambda x: x[1], reverse=True)[:5])
        }
    socketio.emit('stats_update', stats_data)
    
    # Update history and send
    update_history()
    socketio.emit('history_update', history)

# ==========================================
# BACKGROUND THREAD FOR REAL-TIME UPDATES
# ==========================================
def background_updater():
    """Background thread to push updates every second"""
    while True:
        try:
            send_stats_update()
            time.sleep(1)
        except Exception as e:
            print(f"⚠️ Error in background updater: {e}")
            time.sleep(5)

# ==========================================
# ROUTE: DASHBOARD
# ==========================================
@app.route("/")
def dashboard():
    """Main dashboard with live visualizations"""
    # Get latest packets
    with packet_lock:
        latest_packets = packets[-100:] if packets else load_packets(100)
    
    # Get statistics
    with stats_lock:
        current_stats = {
            'total': stats['packet_count'],
            'tcp': stats['tcp_count'],
            'udp': stats['udp_count'],
            'icmp': stats['icmp_count'],
            'dns': stats['dns_count'],
            'http': stats['http_count'],
            'https': stats['https_count'],
            'syn': stats['syn_count'],
            'other': stats['other_count']
        }
    
    # Get alerts
    with alert_lock:
        current_alerts = alerts[-10:] if alerts else []
    
    # Prepare data for charts
    chart_data = {
        'protocols': {
            'labels': ['TCP', 'UDP', 'ICMP', 'Other'],
            'values': [
                current_stats['tcp'],
                current_stats['udp'],
                current_stats['icmp'],
                current_stats['other']
            ]
        },
        'services': {
            'labels': ['HTTP', 'HTTPS', 'DNS'],
            'values': [
                current_stats['http'],
                current_stats['https'],
                current_stats['dns']
            ]
        }
    }
    
    return render_template(
        "dashboard.html",
        packets=latest_packets,
        stats=current_stats,
        alerts=current_alerts,
        chart_data=chart_data
    )

# ==========================================
# ROUTE: PACKETS PAGE
# ==========================================
@app.route("/packets")
def packets_page():
    """Detailed packet view with filtering"""
    ip_filter = request.args.get("ip", "")
    protocol_filter = request.args.get("protocol", "")
    service_filter = request.args.get("service", "")
    
    # Load packets from CSV or memory
    with packet_lock:
        display_packets = packets[-200:] if packets else load_packets(200)
    
    # Apply filters
    if ip_filter:
        display_packets = [p for p in display_packets if 
                          ip_filter.lower() in p["src_ip"].lower() or 
                          ip_filter.lower() in p["dst_ip"].lower()]
    
    if protocol_filter:
        display_packets = [p for p in display_packets if 
                          p["protocol"].upper() == protocol_filter.upper()]
    
    if service_filter:
        display_packets = [p for p in display_packets if 
                          service_filter.upper() in p["service"].upper()]
    
    return render_template(
        "packets.html",
        packets=display_packets,
        total=len(display_packets),
        ip_filter=ip_filter,
        protocol_filter=protocol_filter,
        service_filter=service_filter
    )

# ==========================================
# ROUTE: ALERTS PAGE
# ==========================================
@app.route("/alerts")
def alerts_page():
    """Security alerts page"""
    with alert_lock:
        current_alerts = alerts
    
    severity_filter = request.args.get("severity", "")
    if severity_filter:
        current_alerts = [a for a in current_alerts if 
                         a.get('severity', '').upper() == severity_filter.upper()]
    
    return render_template("alerts.html", alerts=current_alerts)

# ==========================================
# ROUTE: ANALYTICS PAGE
# ==========================================
@app.route("/analytics")
def analytics_page():
    """Analytics and statistics page"""
    with stats_lock:
        # Get top talkers
        top_talkers = sorted(stats['top_talkers'].items(), 
                            key=lambda x: x[1], reverse=True)[:20]
        
        # Protocol distribution
        protocol_dist = {
            'TCP': stats['tcp_count'],
            'UDP': stats['udp_count'],
            'ICMP': stats['icmp_count'],
            'Other': stats['other_count']
        }
        
        # Service distribution
        service_dist = {
            'HTTP': stats['http_count'],
            'HTTPS': stats['https_count'],
            'DNS': stats['dns_count']
        }
    
    with alert_lock:
        alert_stats = {
            'total': len(alerts),
            'critical': len([a for a in alerts if a.get('severity') == 'CRITICAL']),
            'high': len([a for a in alerts if a.get('severity') == 'HIGH']),
            'medium': len([a for a in alerts if a.get('severity') == 'MEDIUM'])
        }
    
    return render_template(
        "analytics.html",
        top_talkers=top_talkers,
        protocol_dist=protocol_dist,
        service_dist=service_dist,
        alert_stats=alert_stats,
        stats=stats
    )

# ==========================================
# API ENDPOINTS
# ==========================================
@app.route("/api/stats")
def api_stats():
    """JSON API for statistics"""
    with stats_lock:
        return jsonify({
            'packet_count': stats['packet_count'],
            'tcp_count': stats['tcp_count'],
            'udp_count': stats['udp_count'],
            'icmp_count': stats['icmp_count'],
            'dns_count': stats['dns_count'],
            'http_count': stats['http_count'],
            'https_count': stats['https_count'],
            'syn_count': stats['syn_count'],
            'top_talkers': dict(sorted(stats['top_talkers'].items(), 
                                      key=lambda x: x[1], reverse=True)[:10])
        })

@app.route("/api/alerts")
def api_alerts():
    """JSON API for alerts"""
    limit = request.args.get("limit", 50, type=int)
    with alert_lock:
        return jsonify(alerts[-limit:] if alerts else [])

@app.route("/api/packets")
def api_packets():
    """JSON API for recent packets"""
    limit = request.args.get("limit", 50, type=int)
    with packet_lock:
        return jsonify(packets[-limit:] if packets else [])

@app.route("/api/history")
def api_history():
    """JSON API for historical data"""
    return jsonify(history)

# ==========================================
# ROUTE: DEBUG ROUTES
# ==========================================
@app.route("/debug/routes")
def debug_routes():
    """Debug route to show all available routes"""
    routes = []
    for rule in app.url_map.iter_rules():
        routes.append(f"{rule} -> {rule.endpoint}")
    return "<br>".join(routes)

# ==========================================
# ROUTE: EXPORT PACKETS
# ==========================================
@app.route("/export/csv")
def export_csv():
    """Export all packets as CSV"""
    try:
        with open(CSV_FILE, "r") as file:
            content = file.read()
        return Response(
            content,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment;filename=traffic_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"}
        )
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ==========================================
# ROUTE: CLEAR DATA
# ==========================================
@app.route("/clear")
def clear_data():
    """Clear all collected data (use with caution)"""
    with packet_lock:
        packets.clear()
    with stats_lock:
        for key in stats:
            if key == 'top_talkers':
                stats['top_talkers'].clear()
            else:
                stats[key] = 0
    with alert_lock:
        alerts.clear()
    return jsonify({'status': 'success', 'message': 'All data cleared'})

# ==========================================
# START APPLICATION
# ==========================================
if __name__ == "__main__":
    # Start sniffer in separate thread
    import packet_sniffer
    sniffer_thread = threading.Thread(target=packet_sniffer.start_sniffing, daemon=True)
    sniffer_thread.start()
    
    # Start background updater
    updater_thread = threading.Thread(target=background_updater, daemon=True)
    updater_thread.start()
    
    print("\n" + "="*60)
    print("🚀 NETWORK TRAFFIC ANALYZER - PHASE 5")
    print("="*60)
    print("🌐 Web Dashboard: http://localhost:5000")
    print("📊 Live visualizations with WebSocket updates")
    print("🚨 Security alerts monitoring")
    print("📈 Real-time analytics")
    print("="*60)
    print("Press Ctrl+C to stop\n")
    
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, allow_unsafe_werkzeug=True)