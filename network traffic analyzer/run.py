#!/usr/bin/env python3
"""
Network Traffic Analyzer - Master Runner
Phase 5: Full Dashboard with Live Visualizations
"""

import sys
import os
import threading
import time
from datetime import datetime

def check_privileges():
    """Check if running with appropriate privileges"""
    if os.name == 'posix':  # Linux/Mac
        try:
            if os.geteuid() != 0:
                print("⚠️  Warning: Not running as root. Packet capture may not work.")
                print("   Run with: sudo python3 run.py")
                return False
        except:
            pass
    return True

def main():
    print("="*70)
    print("🚀 NETWORK TRAFFIC ANALYZER - PHASE 5")
    print("="*70)
    print(f"📅 Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*70)
    
    # Check privileges
    if not check_privileges():
        response = input("Continue anyway? (y/n): ")
        if response.lower() != 'y':
            sys.exit(0)
    
    # Import modules
    try:
        import packet_sniffer
        from app import app, socketio
    except ImportError as e:
        print(f"❌ Error importing modules: {e}")
        print("Make sure all files are in the same directory:")
        print("  - app.py")
        print("  - packet_sniffer.py")
        print("  - shared.py")
        print("  - templates/ (folder with HTML files)")
        sys.exit(1)
    
    # Start packet sniffer in background thread
    print("\n🔍 Starting packet sniffer...")
    sniffer_thread = threading.Thread(
        target=packet_sniffer.start_sniffing, 
        daemon=True
    )
    sniffer_thread.start()
    
    # Wait a moment for sniffer to initialize
    time.sleep(1)
    
    # Start Flask with Socket.IO
    print("\n🌐 Starting web dashboard...")
    print("="*70)
    print("✅ All systems ready!")
    print("📊 Dashboard URL: http://localhost:5000")
    print("📡 WebSocket: ws://localhost:5000")
    print("="*70)
    print("Press Ctrl+C to stop all services\n")
    
    try:
        socketio.run(app, host='0.0.0.0', port=5000, debug=False, allow_unsafe_werkzeug=True)
    except KeyboardInterrupt:
        print("\n\n👋 Shutting down gracefully...")
        sys.exit(0)
    except Exception as e:
        print(f"❌ Error starting web server: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()