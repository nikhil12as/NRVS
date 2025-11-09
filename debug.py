#!/usr/bin/env python3
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.service_detector import ServiceDetector

print("🔍 DEBUGGING BANNER GRABBING FAILURE")
print("=" * 50)

# Create detector with maximum verbosity
detector = ServiceDetector(verbose=3, timeout=10)

print("🧪 TESTING SSH BANNER GRABBING ON scanme.nmap.org:22")

try:
    test_ports = [{'port': 22}]
    services = detector.detect_services('scanme.nmap.org', test_ports)
    
    print(f"📦 FINAL RESULT: {services}")
    
    if services and 22 in services:
        ssh_info = services[22]
        print(f"📋 DETAILED SSH INFO:")
        print(f"   Service: {ssh_info['service']}")
        print(f"   Version: {ssh_info['version']}")
        print(f"   Banner: {ssh_info['banner']}")
        print(f"   SSL: {ssh_info['ssl']}")
        
        if 'OpenSSH' in ssh_info.get('version', ''):
            print("🎉 SUCCESS: Real SSH version detected!")
        else:
            print("❌ BANNER GRABBING FAILED: Using fallback method")
    else:
        print("❌ NO SERVICES DETECTED")
        
except Exception as e:
    print(f"💥 ERROR: {e}")
    import traceback
    traceback.print_exc()

print("\n🔧 MANUAL BANNER TEST:")
print("Testing SSH connection manually...")

import socket
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(('scanme.nmap.org', 22))
    banner = sock.recv(1024).decode('utf-8', errors='ignore')
    print(f"📡 RAW SSH BANNER: {banner}")
    sock.close()
except Exception as e:
    print(f"❌ MANUAL TEST FAILED: {e}")