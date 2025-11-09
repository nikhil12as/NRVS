#!/usr/bin/env python3
"""
Enhanced device identification
"""

import socket
import subprocess

def enhanced_scan(ip):
    print(f"\n🔍 Enhanced scan of {ip}:")
    
    # Check common services
    common_ports = {
        21: 'FTP',
        22: 'SSH', 
        23: 'Telnet',
        53: 'DNS',
        80: 'HTTP',
        443: 'HTTPS',
        445: 'SMB (Windows)',
        548: 'AFP (Apple)',
        993: 'IMAPS',
        995: 'POP3S',
        1433: 'MSSQL',
        3306: 'MySQL',
        3389: 'RDP (Windows)',
        5353: 'mDNS (Apple)',
        5432: 'PostgreSQL',
        5900: 'VNC',
        62078: 'iPhone',
        9100: 'Printer'
    }
    
    open_ports = []
    for port, service in common_ports.items():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(1)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append((port, service))
                    print(f"   ✅ Port {port}: {service}")
        except:
            pass
    
    # Guess device type
    if open_ports:
        ports = [port for port, service in open_ports]
        
        if 80 in ports or 443 in ports:
            print("   🛜 Device: Router or Web Server")
        elif 445 in ports:
            print("   💻 Device: Windows Computer")
        elif 5353 in ports:
            print("   📱 Device: Apple Device (iPhone, Mac, etc.)")
        elif 62078 in ports:
            print("   📱 Device: iPhone")
        elif 9100 in ports:
            print("   🖨️  Device: Network Printer")
        elif 22 in ports:
            print("   🐧 Device: Linux Server/Computer")
        else:
            print("   📟 Device: Unknown (check router admin page)")
    else:
        print("   📱 Device: Likely mobile device or IoT device")

# Scan your unknown devices
ips_to_scan = ['192.168.1.2', '192.168.1.4', '192.168.1.6']

for ip in ips_to_scan:
    enhanced_scan(ip)

print("\n💡 Tip: Check your router admin page at http://192.168.1.1")
print("   This will show you all connected devices with their names!")