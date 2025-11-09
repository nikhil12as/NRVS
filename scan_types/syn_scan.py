#!/usr/bin/env python3
"""
SYN Stealth Scan Implementation using Scapy
"""

import socket
import time
import os
from scapy.all import *
from scapy.layers.inet import IP, TCP, ICMP  # FIXED: Added ICMP import
from typing import List, Dict, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

class SYNScanner:
    def __init__(self, timeout=2, verbose=0, max_workers=50):
        self.timeout = timeout
        self.verbose = verbose
        self.max_workers = max_workers
        self.results = []
        self.scanning = True
        self.lock = threading.Lock()
        
    def scan(self, host: str, ports: List[int]) -> List[Dict[str, Any]]:
        """Perform SYN stealth scan on target host"""
        print(f"[*] Starting SYN stealth scan on {host}...")
        self.results = []
        self.scanning = True
        
        # Check for root privileges
        if os.geteuid() != 0:
            print("[-] SYN scan requires root privileges. Falling back to TCP connect.")
            return self._fallback_connect_scan(host, ports)
        
        try:
            start_time = time.time()
            
            # Use threading for port scanning
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_to_port = {
                    executor.submit(self._scan_single_port, host, port): port 
                    for port in ports
                }
                
                completed = 0
                total_ports = len(ports)
                
                for future in as_completed(future_to_port):
                    if not self.scanning:
                        break
                        
                    completed += 1
                    port = future_to_port[future]
                    
                    try:
                        future.result(timeout=self.timeout + 1)
                    except:
                        pass
                    
                    # Progress updates
                    if completed % 50 == 0 and self.verbose > 0:
                        elapsed = time.time() - start_time
                        remaining = ((total_ports - completed) / completed) * elapsed if completed > 0 else 0
                        print(f"[*] SYN scan progress: {completed}/{total_ports} (est. {remaining:.1f}s remaining)")
            
            scan_time = time.time() - start_time
            print(f"[+] SYN scan completed in {scan_time:.2f}s - Found {len(self.results)} open ports")
            
            return self.results
            
        except Exception as e:
            print(f"[-] SYN scan error: {e}")
            print("[-] Falling back to TCP connect scan")
            return self._fallback_connect_scan(host, ports)
    
    def _scan_single_port(self, host: str, port: int):
        """Scan a single port using SYN packets"""
        if not self.scanning:
            return
            
        try:
            # Create SYN packet
            syn_packet = IP(dst=host)/TCP(dport=port, flags="S", seq=1000)
            
            # Send packet and receive response with timeout
            response = sr1(syn_packet, timeout=self.timeout, verbose=0, retry=0)
            
            if response and response.haslayer(TCP):
                tcp_layer = response.getlayer(TCP)
                
                # Check for SYN-ACK response (port open)
                if tcp_layer.flags == 0x12:  # SYN-ACK
                    # Send RST to close the connection gracefully
                    rst_packet = IP(dst=host)/TCP(dport=port, flags="R")
                    send(rst_packet, verbose=0)
                    
                    service = self._guess_service(port)
                    
                    with self.lock:
                        self.results.append({
                            'port': port,
                            'protocol': 'tcp',
                            'state': 'open',
                            'service': service,
                            'scan_type': 'syn'
                        })
                    
                    if self.verbose > 0:
                        print(f"[+] {host}:{port} - OPEN ({service})")
                        
                # Check for RST response (port closed)
                elif tcp_layer.flags == 0x14:  # RST
                    if self.verbose > 2:
                        print(f"[-] {host}:{port} - closed")
                        
            # No response or ICMP error (port filtered)
            elif response and response.haslayer(ICMP):  # FIXED: ICMP is now imported
                if self.verbose > 2:
                    print(f"[-] {host}:{port} - filtered")
                    
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] Error scanning {host}:{port} - {e}")
    
    def _fallback_connect_scan(self, host: str, ports: List[int]) -> List[Dict[str, Any]]:
        """Fallback to TCP connect scan when SYN is not available"""
        print("[*] Using TCP connect scan as fallback...")
        open_ports = []
        start_time = time.time()
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_port = {
                executor.submit(self._connect_scan_port, host, port): port 
                for port in ports
            }
            
            completed = 0
            total_ports = len(ports)
            
            for future in as_completed(future_to_port):
                completed += 1
                port = future_to_port[future]
                
                try:
                    result = future.result(timeout=self.timeout + 1)
                    if result:
                        open_ports.append(result)
                        if self.verbose == 0:
                            service = result['service']
                            print(f"[+] {host}:{port} - OPEN ({service})")
                except:
                    pass
                
                # Progress updates
                if completed % 100 == 0 and self.verbose > 0:
                    elapsed = time.time() - start_time
                    remaining = ((total_ports - completed) / completed) * elapsed if completed > 0 else 0
                    print(f"[*] TCP scan progress: {completed}/{total_ports} (est. {remaining:.1f}s remaining)")
        
        scan_time = time.time() - start_time
        print(f"[+] TCP connect scan completed in {scan_time:.2f}s - Found {len(open_ports)} open ports")
        return open_ports
    
    def _connect_scan_port(self, host: str, port: int) -> Dict[str, Any]:
        """TCP connect scan for a single port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            start_time = time.time()
            result = sock.connect_ex((host, port))
            response_time = time.time() - start_time
            
            sock.close()
            
            if result == 0:
                service = self._guess_service(port)
                
                if self.verbose > 0:
                    print(f"[+] {host}:{port} - OPEN ({service}) - {response_time:.3f}s")
                
                return {
                    'port': port,
                    'protocol': 'tcp',
                    'state': 'open',
                    'service': service,
                    'response_time': f"{response_time:.3f}s",
                    'scan_type': 'tcp_connect'
                }
            else:
                if self.verbose > 2:
                    print(f"[-] {host}:{port} - closed")
                    
        except socket.timeout:
            if self.verbose > 1:
                print(f"[-] {host}:{port} - timeout")
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] {host}:{port} - error: {e}")
        
        return None
    
    def _guess_service(self, port: int) -> str:
        """Guess service based on port number"""
        services = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
            80: "http", 110: "pop3", 135: "msrpc", 139: "netbios",
            143: "imap", 443: "https", 993: "imaps", 995: "pop3s",
            3389: "rdp", 5900: "vnc", 8080: "http-proxy", 8443: "https-alt",
            21: "ftp", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp",
            68: "dhcp", 69: "tftp", 123: "ntp", 161: "snmp", 162: "snmptrap",
            389: "ldap", 636: "ldaps", 993: "imaps", 995: "pop3s"
        }
        return services.get(port, "unknown")
    
    def stop_scan(self):
        """Stop the ongoing scan"""
        self.scanning = False