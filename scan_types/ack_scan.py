#!/usr/bin/env python3
"""
ACK Scan for Firewall Detection - DEBUG VERSION
"""

import socket
import time
import os
from scapy.all import *
from scapy.layers.inet import IP, TCP, ICMP
from typing import List, Dict, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

class ACKScanner:
    def __init__(self, timeout=2, verbose=0, max_workers=30):
        self.timeout = timeout
        self.verbose = verbose
        self.max_workers = max_workers
        
    def scan(self, target: str, ports: List[int]) -> List[Dict[str, Any]]:
        """ACK scan to detect filtered/unfiltered ports"""
        print(f"[*] ACK Scanner: Starting scan on {target}...")
        print(f"[*] ACK Scanner: Running as root: {os.geteuid() == 0}")
        
        # Check root privileges
        if os.geteuid() != 0:
            print("[-] ACK Scanner: ROOT PRIVILEGES REQUIRED - returning empty list")
            return []
            
        try:
            print(f"[*] ACK Scanner: Performing real ACK scan on {len(ports)} ports...")
            results = []
            start_time = time.time()
            
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_to_port = {
                    executor.submit(self._ack_scan_port, target, port): port 
                    for port in ports
                }
                
                for future in as_completed(future_to_port):
                    port = future_to_port[future]
                    try:
                        result = future.result(timeout=self.timeout + 1)
                        if result:
                            results.append(result)
                            print(f"[+] ACK Scanner: {target}:{port} - {result['state']}")
                    except Exception as e:
                        print(f"[-] ACK Scanner: Error on port {port}: {e}")
            
            scan_time = time.time() - start_time
            print(f"[+] ACK Scanner: Completed in {scan_time:.2f}s - {len(results)} results")
            return results
            
        except Exception as e:
            print(f"[-] ACK Scanner: Critical error: {e}")
            return []
    
    def _ack_scan_port(self, target: str, port: int) -> Dict[str, Any]:
        """Perform ACK scan on single port"""
        try:
            print(f"[*] ACK Scanner: Scanning port {port}...")
            
            # Create ACK packet
            ack_packet = IP(dst=target)/TCP(dport=port, flags="A", seq=1000)
            
            # Send packet and receive response
            response = sr1(ack_packet, timeout=self.timeout, verbose=0, retry=0)
            
            if response:
                print(f"[*] ACK Scanner: Port {port} got response")
                
                if response.haslayer(TCP):
                    tcp_layer = response.getlayer(TCP)
                    print(f"[*] ACK Scanner: Port {port} - TCP flags: {tcp_layer.flags}")
                    
                    # RST response means port is unfiltered
                    if tcp_layer.flags == 0x14:  # RST
                        return {
                            'port': port,
                            'protocol': 'tcp',
                            'state': 'unfiltered',
                            'service': self._guess_service(port),
                            'scan_type': 'ack'
                        }
                
                # Check for ICMP errors (filtered)
                if response.haslayer(ICMP):
                    icmp_layer = response.getlayer(ICMP)
                    print(f"[*] ACK Scanner: Port {port} - ICMP type: {icmp_layer.type}")
                    # ICMP type 3 (Destination Unreachable) means filtered
                    if icmp_layer.type == 3:
                        return {
                            'port': port,
                            'protocol': 'tcp',
                            'state': 'filtered',
                            'service': self._guess_service(port),
                            'scan_type': 'ack'
                        }
            else:
                print(f"[*] ACK Scanner: Port {port} - No response")
            
            # No response - could be filtered or no firewall
            return {
                'port': port,
                'protocol': 'tcp',
                'state': 'no_response',
                'service': self._guess_service(port),
                'scan_type': 'ack'
            }
            
        except Exception as e:
            print(f"[-] ACK Scanner: Error on port {port}: {e}")
            return None
    
    def _guess_service(self, port: int) -> str:
        """Guess service based on port number"""
        services = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
            80: "http", 110: "pop3", 135: "msrpc", 139: "netbios",
            143: "imap", 443: "https", 993: "imaps", 995: "pop3s",
            3389: "rdp", 5900: "vnc", 8080: "http-proxy"
        }
        return services.get(port, "unknown")