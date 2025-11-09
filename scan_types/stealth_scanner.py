#!/usr/bin/env python3
"""
Advanced Stealth Scans (FIN, NULL, XMAS) for NRVS
"""

import socket
import time
from scapy.all import *
from scapy.layers.inet import IP, TCP
from typing import List, Dict, Any
from concurrent.futures import ThreadPoolExecutor

class StealthScanner:
    def __init__(self, timeout=2, verbose=0, max_workers=30):
        self.timeout = timeout
        self.verbose = verbose
        self.max_workers = max_workers
        
    def fin_scan(self, target: str, ports: List[int]) -> List[Dict[str, Any]]:
        """FIN scan - sends FIN packets to bypass some firewalls"""
        print(f"[*] Starting FIN stealth scan on {target}...")
        return self._stealth_scan(target, ports, "FIN", "F")
    
    def null_scan(self, target: str, ports: List[int]) -> List[Dict[str, Any]]:
        """NULL scan - sends packets with no flags set"""
        print(f"[*] Starting NULL scan on {target}...")
        return self._stealth_scan(target, ports, "NULL", "")
    
    def xmas_scan(self, target: str, ports: List[int]) -> List[Dict[str, Any]]:
        """XMAS scan - sends packets with FIN, URG, PUSH flags"""
        print(f"[*] Starting XMAS scan on {target}...")
        return self._stealth_scan(target, ports, "XMAS", "FPU")
    
    def _stealth_scan(self, target: str, ports: List[int], scan_type: str, flags: str) -> List[Dict[str, Any]]:
        """Perform stealth scan with specified flags"""
        if os.geteuid() != 0:
            print(f"[-] {scan_type} scan requires root privileges")
            return []
            
        try:
            open_ports = []
            start_time = time.time()
            
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_to_port = {
                    executor.submit(self._scan_port_stealth, target, port, flags, scan_type): port 
                    for port in ports
                }
                
                for future in future_to_port:
                    port = future_to_port[future]
                    try:
                        result = future.result(timeout=self.timeout + 1)
                        if result:
                            open_ports.append(result)
                            if self.verbose > 0:
                                print(f"[+] {target}:{port} - {result['state']} ({scan_type})")
                    except:
                        pass
            
            scan_time = time.time() - start_time
            print(f"[+] {scan_type} scan completed in {scan_time:.2f}s - Found {len(open_ports)} ports")
            return open_ports
            
        except Exception as e:
            print(f"[-] {scan_type} scan error: {e}")
            return []
    
    def _scan_port_stealth(self, target: str, port: int, flags: str, scan_type: str) -> Dict[str, Any]:
        """Scan single port with stealth technique"""
        try:
            # Create packet with specified flags
            packet = IP(dst=target)/TCP(dport=port, flags=flags)
            
            # Send packet and receive response
            response = sr1(packet, timeout=self.timeout, verbose=0)
            
            if response and response.haslayer(TCP):
                tcp_layer = response.getlayer(TCP)
                
                # RST response means port is closed
                # No response means port is open|filtered
                if tcp_layer.flags == 0x14:  # RST
                    return None
                else:
                    # No RST response - port might be open
                    return {
                        'port': port,
                        'protocol': 'tcp',
                        'state': 'open|filtered',
                        'service': self._guess_service(port),
                        'scan_type': scan_type.lower()
                    }
            
            # No response - port might be open or filtered
            return {
                'port': port,
                'protocol': 'tcp', 
                'state': 'open|filtered',
                'service': self._guess_service(port),
                'scan_type': scan_type.lower()
            }
            
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] {scan_type} scan error for {target}:{port}: {e}")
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