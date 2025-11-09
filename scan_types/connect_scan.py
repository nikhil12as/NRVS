#!/usr/bin/env python3
"""
TCP Connect Scan Implementation for NRVS
"""

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any

class ConnectScanner:
    def __init__(self, timeout=2, verbose=0, max_workers=50):
        self.timeout = timeout
        self.verbose = verbose
        self.max_workers = max_workers
        
    def scan(self, target: str, ports: List[int]) -> List[Dict[str, Any]]:
        """Perform TCP connect scan on target"""
        print(f"[*] Starting TCP connect scan on {target}...")
        start_time = time.time()
        
        open_ports = []
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_port = {
                executor.submit(self._connect_scan_port, target, port): port 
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
                        if self.verbose == 0:  # Only print in normal mode
                            service = result['service']
                            print(f"[+] {target}:{port} - OPEN ({service})")
                            
                except Exception as e:
                    if self.verbose > 1:
                        print(f"[-] Error scanning port {port}: {e}")
                
                # Progress updates
                if completed % 100 == 0 and self.verbose > 0:
                    elapsed = time.time() - start_time
                    remaining = ((total_ports - completed) / completed) * elapsed if completed > 0 else 0
                    print(f"[*] Connect scan progress: {completed}/{total_ports} (est. {remaining:.1f}s remaining)")
        
        scan_time = time.time() - start_time
        print(f"[+] TCP connect scan completed in {scan_time:.2f}s - Found {len(open_ports)} open ports")
        
        return sorted(open_ports, key=lambda x: x['port'])
    
    def _connect_scan_port(self, target: str, port: int) -> Dict[str, Any]:
        """Scan a single port using TCP connect"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            start_time = time.time()
            result = sock.connect_ex((target, port))
            response_time = time.time() - start_time
            
            sock.close()
            
            if result == 0:
                service = self._guess_service(port)
                
                if self.verbose > 0:
                    print(f"[+] {target}:{port} - OPEN ({service}) - {response_time:.3f}s")
                
                return {
                    'port': port,
                    'protocol': 'tcp',
                    'state': 'open',
                    'service': service,
                    'response_time': f"{response_time:.3f}s",
                    'scan_type': 'connect'
                }
            else:
                if self.verbose > 2:
                    print(f"[-] {target}:{port} - closed")
                    
        except socket.timeout:
            if self.verbose > 1:
                print(f"[-] {target}:{port} - timeout")
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] {target}:{port} - error: {e}")
        
        return None
    
    def _guess_service(self, port: int) -> str:
        """Guess service based on port number"""
        services = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
            80: "http", 110: "pop3", 135: "msrpc", 139: "netbios",
            143: "imap", 443: "https", 993: "imaps", 995: "pop3s",
            3389: "rdp", 5900: "vnc", 8080: "http-proxy", 8443: "https-alt",
            3306: "mysql", 5432: "postgresql", 27017: "mongodb",
            21: "ftp", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp",
            68: "dhcp", 69: "tftp", 123: "ntp", 161: "snmp", 162: "snmptrap",
            389: "ldap", 636: "ldaps", 993: "imaps", 995: "pop3s"
        }
        return services.get(port, "unknown")
    