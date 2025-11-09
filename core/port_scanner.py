#!/usr/bin/env python3
"""
Enhanced Port Scanner for NRVS - Integrates All Scan Types
"""

import socket
import time
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any

class PortScanner:
    def __init__(self):
        self.scan_type = "tcp"
        self.timing = 3
        self.verbose = 0
        self.timeout = self._calculate_timeout()
        self.max_workers = 50
        
    def _calculate_timeout(self) -> float:
        """Calculate timeout based on timing template"""
        timeouts = {0: 2.0, 1: 1.5, 2: 1.0, 3: 0.5, 4: 0.3, 5: 0.1}
        return timeouts.get(self.timing, 0.5)
    
    def scan_host(self, target: str, ports: List[int]) -> List[Dict[str, Any]]:
        """Scan a host for open ports using specified scan type"""
        print(f"[*] Scanning {len(ports)} ports on {target} using {self.scan_type.upper()} scan...")
        print(f"[*] DEBUG: scan_type = '{self.scan_type}'")
        start_time = time.time()
        
        # Route to appropriate scan type
        if self.scan_type == "syn":
            print(f"[*] DEBUG: Routing to SYN scan")
            return self._syn_scan(target, ports, start_time)
        elif self.scan_type == "udp":
            print(f"[*] DEBUG: Routing to UDP scan")
            return self._udp_scan(target, ports, start_time)
        elif self.scan_type == "connect":
            print(f"[*] DEBUG: Routing to Connect scan")
            return self._connect_scan(target, ports, start_time)
        elif self.scan_type == "ack":
            print(f"[*] DEBUG: Routing to ACK scan")
            return self._ack_scan(target, ports, start_time)
        elif self.scan_type in ["fin", "null", "xmas"]:
            print(f"[*] DEBUG: Routing to Stealth scan")
            return self._stealth_scan(target, ports, start_time)
        else:
            # Default to TCP connect
            print(f"[*] DEBUG: Defaulting to TCP connect")
            return self._connect_scan(target, ports, start_time)
    
    def _connect_scan(self, target: str, ports: List[int], start_time: float) -> List[Dict[str, Any]]:
        """TCP Connect scan"""
        print(f"[*] DEBUG: Starting TCP Connect scan")
        try:
            from scan_types.connect_scan import ConnectScanner
            scanner = ConnectScanner(
                timeout=self.timeout, 
                verbose=self.verbose, 
                max_workers=self.max_workers
            )
            return scanner.scan(target, ports)
        except ImportError:
            print("[-] Connect scanner not available, using fallback")
            return self._tcp_connect_fallback(target, ports, start_time)
    
    def _syn_scan(self, target: str, ports: List[int], start_time: float) -> List[Dict[str, Any]]:
        """SYN Stealth scan"""
        print(f"[*] DEBUG: Starting SYN scan")
        try:
            from scan_types.syn_scan import SYNScanner
            scanner = SYNScanner(
                timeout=self.timeout, 
                verbose=self.verbose, 
                max_workers=self.max_workers
            )
            return scanner.scan(target, ports)
        except ImportError:
            print("[-] SYN scanner not available, falling back to TCP connect")
            return self._tcp_connect_fallback(target, ports, start_time)
    
    def _udp_scan(self, target: str, ports: List[int], start_time: float) -> List[Dict[str, Any]]:
        """UDP scan"""
        print(f"[*] DEBUG: Starting UDP scan")
        try:
            from scan_types.udp_scan import UDPScanner
            scanner = UDPScanner(
                timeout=self.timeout * 2,  # UDP needs longer timeout
                verbose=self.verbose, 
                max_workers=min(20, self.max_workers)  # UDP is slower
            )
            return scanner.scan(target, ports)
        except ImportError:
            print("[-] UDP scanner not available, using basic UDP scan")
            return self._basic_udp_scan(target, ports, start_time)
    
    def _ack_scan(self, target: str, ports: List[int], start_time: float) -> List[Dict[str, Any]]:
        """ACK scan for firewall detection"""
        print(f"[*] DEBUG: Entering _ack_scan method")
        print(f"[*] DEBUG: Running as root: {os.geteuid() == 0}")
        
        try:
            from scan_types.ack_scan import ACKScanner
            print(f"[*] DEBUG: ACKScanner imported successfully")
            
            scanner = ACKScanner(
                timeout=self.timeout, 
                verbose=self.verbose, 
                max_workers=self.max_workers
            )
            print(f"[*] DEBUG: ACKScanner instance created")
            
            print(f"[*] Performing real ACK scan on {target}...")
            results = scanner.scan(target, ports)
            print(f"[*] DEBUG: ACKScanner.scan() returned {len(results)} results")

            # If ACK scan returned results, use them
            if results:
                print(f"[*] DEBUG: Using ACK scan results")
                return results
            else:
                # If ACK scan returned empty (no root), fallback
                print("[-] ACK scan returned no results, falling back to TCP connect")
                return self._tcp_connect_fallback(target, ports, start_time)
                
        except ImportError as e:
            print(f"[-] ACK scanner not available: {e}")
            return self._tcp_connect_fallback(target, ports, start_time)
        except Exception as e:
            print(f"[-] ACK scan error: {e}")
            return self._tcp_connect_fallback(target, ports, start_time)
    
    def _stealth_scan(self, target: str, ports: List[int], start_time: float) -> List[Dict[str, Any]]:
        """Stealth scans (FIN, NULL, XMAS)"""
        print(f"[*] DEBUG: Starting {self.scan_type.upper()} scan")
        try:
            from scan_types.stealth_scanner import StealthScanner
            scanner = StealthScanner(
                timeout=self.timeout, 
                verbose=self.verbose, 
                max_workers=self.max_workers
            )
            
            if self.scan_type == "fin":
                return scanner.fin_scan(target, ports)
            elif self.scan_type == "null":
                return scanner.null_scan(target, ports)
            elif self.scan_type == "xmas":
                return scanner.xmas_scan(target, ports)
            else:
                return []
                
        except ImportError:
            print(f"[-] {self.scan_type.upper()} scanner not available")
            return []
    
    def _tcp_connect_fallback(self, target: str, ports: List[int], start_time: float) -> List[Dict[str, Any]]:
        """Fallback TCP connect scan"""
        print(f"[*] DEBUG: Starting TCP connect fallback")
        open_ports = []
        
        def check_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((target, port))
                sock.close()
                
                if result == 0:
                    service = self._guess_service(port)
                    if self.verbose == 0:
                        print(f"[+] {target}:{port} - OPEN ({service})")
                    return {
                        'port': port,
                        'protocol': 'tcp',
                        'state': 'open',
                        'service': service
                    }
            except:
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_port = {
                executor.submit(check_port, port): port 
                for port in ports
            }
            
            completed = 0
            total_ports = len(ports)
            
            for future in as_completed(future_to_port):
                completed += 1
                result = future.result()
                if result:
                    open_ports.append(result)
                
                if completed % 100 == 0 and self.verbose > 0:
                    elapsed = time.time() - start_time
                    remaining = ((total_ports - completed) / completed) * elapsed if completed > 0 else 0
                    print(f"[*] Scan progress: {completed}/{total_ports} (est. {remaining:.1f}s remaining)")
        
        scan_time = time.time() - start_time
        print(f"[+] TCP connect scan completed in {scan_time:.2f}s - Found {len(open_ports)} open ports")
        return sorted(open_ports, key=lambda x: x['port'])
    
    def _basic_udp_scan(self, target: str, ports: List[int], start_time: float) -> List[Dict[str, Any]]:
        """Basic UDP scan fallback"""
        print(f"[*] DEBUG: Starting basic UDP scan fallback")
        open_ports = []
        
        def check_udp_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(self.timeout * 2)
                
                try:
                    sock.sendto(b'', (target, port))
                    data, addr = sock.recvfrom(1024)
                    return {
                        'port': port,
                        'protocol': 'udp',
                        'state': 'open',
                        'service': self._guess_udp_service(port)
                    }
                except socket.timeout:
                    return {
                        'port': port,
                        'protocol': 'udp',
                        'state': 'open|filtered',
                        'service': self._guess_udp_service(port)
                    }
                except ConnectionRefusedError:
                    return None
            except:
                return None
        
        # Scan common UDP ports only
        common_udp_ports = [port for port in ports if port in [53, 67, 68, 69, 123, 161, 162, 514]]
        
        with ThreadPoolExecutor(max_workers=min(10, self.max_workers)) as executor:
            future_to_port = {
                executor.submit(check_udp_port, port): port 
                for port in common_udp_ports
            }
            
            for future in as_completed(future_to_port):
                result = future.result()
                if result:
                    open_ports.append(result)
                    if self.verbose:
                        print(f"[+] {target}:{result['port']}/udp - {result['state']}")
        
        return open_ports
    
    def _guess_service(self, port: int) -> str:
        """Guess TCP service based on port number"""
        services = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
            80: "http", 110: "pop3", 135: "msrpc", 139: "netbios-ssn",
            143: "imap", 443: "https", 445:"microsoft-ds", 902:"vmware-auth", 912:"vmware-auth", 993: "imaps", 995: "pop3s",
            3389: "rdp", 5900: "vnc", 8080: "http-proxy", 8443: "https-alt",
            3306: "mysql", 5432: "postgresql", 27017: "mongodb"
        }
        return services.get(port, "unknown")
    
    def _guess_udp_service(self, port: int) -> str:
        """Guess UDP service based on port number"""
        udp_services = {
            53: "dns", 67: "dhcp-server", 68: "dhcp-client", 69: "tftp",
            123: "ntp", 161: "snmp", 162: "snmptrap", 514: "syslog"
        }
        return udp_services.get(port, "unknown")