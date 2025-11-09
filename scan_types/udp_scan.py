#!/usr/bin/env python3
"""
UDP Scan Implementation for NRVS
"""

import socket
import time
from typing import List, Dict, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

class UDPScanner:
    def __init__(self, timeout=3, verbose=0, max_workers=20):
        self.timeout = timeout
        self.verbose = verbose
        self.max_workers = max_workers
        self.results = []
        
    def scan(self, host: str, ports: List[int]) -> List[Dict[str, Any]]:
        """Perform UDP scan on target host"""
        print(f"[*] Starting UDP scan on {host}...")
        start_time = time.time()
        self.results = []
        
        # Common UDP ports to scan (reduced set for performance)
        common_udp_ports = self._get_common_udp_ports(ports)
        
        if self.verbose > 0:
            print(f"[*] Scanning {len(common_udp_ports)} common UDP ports...")
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_port = {
                executor.submit(self._scan_udp_port, host, port): port 
                for port in common_udp_ports
            }
            
            completed = 0
            total_ports = len(common_udp_ports)
            
            for future in as_completed(future_to_port):
                completed += 1
                port = future_to_port[future]
                
                try:
                    result = future.result(timeout=self.timeout + 2)
                    if result:
                        self.results.append(result)
                        if self.verbose > 0:
                            state = result['state']
                            service = result['service']
                            print(f"[+] {host}:{port}/udp - {state} ({service})")
                except:
                    pass
                
                # Progress updates
                if completed % 10 == 0 and self.verbose > 0:
                    elapsed = time.time() - start_time
                    remaining = ((total_ports - completed) / completed) * elapsed if completed > 0 else 0
                    print(f"[*] UDP scan progress: {completed}/{total_ports} (est. {remaining:.1f}s remaining)")
        
        scan_time = time.time() - start_time
        print(f"[+] UDP scan completed in {scan_time:.2f}s - Found {len(self.results)} responsive ports")
        
        return self.results
    
    def _scan_udp_port(self, host: str, port: int) -> Dict[str, Any]:
        """Scan a single UDP port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            
            # Try different probe methods based on port
            result = self._probe_udp_service(sock, host, port)
            sock.close()
            
            return result
            
        except Exception as e:
            if self.verbose > 2:
                print(f"[-] Error scanning UDP port {port}: {e}")
            return None
    
    def _probe_udp_service(self, sock: socket.socket, host: str, port: int) -> Dict[str, Any]:
        """Probe specific UDP services with appropriate packets"""
        service_info = {
            'port': port,
            'protocol': 'udp',
            'service': self._guess_udp_service(port),
            'state': 'closed'
        }
        
        try:
            # Service-specific probes
            probe_data = self._get_service_probe(port)
            
            if probe_data:
                sock.sendto(probe_data, (host, port))
            
            # Try to receive response
            response, addr = sock.recvfrom(1024)
            
            if response:
                service_info['state'] = 'open'
                service_info['banner'] = response.hex()[:100]  # Hex dump of first 100 chars
                
                # Try to decode as text if it looks like text
                try:
                    decoded = response.decode('utf-8', errors='ignore').strip()
                    if decoded and any(c.isprintable() for c in decoded):
                        service_info['banner'] = decoded[:200]
                except:
                    pass
                    
        except socket.timeout:
            # No response - port might be open or filtered
            service_info['state'] = 'open|filtered'
            
        except ConnectionRefusedError:
            # Port is definitely closed
            service_info['state'] = 'closed'
            
        except Exception as e:
            if self.verbose > 2:
                print(f"[-] UDP probe error on port {port}: {e}")
            service_info['state'] = 'unknown'
        
        # Only return if port is not definitely closed
        if service_info['state'] != 'closed':
            return service_info
        return None
    
    def _get_service_probe(self, port: int) -> bytes:
        """Get service-specific probe data"""
        probes = {
            # DNS query for google.com
            53: b'\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01',
            # SNMP probe
            161: b'\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x01\x00\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00',
            # NTP probe
            123: b'\x1b' + b'\x00' * 47,  # NTP version 3, mode 3 (client)
            # DHCP discovery (simplified)
            67: b'\x01\x01\x06\x00' + b'\x00' * 60,
            # TFTP read request for test file
            69: b'\x00\x01test.txt\x00octet\x00',
            # Syslog
            514: b'<14>UDP Scan Test',
            # NetBIOS name service
            137: b'\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01',
            # RIP request
            520: b'\x02\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00',
        }
        return probes.get(port, b'')  # Empty probe for other ports
    
    def _get_common_udp_ports(self, requested_ports: List[int]) -> List[int]:
        """Get common UDP ports to scan"""
        common_udp_ports = [
            # Network Services
            53,    # DNS
            67,    # DHCP Server
            68,    # DHCP Client
            69,    # TFTP
            123,   # NTP
            161,   # SNMP
            162,   # SNMP Trap
            514,   # Syslog
            520,   # RIP
            1900,  # UPnP
            5353,  # mDNS
            5355,  # LLMNR
            
            # Gaming & P2P
            27015, # Steam
            27016, # Steam
            27017, # Steam
            3478,  # STUN
            3479,  # STUN
            3480,  # STUN
            
            # Other Common
            137,   # NetBIOS
            138,   # NetBIOS
            500,   # IPSec
            4500,  # IPSec
            5060,  # SIP
        ]
        
        # If specific ports requested, use them
        if requested_ports and len(requested_ports) < 50:
            return [port for port in requested_ports if 1 <= port <= 65535]
        
        # Otherwise use common ports that were also requested
        if requested_ports:
            return [port for port in common_udp_ports if port in requested_ports]
        
        return common_udp_ports
    
    def _guess_udp_service(self, port: int) -> str:
        """Guess UDP service based on port number"""
        udp_services = {
            53: "dns", 67: "dhcp-server", 68: "dhcp-client", 69: "tftp",
            123: "ntp", 161: "snmp", 162: "snmptrap", 514: "syslog",
            520: "rip", 1900: "upnp", 5353: "mdns", 5355: "llmnr",
            137: "netbios-ns", 138: "netbios-dgm", 500: "ipsec",
            4500: "ipsec-nat-t", 5060: "sip", 27015: "steam",
            27016: "steam", 27017: "steam", 3478: "stun", 3479: "stun"
        }
        return udp_services.get(port, f"unknown({port})")