#!/usr/bin/env python3
"""
ARP Scan Implementation for NRVS
"""

import socket
import time
import ipaddress
import subprocess
import platform
import re
from typing import List, Dict, Any
from concurrent.futures import ThreadPoolExecutor

class ARPScanner:
    def __init__(self, timeout=2, verbose=0, max_workers=30):
        self.timeout = timeout
        self.verbose = verbose
        self.max_workers = max_workers
        
    def scan(self, target: str) -> List[Dict[str, Any]]:
        """Perform ARP scan on network"""
        print(f"[*] Starting ARP scan on: {target}")
        start_time = time.time()
        
        # Parse target into IP list
        targets = self._parse_target(target)
        if not targets:
            print("[-] No valid targets found")
            return []
            
        print(f"[*] Scanning {len(targets)} hosts via ARP...")
        
        # Get ARP table first
        arp_table = self._get_arp_table()
        discovered_hosts = []
        
        # Scan targets using ARP
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_host = {
                executor.submit(self._arp_scan_host, host, arp_table): host 
                for host in targets
            }
            
            completed = 0
            total_hosts = len(targets)
            
            for future in future_to_host:
                host = future_to_host[future]
                try:
                    result = future.result(timeout=self.timeout + 1)
                    if result:
                        discovered_hosts.append(result)
                        if self.verbose > 0:
                            mac = result['mac']
                            print(f"[+] {host} - {mac}")
                            
                except:
                    pass
                
                completed += 1
                if completed % 20 == 0 and self.verbose > 0:
                    elapsed = time.time() - start_time
                    remaining = ((total_hosts - completed) / completed) * elapsed if completed > 0 else 0
                    print(f"[*] ARP scan progress: {completed}/{total_hosts} (est. {remaining:.1f}s remaining)")
        
        scan_time = time.time() - start_time
        print(f"[+] ARP scan completed in {scan_time:.2f}s - Found {len(discovered_hosts)} hosts")
        
        return discovered_hosts
    
    def _arp_scan_host(self, host: str, existing_arp_table: Dict) -> Dict[str, Any]:
        """Scan single host using ARP"""
        # Check if host is already in ARP table
        if host in existing_arp_table:
            return {
                'ip': host,
                'mac': existing_arp_table[host],
                'hostname': self._get_hostname(host),
                'status': 'active',
                'method': 'arp_cache',
                'timestamp': time.time()
            }
        
        # Try to force ARP resolution
        mac_address = self._force_arp_resolution(host)
        if mac_address:
            return {
                'ip': host,
                'mac': mac_address,
                'hostname': self._get_hostname(host),
                'status': 'active',
                'method': 'arp_probe',
                'timestamp': time.time()
            }
        
        return None
    
    def _get_arp_table(self) -> Dict[str, str]:
        """Get current ARP table"""
        arp_table = {}
        
        try:
            if platform.system().lower() == "windows":
                result = subprocess.run(["arp", "-a"], capture_output=True, text=True)
                # Parse Windows ARP output
                for line in result.stdout.split('\n'):
                    if '.' in line and 'dynamic' in line.lower():
                        parts = line.split()
                        if len(parts) >= 2:
                            ip = parts[0]
                            mac = parts[1]
                            if self._is_valid_mac(mac):
                                arp_table[ip] = mac
            else:
                # Linux/Mac
                result = subprocess.run(["arp", "-a"], capture_output=True, text=True)
                # Parse Unix ARP output
                for line in result.stdout.split('\n'):
                    if '(' in line and 'at' in line:
                        # Format: hostname (ip) at mac [ether] on interface
                        match = re.search(r'\(([0-9.]+)\) at ([0-9a-f:]+)', line)
                        if match:
                            ip = match.group(1)
                            mac = match.group(2)
                            if self._is_valid_mac(mac):
                                arp_table[ip] = mac
            
            if self.verbose > 1:
                print(f"[*] Found {len(arp_table)} entries in ARP table")
                
        except Exception as e:
            if self.verbose > 0:
                print(f"[-] Error reading ARP table: {e}")
        
        return arp_table
    
    def _force_arp_resolution(self, host: str) -> str:
        """Force ARP resolution by pinging the host"""
        try:
            # Ping the host to populate ARP table
            param = "-n" if platform.system().lower() == "windows" else "-c"
            command = ["ping", param, "1", "-W", "1", host]
            
            subprocess.run(command, capture_output=True, timeout=self.timeout)
            
            # Wait a moment for ARP table update
            time.sleep(0.1)
            
            # Check ARP table again
            updated_arp_table = self._get_arp_table()
            return updated_arp_table.get(host)
            
        except:
            return None
    
    def _parse_target(self, target: str) -> List[str]:
        """Parse target into list of IP addresses"""
        try:
            if target.lower() == 'local':
                return self._get_local_network()
            
            # Handle network ranges
            if '/' in target:
                return [str(ip) for ip in ipaddress.IPv4Network(target, strict=False)]
            
            # Handle IP ranges like 192.168.1.1-100
            if '-' in target:
                return self._parse_ip_range(target)
            
            # Single IP
            try:
                ipaddress.ip_address(target)
                return [target]
            except ValueError:
                return []
                
        except Exception as e:
            print(f"[-] Error parsing target: {e}")
            return []
    
    def _get_local_network(self) -> List[str]:
        """Get local network IP range"""
        try:
            # Get local IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            
            # Create /24 network
            network_base = ".".join(local_ip.split(".")[:3])
            return [f"{network_base}.{i}" for i in range(1, 254)]
            
        except Exception:
            # Fallback
            return [f"192.168.1.{i}" for i in range(1, 254)]
    
    def _parse_ip_range(self, target: str) -> List[str]:
        """Parse IP range like 192.168.1.1-100"""
        try:
            parts = target.split('.')
            if len(parts) != 4:
                return []
                
            base = '.'.join(parts[:3])
            range_part = parts[3]
            
            if '-' in range_part:
                start, end = map(int, range_part.split('-'))
                return [f"{base}.{i}" for i in range(start, end + 1)]
                
        except Exception as e:
            print(f"[-] Error parsing IP range: {e}")
            
        return []
    
    def _get_hostname(self, ip: str) -> str:
        """Get hostname for IP"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return "Unknown"
    
    def _is_valid_mac(self, mac: str) -> bool:
        """Check if MAC address format is valid"""
        mac_patterns = [
            r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$',
            r'^([0-9A-Fa-f]{4}\.){2}([0-9A-Fa-f]{4})$'
        ]
        
        for pattern in mac_patterns:
            if re.match(pattern, mac):
                return True
        return False