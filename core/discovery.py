#!/usr/bin/env python3
"""
Host Discovery Module for NRVS
"""

import socket
import time
import ipaddress
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any

class HostDiscovery:
    def __init__(self):
        self.timing = 3
        self.verbose = 0
        self.max_workers = 50
        self.timeout = max(1, 3 - self.timing)  # Adjust based on timing
        
    def discover_network(self, target: str) -> List[Dict[str, Any]]:
        """Discover active hosts on the network"""
        print(f"[*] Discovering devices on network: {target}")
        
        # Parse target into individual IPs
        targets = self._parse_target(target)
        if not targets:
            if self.verbose > 0:
                print("[-] No valid targets found")
            return []
            
        print(f"[*] Scanning {len(targets)} hosts...")
        
        alive_hosts = []
        
        # Use threading for faster discovery
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_host = {
                executor.submit(self._check_host_alive, host): host 
                for host in targets
            }
            
            completed = 0
            total = len(future_to_host)
            
            for future in as_completed(future_to_host):
                completed += 1
                host = future_to_host[future]
                
                try:
                    is_alive, hostname = future.result()
                    if is_alive:
                        host_info = {
                            'ip': host,
                            'hostname': hostname,
                            'status': 'up',
                            'mac': self._get_mac_address(host) if self.verbose > 1 else 'Unknown'
                        }
                        alive_hosts.append(host_info)
                        print(f"[+] Host alive: {host} ({hostname})")
                        
                except Exception as e:
                    if self.verbose > 1:
                        print(f"[-] Error checking {host}: {e}")
                
                # Progress update
                if completed % 50 == 0 and self.verbose > 0:
                    print(f"[*] Progress: {completed}/{total} hosts scanned")
        
        print(f"[+] Found {len(alive_hosts)} active devices")
        return alive_hosts
    
    def _parse_target(self, target: str) -> List[str]:
        """Parse target into list of IP addresses"""
        try:
            # Handle 'local' keyword
            if target.lower() == 'local':
                return self._get_local_network_ips()
            
            # Handle single IP
            try:
                ipaddress.ip_address(target)
                return [target]
            except ValueError:
                pass
            
            # Handle network ranges
            if '/' in target:
                return [str(ip) for ip in ipaddress.IPv4Network(target, strict=False)]
            
            # Handle IP ranges like 192.168.1.1-100
            if '-' in target:
                return self._parse_ip_range(target)
                
            # Try as hostname
            try:
                ip = socket.gethostbyname(target)
                return [ip]
            except socket.gaierror:
                pass
                
        except Exception as e:
            if self.verbose > 0:
                print(f"[-] Error parsing target '{target}': {e}")
        
        return []
    
    def _get_local_network_ips(self) -> List[str]:
        """Get all IPs in local network"""
        try:
            # Get local IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            
            # Create /24 network
            network_base = ".".join(local_ip.split(".")[:3])
            return [f"{network_base}.{i}" for i in range(1, 255)]
            
        except Exception as e:
            if self.verbose > 0:
                print(f"[-] Could not determine local network: {e}")
            
            # Fallback to common local ranges
            networks = []
            for base in ["192.168.1", "192.168.0", "10.0.0"]:
                networks.extend([f"{base}.{i}" for i in range(1, 255)])
            return networks
    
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
            if self.verbose > 0:
                print(f"[-] Error parsing IP range: {e}")
                
        return []
    
    def _check_host_alive(self, host: str) -> tuple:
        """Check if host is alive and get hostname"""
        is_alive = False
        hostname = "Unknown"
        
        # Method 1: Try common TCP ports
        common_ports = [22, 80, 443, 21, 23, 53, 3389]
        for port in common_ports:
            if self._check_tcp_port(host, port):
                is_alive = True
                break
        
        # Method 2: Try ICMP ping if TCP failed
        if not is_alive:
            is_alive = self._ping_host(host)
        
        # Get hostname if alive
        if is_alive:
            hostname = self._get_hostname(host)
            
        return (is_alive, hostname)
    
    def _check_tcp_port(self, host: str, port: int) -> bool:
        """Check if TCP port is open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except:
            return False
    
    def _ping_host(self, host: str) -> bool:
        """Ping host using ICMP"""
        try:
            import subprocess
            import platform
            
            # Platform-specific ping command
            param = "-n" if platform.system().lower() == "windows" else "-c"
            command = ["ping", param, "1", "-W", "1", host]
            
            result = subprocess.run(command, capture_output=True, text=True)
            return result.returncode == 0
            
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] Ping failed for {host}: {e}")
            return False
    
    def _get_hostname(self, host: str) -> str:
        """Get hostname from IP"""
        try:
            return socket.gethostbyaddr(host)[0]
        except:
            return "Unknown"
    
    def _get_mac_address(self, host: str) -> str:
        """Get MAC address (requires ARP table or special permissions)"""
        try:
            import subprocess
            import platform
            
            if platform.system().lower() == "windows":
                result = subprocess.run(["arp", "-a", host], capture_output=True, text=True)
            else:
                result = subprocess.run(["arp", "-n", host], capture_output=True, text=True)
                
            # Parse MAC address from output
            output = result.stdout
            if ":" in output or "-" in output:
                for line in output.split('\n'):
                    if host in line:
                        parts = line.split()
                        for part in parts:
                            if ':' in part or '-' in part:
                                return part
            return "Unknown"
        except:
            return "Unknown"