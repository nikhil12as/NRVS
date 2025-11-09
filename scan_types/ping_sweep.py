#!/usr/bin/env python3
"""
Ping Sweep Implementation for NRVS
"""

import socket
import time
import ipaddress
import subprocess
import platform
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any

class PingSweep:
    def __init__(self, timeout=1, verbose=0, max_workers=50):
        self.timeout = timeout
        self.verbose = verbose
        self.max_workers = max_workers
        
    def sweep(self, target: str) -> List[Dict[str, Any]]:
        """Perform ping sweep on network range"""
        print(f"[*] Starting ping sweep on: {target}")
        start_time = time.time()
        
        # Parse target into IP list
        targets = self._parse_target(target)
        if not targets:
            print("[-] No valid targets found")
            return []
            
        print(f"[*] Pinging {len(targets)} hosts...")
        
        alive_hosts = []
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_host = {
                executor.submit(self._ping_host, host): host 
                for host in targets
            }
            
            completed = 0
            total_hosts = len(targets)
            
            for future in as_completed(future_to_host):
                completed += 1
                host = future_to_host[future]
                
                try:
                    is_alive, response_time = future.result(timeout=self.timeout + 1)
                    if is_alive:
                        host_info = {
                            'ip': host,
                            'hostname': self._get_hostname(host),
                            'status': 'alive',
                            'response_time': f"{response_time:.3f}s",
                            'timestamp': time.time()
                        }
                        alive_hosts.append(host_info)
                        print(f"[+] {host} is alive ({response_time:.3f}s)")
                        
                except Exception as e:
                    if self.verbose > 1:
                        print(f"[-] Error pinging {host}: {e}")
                
                # Progress updates
                if completed % 20 == 0 and self.verbose > 0:
                    elapsed = time.time() - start_time
                    remaining = ((total_hosts - completed) / completed) * elapsed if completed > 0 else 0
                    print(f"[*] Ping sweep progress: {completed}/{total_hosts} (est. {remaining:.1f}s remaining)")
        
        sweep_time = time.time() - start_time
        print(f"[+] Ping sweep completed in {sweep_time:.2f}s - Found {len(alive_hosts)} alive hosts")
        
        return alive_hosts
    
    def _ping_host(self, host: str) -> tuple:
        """Ping a single host and return (is_alive, response_time)"""
        try:
            # Platform-specific ping command
            param = "-n" if platform.system().lower() == "windows" else "-c"
            timeout_param = "-w" if platform.system().lower() == "windows" else "-W"
            
            command = [
                "ping", param, "1", 
                timeout_param, str(int(self.timeout * 1000)), 
                host
            ]
            
            start_time = time.time()
            result = subprocess.run(
                command, 
                capture_output=True, 
                text=True,
                timeout=self.timeout + 1
            )
            response_time = time.time() - start_time
            
            return (result.returncode == 0, response_time)
            
        except subprocess.TimeoutExpired:
            return (False, self.timeout)
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] Ping error for {host}: {e}")
            return (False, self.timeout)
    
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
                # Try hostname resolution
                return [socket.gethostbyname(target)]
                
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
            
            # Create /24 network (skip .0 and .255)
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