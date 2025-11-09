#!/usr/bin/env python3
"""
OS Detection Implementation for NRVS
"""

import socket
import time
from typing import Dict, Any
import subprocess
import platform as sys_platform

class OSDetector:
    def __init__(self, timeout=3, verbose=0):
        self.timeout = timeout
        self.verbose = verbose
        
    def detect_os(self, target: str) -> Dict[str, Any]:
        """Detect operating system of target"""
        print(f"[*] Detecting OS for {target}...")
        start_time = time.time()
        
        os_info = {
            'target': target,
            'os_family': 'Unknown',
            'os_version': 'Unknown',
            'accuracy': 'low',
            'method': 'ttl_analysis',
            'timestamp': time.time()
        }
        
        # Method 1: TTL Analysis
        ttl_info = self._ttl_analysis(target)
        if ttl_info:
            os_info.update(ttl_info)
            os_info['accuracy'] = 'medium'
        
        # Method 2: TCP/IP Stack Fingerprinting
        if os_info['accuracy'] != 'high':
            stack_info = self._tcp_stack_fingerprinting(target)
            if stack_info and stack_info.get('accuracy') == 'high':
                os_info.update(stack_info)
        
        # Method 3: Service Banner Analysis
        if os_info['accuracy'] != 'high':
            banner_info = self._banner_analysis(target)
            if banner_info:
                os_info.update(banner_info)
                if banner_info.get('accuracy') == 'high':
                    os_info['accuracy'] = 'high'
        
        detection_time = time.time() - start_time
        os_info['detection_time'] = f"{detection_time:.2f}s"
        
        print(f"[+] OS Detection: {os_info['os_family']} (Accuracy: {os_info['accuracy']})")
        
        return os_info
    
    def _ttl_analysis(self, target: str) -> Dict[str, Any]:
        """OS detection using TTL values"""
        try:
            # Ping target to get TTL
            param = "-n" if sys_platform.system().lower() == "windows" else "-c"
            command = ["ping", param, "1", target]
            
            result = subprocess.run(command, capture_output=True, text=True, timeout=self.timeout)
            output = result.stdout
            
            # Extract TTL from ping output
            ttl = None
            for line in output.split('\n'):
                if 'ttl=' in line.lower() or 'time to live=' in line.lower():
                    # Extract TTL value
                    import re
                    ttl_match = re.search(r'ttl=(\d+)', line.lower())
                    if ttl_match:
                        ttl = int(ttl_match.group(1))
                        break
            
            if ttl:
                return self._analyze_ttl(ttl, target)
                
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] TTL analysis error: {e}")
        
        return {}
    
    def _analyze_ttl(self, ttl: int, target: str) -> Dict[str, Any]:
        """Analyze TTL value to determine OS"""
        # Common TTL values for different OS families
        ttl_ranges = {
            'Windows': (128, 128),
            'Linux/Unix': (64, 64),
            'Cisco': (255, 255),
            'Solaris': (255, 255),
            'FreeBSD': (64, 64),
            'MacOS': (64, 64)
        }
        
        # Account for network hops (subtract common hop counts)
        estimated_hops = 10  # Conservative estimate
        original_ttl = ttl + estimated_hops
        
        for os_family, (min_ttl, max_ttl) in ttl_ranges.items():
            if min_ttl <= original_ttl <= max_ttl:
                return {
                    'os_family': os_family,
                    'detected_ttl': ttl,
                    'estimated_original_ttl': original_ttl,
                    'method': 'ttl_analysis',
                    'accuracy': 'medium'
                }
        
        # Fallback based on common initial TTLs
        if ttl > 100:
            return {
                'os_family': 'Windows',
                'detected_ttl': ttl,
                'estimated_original_ttl': original_ttl,
                'method': 'ttl_analysis',
                'accuracy': 'low'
            }
        else:
            return {
                'os_family': 'Linux/Unix',
                'detected_ttl': ttl,
                'estimated_original_ttl': original_ttl,
                'method': 'ttl_analysis',
                'accuracy': 'low'
            }
    
    def _tcp_stack_fingerprinting(self, target: str) -> Dict[str, Any]:
        """TCP/IP stack fingerprinting"""
        try:
            # Test various TCP behaviors
            behaviors = {}
            
            # Test TCP window size
            window_size = self._test_tcp_window(target, 80)
            if window_size:
                behaviors['window_size'] = window_size
            
            # Test TCP flags behavior
            flags_behavior = self._test_tcp_flags(target)
            if flags_behavior:
                behaviors['flags_behavior'] = flags_behavior
            
            # Analyze behaviors to determine OS
            if behaviors:
                return self._analyze_tcp_behaviors(behaviors)
                
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] TCP stack fingerprinting error: {e}")
        
        return {}
    
    def _test_tcp_window(self, target: str, port: int) -> int:
        """Test TCP window size"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((target, port))
            
            # Get window size (this is simplified)
            window_size = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            sock.close()
            
            return window_size
            
        except:
            return None
    
    def _test_tcp_flags(self, target: str) -> Dict[str, Any]:
        """Test TCP flags behavior (simplified)"""
        # This would normally use raw sockets for detailed analysis
        # For now, return basic info
        return {
            'method': 'simplified',
            'notes': 'Full TCP fingerprinting requires raw sockets'
        }
    
    def _analyze_tcp_behaviors(self, behaviors: Dict) -> Dict[str, Any]:
        """Analyze TCP behaviors to determine OS"""
        # Simplified analysis - in real implementation, this would use
        # a database of TCP stack behaviors like nmap OS detection
        window_size = behaviors.get('window_size')
        
        if window_size:
            if window_size >= 65535:
                return {
                    'os_family': 'Linux/Unix',
                    'tcp_window_size': window_size,
                    'method': 'tcp_stack',
                    'accuracy': 'medium'
                }
            elif 8192 <= window_size <= 65535:
                return {
                    'os_family': 'Windows',
                    'tcp_window_size': window_size,
                    'method': 'tcp_stack', 
                    'accuracy': 'medium'
                }
        
        return {
            'os_family': 'Unknown',
            'method': 'tcp_stack',
            'accuracy': 'low'
        }
    
    def _banner_analysis(self, target: str) -> Dict[str, Any]:
        """Analyze service banners for OS clues"""
        common_ports = [21, 22, 23, 25, 80, 110, 443, 3389]
        
        for port in common_ports:
            try:
                banner = self._grab_banner(target, port)
                if banner:
                    os_info = self._analyze_banner(banner, port)
                    if os_info:
                        return os_info
            except:
                continue
        
        return {}
    
    def _grab_banner(self, target: str, port: int) -> str:
        """Grab service banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((target, port))
            
            # Try to receive banner
            sock.settimeout(2.0)
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            
            return banner.strip() if banner else None
            
        except:
            return None
    
    def _analyze_banner(self, banner: str, port: int) -> Dict[str, Any]:
        """Analyze banner for OS information"""
        banner_lower = banner.lower()
        
        # SSH banners
        if port == 22:
            if 'openssh' in banner_lower:
                if 'windows' in banner_lower:
                    return {
                        'os_family': 'Windows',
                        'service': 'OpenSSH',
                        'method': 'banner_analysis',
                        'accuracy': 'high'
                    }
                else:
                    return {
                        'os_family': 'Linux/Unix', 
                        'service': 'OpenSSH',
                        'method': 'banner_analysis',
                        'accuracy': 'high'
                    }
        
        # HTTP headers
        if port in [80, 443, 8080, 8443]:
            if 'server:' in banner_lower:
                if 'microsoft' in banner_lower or 'iis' in banner_lower:
                    return {
                        'os_family': 'Windows Server',
                        'web_server': 'IIS',
                        'method': 'banner_analysis',
                        'accuracy': 'high'
                    }
                elif 'apache' in banner_lower:
                    return {
                        'os_family': 'Linux/Unix',
                        'web_server': 'Apache',
                        'method': 'banner_analysis', 
                        'accuracy': 'medium'
                    }
                elif 'nginx' in banner_lower:
                    return {
                        'os_family': 'Linux/Unix',
                        'web_server': 'Nginx',
                        'method': 'banner_analysis',
                        'accuracy': 'medium'
                    }
        
        # FTP banners
        if port == 21:
            if 'microsoft' in banner_lower:
                return {
                    'os_family': 'Windows',
                    'service': 'FTP',
                    'method': 'banner_analysis',
                    'accuracy': 'high'
                }
            elif 'unix' in banner_lower or 'linux' in banner_lower:
                return {
                    'os_family': 'Linux/Unix',
                    'service': 'FTP', 
                    'method': 'banner_analysis',
                    'accuracy': 'high'
                }
        
        return None