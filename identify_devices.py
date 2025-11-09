#!/usr/bin/env python3
"""
Device Identification Module with User Interruption Support
"""

import sys
import os
import signal
import time
import socket
import threading
from typing import Dict, List, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

# Global interruption flag
interrupted = False

def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully"""
    global interrupted
    if not interrupted:
        interrupted = True
        print("\n\n⚠️  Device identification interrupted by user (Ctrl+C)")
        print("🛑 Stopping device identification...")
        sys.exit(1)

class DeviceIdentifier:
    def __init__(self, threads=30, timeout=2.0, verbose=0):
        self.threads = threads
        self.timeout = timeout
        self.verbose = verbose
        self._stop_scan = False
        self.interrupted = False
        
        # Set up signal handler
        signal.signal(signal.SIGINT, self._signal_handler)
    
    def _signal_handler(self, sig, frame):
        """Instance signal handler"""
        global interrupted
        if not interrupted and not self.interrupted:
            interrupted = True
            self.interrupted = True
            self._stop_scan = True
            print("\n\n⚠️  Device identification interrupted by user (Ctrl+C)")
            print("🛑 Stopping device identification...")
    
    def stop_identification(self):
        """Stop device identification"""
        self._stop_scan = True
        self.interrupted = True
    
    def identify_devices(self, target: str) -> Dict[str, Any]:
        """Identify devices on network"""
        global interrupted
        
        print(f"[*] Identifying devices on: {target}")
        start_time = time.time()
        
        # Reset flags
        self._stop_scan = False
        self.interrupted = False
        interrupted = False
        
        try:
            # Get target IPs
            targets = self._parse_target(target)
            if not targets:
                return {'error': 'No valid targets found'}
            
            print(f"[*] Scanning {len(targets)} potential devices...")
            
            # Discover alive hosts
            alive_hosts = self._discover_hosts(targets)
            
            if self._stop_scan or interrupted:
                return self._get_partial_results("Device identification interrupted", start_time)
            
            # Identify device types
            devices = self._identify_device_types(alive_hosts)
            
            if self._stop_scan or interrupted:
                return self._get_partial_results("Device identification interrupted", start_time)
            
            # Classify devices
            classified_devices = self._classify_devices(devices)
            
            results = {
                'scan_info': {
                    'target': target,
                    'scan_type': 'device_identification',
                    'start_time': start_time,
                    'end_time': time.time(),
                    'duration': time.time() - start_time,
                    'status': 'completed' if not interrupted else 'interrupted'
                },
                'devices': classified_devices,
                'summary': {
                    'total_scanned': len(targets),
                    'devices_found': len(devices),
                    'by_type': self._count_by_type(classified_devices),
                    'interrupted': interrupted
                }
            }
            
            print(f"[+] Device identification completed in {results['scan_info']['duration']:.2f} seconds")
            return results
            
        except KeyboardInterrupt:
            return self._get_partial_results("Device identification interrupted by user", start_time)
        except Exception as e:
            print(f"[-] Device identification error: {e}")
            return self._get_partial_results(f"Error: {e}", start_time)
    
    def _discover_hosts(self, targets: List[str]) -> List[Dict[str, Any]]:
        """Discover alive hosts"""
        alive_hosts = []
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_target = {}
            
            for target in targets:
                if self._stop_scan or interrupted:
                    break
                future = executor.submit(self._check_device, target)
                future_to_target[future] = target
            
            completed = 0
            for future in as_completed(future_to_target):
                if self._stop_scan or interrupted:
                    break
                    
                completed += 1
                target = future_to_target[future]
                
                try:
                    result = future.result(timeout=self.timeout + 1)
                    if result['alive']:
                        alive_hosts.append(result)
                        if self.verbose > 0:
                            print(f"[+] Device found: {target}")
                            
                except Exception as e:
                    if self.verbose > 1:
                        print(f"[-] Error checking {target}: {e}")
                
                # Progress update
                if completed % 20 == 0 and self.verbose > 0:
                    print(f"[*] Progress: {completed}/{len(targets)} targets checked")
        
        return alive_hosts
    
    def _identify_device_types(self, hosts: List[Dict]) -> List[Dict]:
        """Identify device types for alive hosts"""
        devices = []
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_host = {}
            
            for host in hosts:
                if self._stop_scan or interrupted:
                    break
                future = executor.submit(self._analyze_device, host)
                future_to_host[future] = host
            
            for future in as_completed(future_to_host):
                if self._stop_scan or interrupted:
                    break
                    
                try:
                    device_info = future.result(timeout=self.timeout + 2)
                    devices.append(device_info)
                    
                    if self.verbose > 0:
                        device_type = device_info.get('device_type', 'Unknown')
                        print(f"[+] Identified: {device_info['ip']} as {device_type}")
                        
                except Exception as e:
                    if self.verbose > 1:
                        print(f"[-] Device analysis error: {e}")
        
        return devices
    
    def _check_device(self, ip: str) -> Dict[str, Any]:
        """Check if device is alive and get basic info"""
        if self._stop_scan or interrupted:
            return {'ip': ip, 'alive': False}
        
        try:
            # Try multiple methods to detect device
            is_alive = False
            
            # Method 1: TCP port scan
            common_ports = [22, 23, 80, 443, 21, 25, 53, 110, 995, 143, 993, 3389, 5900, 8080]
            for port in common_ports:
                if self._stop_scan or interrupted:
                    break
                    
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1.0)
                    if sock.connect_ex((ip, port)) == 0:
                        is_alive = True
                        sock.close()
                        break
                    sock.close()
                except:
                    pass
            
            # Method 2: ICMP ping if still not found
            if not is_alive and not self._stop_scan and not interrupted:
                is_alive = self._ping_device(ip)
            
            if is_alive:
                return {
                    'ip': ip,
                    'alive': True,
                    'hostname': self._get_hostname(ip),
                    'mac_address': self._get_mac_address(ip),
                    'timestamp': time.time()
                }
                
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] Error checking device {ip}: {e}")
        
        return {'ip': ip, 'alive': False}
    
    def _analyze_device(self, host_info: Dict) -> Dict[str, Any]:
        """Analyze device to determine type and characteristics"""
        if self._stop_scan or interrupted:
            return host_info
        
        ip = host_info['ip']
        device_info = host_info.copy()
        
        # Scan for services
        open_ports = self._scan_device_ports(ip)
        device_info['open_ports'] = open_ports
        
        # Determine device type
        device_info['device_type'] = self._determine_device_type(open_ports, ip)
        device_info['services'] = self._identify_services(open_ports)
        device_info['os_family'] = self._guess_os_family(open_ports)
        device_info['risk_level'] = self._assess_risk_level(open_ports)
        
        return device_info
    
    def _scan_device_ports(self, ip: str) -> List[int]:
        """Scan device for open ports"""
        if self._stop_scan or interrupted:
            return []
        
        ports_to_scan = [
            # Common services
            21, 22, 23, 25, 53, 80, 110, 443, 993, 995,
            # Network services
            135, 139, 143, 389, 445, 636, 993, 995,
            # Remote access
            3389, 5900, 5800, 512, 513, 514,
            # Web services
            8000, 8080, 8443, 8888, 9000,
            # Database
            1433, 1521, 3306, 5432, 27017,
            # Other
            161, 162, 199, 443, 992, 1812, 1813
        ]
        
        open_ports = []
        
        for port in ports_to_scan:
            if self._stop_scan or interrupted:
                break
                
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append(port)
                sock.close()
            except:
                pass
        
        return open_ports
    
    def _determine_device_type(self, open_ports: List[int], ip: str) -> str:
        """Determine device type based on open ports and characteristics"""
        if not open_ports:
            return "Unknown"
        
        # Common port patterns for device types
        port_patterns = {
            'Router/Switch': [22, 23, 80, 443, 161],
            'Windows Server': [135, 139, 445, 3389],
            'Linux Server': [22, 80, 443, 25],
            'Web Server': [80, 443, 8080, 8443],
            'Database Server': [1433, 1521, 3306, 5432, 27017],
            'Mail Server': [25, 110, 143, 993, 995],
            'DNS Server': [53],
            'Network Printer': [80, 443, 515, 631, 9100],
            'Security Camera': [80, 443, 554, 8554],
            'IoT Device': [80, 443, 1883, 8883],
            'Workstation': [135, 139, 445, 3389, 5357]
        }
        
        best_match = "Generic Network Device"
        max_matches = 0
        
        for device_type, typical_ports in port_patterns.items():
            matches = len(set(open_ports) & set(typical_ports))
            if matches > max_matches:
                max_matches = matches
                best_match = device_type
        
        return best_match
    
    def _identify_services(self, open_ports: List[int]) -> Dict[int, str]:
        """Identify services running on open ports"""
        service_map = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
            53: 'DNS', 80: 'HTTP', 110: 'POP3', 135: 'MSRPC',
            139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
            993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL', 1521: 'Oracle',
            3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
            5900: 'VNC', 8080: 'HTTP-Alt', 27017: 'MongoDB'
        }
        
        return {port: service_map.get(port, f'Unknown ({port})') for port in open_ports}
    
    def _guess_os_family(self, open_ports: List[int]) -> str:
        """Guess operating system family based on ports"""
        windows_ports = {135, 139, 445, 3389}
        linux_ports = {22, 111, 513, 514}
        network_ports = {23, 161, 162}
        
        if windows_ports & set(open_ports):
            return "Windows"
        elif linux_ports & set(open_ports):
            return "Linux/Unix"
        elif network_ports & set(open_ports):
            return "Network Device"
        else:
            return "Unknown"
    
    def _assess_risk_level(self, open_ports: List[int]) -> str:
        """Assess risk level based on open ports"""
        high_risk_ports = {21, 23, 135, 139, 445, 1433, 3389, 5900}
        medium_risk_ports = {22, 25, 53, 110, 143}
        
        risk_score = 0
        risk_score += len(high_risk_ports & set(open_ports)) * 3
        risk_score += len(medium_risk_ports & set(open_ports)) * 2
        risk_score += len(set(open_ports) - high_risk_ports - medium_risk_ports)
        
        if risk_score >= 5:
            return "High"
        elif risk_score >= 3:
            return "Medium"
        elif risk_score >= 1:
            return "Low"
        else:
            return "None"
    
    def _classify_devices(self, devices: List[Dict]) -> Dict[str, List[Dict]]:
        """Classify devices by type"""
        classified = {
            'servers': [],
            'workstations': [],
            'network_devices': [],
            'iot_devices': [],
            'printers': [],
            'security_devices': [],
            'unknown': []
        }
        
        for device in devices:
            device_type = device.get('device_type', 'Unknown').lower()
            
            if any(term in device_type for term in ['server', 'database', 'mail']):
                classified['servers'].append(device)
            elif any(term in device_type for term in ['workstation', 'windows', 'linux']):
                classified['workstations'].append(device)
            elif any(term in device_type for term in ['router', 'switch', 'network']):
                classified['network_devices'].append(device)
            elif 'iot' in device_type:
                classified['iot_devices'].append(device)
            elif 'printer' in device_type:
                classified['printers'].append(device)
            elif any(term in device_type for term in ['camera', 'security']):
                classified['security_devices'].append(device)
            else:
                classified['unknown'].append(device)
        
        return classified
    
    def _count_by_type(self, classified_devices: Dict[str, List[Dict]]) -> Dict[str, int]:
        """Count devices by type"""
        return {category: len(devices) for category, devices in classified_devices.items()}
    
    def _parse_target(self, target: str) -> List[str]:
        """Parse target into IP list"""
        try:
            if target.lower() == 'local':
                # Get local network
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
                s.close()
                
                network_base = ".".join(local_ip.split(".")[:3])
                return [f"{network_base}.{i}" for i in range(1, 50)]  # Limit for demo
            
            elif '/' in target:
                import ipaddress
                return [str(ip) for ip in ipaddress.IPv4Network(target, strict=False)]
            
            else:
                return [target]
                
        except:
            return ['192.168.1.1', '192.168.1.2', '192.168.1.3']  # Fallback
    
    def _get_hostname(self, ip: str) -> str:
        """Get hostname for IP"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return "Unknown"
    
    def _get_mac_address(self, ip: str) -> str:
        """Get MAC address for IP (simplified)"""
        # This is a simplified version - real implementation would use ARP
        return "Unknown"
    
    def _ping_device(self, ip: str) -> bool:
        """Ping device using ICMP"""
        try:
            import subprocess
            import platform
            
            param = "-n" if platform.system().lower() == "windows" else "-c"
            command = ["ping", param, "1", "-W", "1", ip]
            
            result = subprocess.run(command, capture_output=True, text=True)
            return result.returncode == 0
            
        except:
            return False
    
    def _get_partial_results(self, status: str, start_time: float) -> Dict[str, Any]:
        """Get partial results when interrupted"""
        return {
            'scan_info': {
                'target': 'Unknown',
                'scan_type': 'device_identification',
                'start_time': start_time,
                'end_time': time.time(),
                'duration': time.time() - start_time,
                'status': status
            },
            'devices': [],
            'summary': {
                'total_scanned': 0,
                'devices_found': 0,
                'by_type': {},
                'interrupted': True
            }
        }

def main():
    """Main function for standalone device identification"""
    import argparse
    
    # Set up signal handler
    signal.signal(signal.SIGINT, signal_handler)
    
    parser = argparse.ArgumentParser(description='NRVS Device Identification Tool')
    parser.add_argument('target', help='Target to identify devices (IP, range, or "local")')
    parser.add_argument('-t', '--threads', type=int, default=30, help='Number of threads')
    parser.add_argument('-v', '--verbose', action='count', default=0, help='Verbose output')
    
    args = parser.parse_args()
    
    print("NRVS Device Identification Tool")
    print("=" * 50)
    print("Press Ctrl+C to stop identification at any time\n")
    
    try:
        identifier = DeviceIdentifier(threads=args.threads, verbose=args.verbose)
        results = identifier.identify_devices(args.target)
        
        # Display results
        print(f"\nDevice Identification Results:")
        print(f"Devices found: {results['summary']['devices_found']}")
        for device_type, count in results['summary']['by_type'].items():
            print(f"  {device_type}: {count}")
        print(f"Status: {results['scan_info']['status']}")
        
    except KeyboardInterrupt:
        print("\n🛑 Device identification stopped by user")
    except Exception as e:
        print(f"\n❌ Error: {e}")

if __name__ == '__main__':
    main()