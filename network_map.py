#!/usr/bin/env python3
"""
Network Mapping Module with User Interruption Support
"""

import sys
import os
import signal
import time
import threading
from typing import Dict, List, Any
import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed

# Global interruption flag
interrupted = False

def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully"""
    global interrupted
    if not interrupted:
        interrupted = True
        print("\n\n⚠️  Network mapping interrupted by user (Ctrl+C)")
        print("🛑 Stopping network mapping...")
        sys.exit(1)

class NetworkMapper:
    def __init__(self, threads=50, timeout=2.0, verbose=0):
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
            print("\n\n⚠️  Network mapping interrupted by user (Ctrl+C)")
            print("🛑 Stopping network mapping...")
    
    def stop_mapping(self):
        """Stop the network mapping process"""
        self._stop_scan = True
        self.interrupted = True
        
    def generate_network_map(self, target: str) -> Dict[str, Any]:
        """Generate comprehensive network map"""
        global interrupted
        
        print(f"[*] Generating network map for: {target}")
        start_time = time.time()
        
        # Reset flags
        self._stop_scan = False
        self.interrupted = False
        interrupted = False
        
        try:
            # Get network topology
            topology = self._discover_topology(target)
            
            if self._stop_scan or interrupted:
                return self._get_partial_results("Network mapping interrupted", start_time)
            
            # Identify devices
            devices = self._identify_devices(topology['alive_hosts'])
            
            if self._stop_scan or interrupted:
                return self._get_partial_results("Network mapping interrupted", start_time)
            
            # Map relationships
            relationships = self._map_relationships(devices)
            
            # Compile results
            results = {
                'scan_info': {
                    'target': target,
                    'scan_type': 'network_map',
                    'start_time': start_time,
                    'end_time': time.time(),
                    'duration': time.time() - start_time,
                    'status': 'completed' if not interrupted else 'interrupted'
                },
                'topology': topology,
                'devices': devices,
                'relationships': relationships,
                'summary': {
                    'total_hosts': len(topology['alive_hosts']),
                    'devices_identified': len(devices),
                    'network_segments': len(topology.get('subnets', [])),
                    'interrupted': interrupted
                }
            }
            
            print(f"[+] Network mapping completed in {results['scan_info']['duration']:.2f} seconds")
            return results
            
        except KeyboardInterrupt:
            return self._get_partial_results("Network mapping interrupted by user", start_time)
        except Exception as e:
            print(f"[-] Network mapping error: {e}")
            return self._get_partial_results(f"Error: {e}", start_time)
    
    def _discover_topology(self, target: str) -> Dict[str, Any]:
        """Discover network topology"""
        print("[*] Discovering network topology...")
        
        if self._stop_scan or interrupted:
            return {'alive_hosts': [], 'subnets': []}
        
        # Get IP range
        ip_range = self._parse_target(target)
        if not ip_range:
            return {'alive_hosts': [], 'subnets': []}
        
        alive_hosts = []
        
        # Scan hosts with interruption checking
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_host = {}
            
            for host in ip_range:
                if self._stop_scan or interrupted:
                    break
                future = executor.submit(self._check_host, host)
                future_to_host[future] = host
            
            # Process results with interruption checking
            for future in as_completed(future_to_host):
                if self._stop_scan or interrupted:
                    break
                    
                host = future_to_host[future]
                try:
                    result = future.result(timeout=self.timeout + 1)
                    if result['alive']:
                        alive_hosts.append(result)
                        if self.verbose > 0:
                            print(f"[+] Host discovered: {host}")
                except:
                    pass
        
        # Identify subnets (simplified)
        subnets = self._identify_subnets(alive_hosts)
        
        return {
            'alive_hosts': alive_hosts,
            'subnets': subnets,
            'total_scanned': len(ip_range)
        }
    
    def _identify_devices(self, hosts: List[Dict]) -> List[Dict]:
        """Identify device types and services"""
        print("[*] Identifying devices and services...")
        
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
    
    def _map_relationships(self, devices: List[Dict]) -> List[Dict]:
        """Map relationships between devices"""
        print("[*] Mapping device relationships...")
        
        relationships = []
        
        # Simple relationship mapping based on network proximity
        for i, device1 in enumerate(devices):
            if self._stop_scan or interrupted:
                break
                
            for j, device2 in enumerate(devices):
                if i != j and not self._stop_scan and not interrupted:
                    # Check if devices are in same subnet
                    if self._same_subnet(device1['ip'], device2['ip']):
                        relationships.append({
                            'source': device1['ip'],
                            'target': device2['ip'],
                            'type': 'same_subnet',
                            'strength': 'high'
                        })
        
        return relationships
    
    def _check_host(self, host: str) -> Dict[str, Any]:
        """Check if host is alive and get basic info"""
        if self._stop_scan or interrupted:
            return {'ip': host, 'alive': False}
        
        try:
            # TCP port check
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            # Try common ports
            common_ports = [22, 80, 443, 21, 23, 53, 3389]
            is_alive = False
            
            for port in common_ports:
                if self._stop_scan or interrupted:
                    break
                if sock.connect_ex((host, port)) == 0:
                    is_alive = True
                    break
            
            sock.close()
            
            if is_alive:
                return {
                    'ip': host,
                    'alive': True,
                    'hostname': self._get_hostname(host),
                    'timestamp': time.time()
                }
            
        except:
            pass
        
        return {'ip': host, 'alive': False}
    
    def _analyze_device(self, host_info: Dict) -> Dict[str, Any]:
        """Analyze device type and services"""
        if self._stop_scan or interrupted:
            return host_info
        
        ip = host_info['ip']
        device_info = host_info.copy()
        
        # Check common services to identify device type
        open_ports = self._scan_common_ports(ip)
        device_info['open_ports'] = open_ports
        device_info['device_type'] = self._guess_device_type(open_ports)
        device_info['services'] = self._identify_services(open_ports)
        
        return device_info
    
    def _scan_common_ports(self, ip: str) -> List[int]:
        """Scan common ports on device"""
        if self._stop_scan or interrupted:
            return []
        
        common_ports = [21, 22, 23, 25, 53, 80, 110, 443, 993, 995, 3389, 5900]
        open_ports = []
        
        for port in common_ports:
            if self._stop_scan or interrupted:
                break
                
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1.0)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append(port)
                sock.close()
            except:
                pass
        
        return open_ports
    
    def _guess_device_type(self, open_ports: List[int]) -> str:
        """Guess device type based on open ports"""
        port_services = {
            22: 'ssh', 80: 'http', 443: 'https', 3389: 'rdp',
            21: 'ftp', 23: 'telnet', 53: 'dns', 5900: 'vnc'
        }
        
        services = [port_services.get(port, 'unknown') for port in open_ports]
        
        if 22 in open_ports and 80 in open_ports:
            return 'Server/Workstation'
        elif 3389 in open_ports:
            return 'Windows Machine'
        elif 22 in open_ports:
            return 'Linux/Unix Server'
        elif 80 in open_ports or 443 in open_ports:
            return 'Web Server'
        elif 53 in open_ports:
            return 'DNS Server'
        elif open_ports:
            return 'Network Device'
        else:
            return 'Unknown'
    
    def _identify_services(self, open_ports: List[int]) -> Dict[int, str]:
        """Identify services on open ports"""
        services = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
            53: 'DNS', 80: 'HTTP', 110: 'POP3', 443: 'HTTPS',
            993: 'IMAPS', 995: 'POP3S', 3389: 'RDP', 5900: 'VNC'
        }
        
        return {port: services.get(port, 'Unknown') for port in open_ports}
    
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
    
    def _identify_subnets(self, hosts: List[Dict]) -> List[str]:
        """Identify subnets from host list"""
        subnets = set()
        for host in hosts:
            if host['alive']:
                ip = ipaddress.IPv4Address(host['ip'])
                subnet = f"{'.'.join(str(ip).split('.')[:3])}.0/24"
                subnets.add(subnet)
        return list(subnets)
    
    def _same_subnet(self, ip1: str, ip2: str) -> bool:
        """Check if two IPs are in same /24 subnet"""
        try:
            ip1_obj = ipaddress.IPv4Address(ip1)
            ip2_obj = ipaddress.IPv4Address(ip2)
            return '.'.join(str(ip1_obj).split('.')[:3]) == '.'.join(str(ip2_obj).split('.')[:3])
        except:
            return False
    
    def _get_partial_results(self, status: str, start_time: float) -> Dict[str, Any]:
        """Get partial results when interrupted"""
        return {
            'scan_info': {
                'target': 'Unknown',
                'scan_type': 'network_map',
                'start_time': start_time,
                'end_time': time.time(),
                'duration': time.time() - start_time,
                'status': status
            },
            'topology': {'alive_hosts': [], 'subnets': []},
            'devices': [],
            'relationships': [],
            'summary': {
                'total_hosts': 0,
                'devices_identified': 0,
                'network_segments': 0,
                'interrupted': True
            }
        }

def main():
    """Main function for standalone network mapping"""
    import argparse
    
    # Set up signal handler
    signal.signal(signal.SIGINT, signal_handler)
    
    parser = argparse.ArgumentParser(description='NRVS Network Mapping Tool')
    parser.add_argument('target', help='Target to map (IP, range, or "local")')
    parser.add_argument('-t', '--threads', type=int, default=50, help='Number of threads')
    parser.add_argument('-v', '--verbose', action='count', default=0, help='Verbose output')
    
    args = parser.parse_args()
    
    print("NRVS Network Mapping Tool")
    print("=" * 50)
    print("Press Ctrl+C to stop mapping at any time\n")
    
    try:
        mapper = NetworkMapper(threads=args.threads, verbose=args.verbose)
        results = mapper.generate_network_map(args.target)
        
        # Display results
        print(f"\nNetwork Mapping Results:")
        print(f"Hosts discovered: {results['summary']['total_hosts']}")
        print(f"Devices identified: {results['summary']['devices_identified']}")
        print(f"Network segments: {results['summary']['network_segments']}")
        print(f"Status: {results['scan_info']['status']}")
        
    except KeyboardInterrupt:
        print("\n🛑 Network mapping stopped by user")
    except Exception as e:
        print(f"\n❌ Error: {e}")

if __name__ == '__main__':
    main()