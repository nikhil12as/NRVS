#!/usr/bin/env python3
"""
Main NRVS scanner controller
"""

import time
import socket
from typing import Dict, Any, List
from .discovery import HostDiscovery
from .port_scanner import PortScanner
from core.service_detector import ServiceDetector
from .vulnerability import VulnerabilityScanner
from .utils import validate_target, parse_port_range
from config import get_config

class NRVSScanner:
    def __init__(self):
        self.config = get_config()
        self.target = None
        self.ports = "1-1000"
        self.scan_type = "tcp"
        self.timing = 3
        self.threads = 50
        self.verbose = 0
        self.top_ports = None
        self.service_detection = False
        self.os_detection = False
        self.timeout = max(1, 3 - self.timing)
        self.results = {}
        
    def run_scan(self) -> Dict[str, Any]:
        """Execute the complete scan"""
        start_time = time.time()
        
        # Validate target
        if not validate_target(self.target):
            raise ValueError(f"Invalid target: {self.target}")
            
        # Handle special targets
        if self.target == 'local':
            self.target = self._get_local_network()
            print(f"[*] Scanning local network: {self.target}")
        
        # Initialize results structure
        self.results = {
            'scan_info': {
                'tool': 'NRVS',
                'version': '1.0.0',
                'target': self.target,
                'scan_type': self.scan_type,
                'ports': self.ports,
                'start_time': start_time,
                'command_line': self._get_command_line()
            },
            'hosts': []
        }
        
        try:
            if self.scan_type == 'discover':
                self._run_discovery()
            elif self.scan_type == 'vulnerability':
                self._run_vulnerability_scan()
            elif self.scan_type in ['ping', 'arp']:
                self._run_special_discovery()
            else:
                self._run_port_scan()
                
        except Exception as e:
            if self.verbose > 0:
                print(f"[!] Scan error: {e}")
            raise
            
        # Calculate scan duration
        self.results['scan_info']['end_time'] = time.time()
        self.results['scan_info']['duration'] = (
            self.results['scan_info']['end_time'] - start_time
        )
        
        return self.results
    
    def _run_discovery(self):
        """Run device discovery scan"""
        discovery = HostDiscovery()
        discovery.timing = self.timing
        discovery.verbose = self.verbose
        discovery.max_workers = self.threads
        
        print("[*] Discovering devices on network...")
        hosts = discovery.discover_network(self.target)
        
        self.results['hosts'] = hosts
        print(f"[+] Found {len(hosts)} devices")
    
    def _run_special_discovery(self):
        """Run special discovery scans (ping, arp)"""
        if self.scan_type == 'ping':
            self._run_ping_sweep()
        elif self.scan_type == 'arp':
            self._run_arp_scan()
    
    def _run_ping_sweep(self):
        """Run ping sweep discovery"""
        try:
            from scan_types.ping_sweep import PingSweep
            scanner = PingSweep(
                timeout=self.timeout, 
                verbose=self.verbose, 
                max_workers=self.threads
            )
            hosts = scanner.sweep(self.target)
            
            self.results['hosts'] = [
                {
                    'ip': host['ip'],
                    'hostname': host['hostname'],
                    'status': host['status'],
                    'response_time': host.get('response_time', 'N/A'),
                    'ports': []  # Ping sweep doesn't scan ports
                }
                for host in hosts
            ]
            print(f"[+] Ping sweep found {len(hosts)} hosts")
            
        except ImportError:
            print("[-] Ping sweep not available, using basic discovery")
            self._run_basic_discovery()
    
    def _run_arp_scan(self):
        """Run ARP scan discovery"""
        try:
            from scan_types.arp_scan import ARPScanner
            scanner = ARPScanner(
                timeout=self.timeout, 
                verbose=self.verbose, 
                max_workers=self.threads
            )
            hosts = scanner.scan(self.target)
            
            self.results['hosts'] = [
                {
                    'ip': host['ip'],
                    'hostname': host['hostname'],
                    'mac': host['mac'],
                    'status': host['status'],
                    'ports': []
                }
                for host in hosts
            ]
            print(f"[+] ARP scan found {len(hosts)} hosts")
            
        except ImportError:
            print("[-] ARP scan not available, using basic discovery")
            self._run_basic_discovery()
    
    def _run_basic_discovery(self):
        """Fallback basic discovery"""
        discovery = HostDiscovery()
        discovery.timing = self.timing
        discovery.verbose = self.verbose
        discovery.max_workers = self.threads
        
        hosts = discovery.discover_network(self.target)
        self.results['hosts'] = hosts
        print(f"[+] Basic discovery found {len(hosts)} hosts")
    
    def _run_port_scan(self):
        """Run port scanning with optional service detection"""
        # First discover hosts
        discovery = HostDiscovery()
        discovery.timing = self.timing
        discovery.verbose = self.verbose
        discovery.max_workers = self.threads
        
        alive_hosts = discovery.discover_network(self.target)
        
        if not alive_hosts:
            print("[-] No alive hosts found")
            return
            
        print(f"[*] Found {len(alive_hosts)} alive hosts, starting port scan...")
        
        # Initialize port scanner
        port_scanner = PortScanner()
        port_scanner.scan_type = self.scan_type
        port_scanner.timing = self.timing
        port_scanner.verbose = self.verbose
        port_scanner.max_workers = self.threads
        
        # Parse port range or get top ports
        if self.top_ports:
            from data.common_ports import get_top_ports
            port_list = get_top_ports(self.top_ports)
            print(f"[*] Scanning top {self.top_ports} ports")
        else:
            port_list = parse_port_range(self.ports)
            print(f"[*] Scanning {len(port_list)} ports")
        
        # Scan each host
        for host in alive_hosts:
            if self.verbose > 0:
                print(f"[*] Scanning {host['ip']}...")
                
            # Port scan
            open_ports = port_scanner.scan_host(host['ip'], port_list)
            host['ports'] = open_ports
            
            # Service detection
            if self.service_detection and open_ports:
                self._run_service_detection(host, open_ports)
                
            # OS detection
            if self.os_detection:
                self._run_os_detection(host)
                
            self.results['hosts'].append(host)
    
    def _run_service_detection(self, host: Dict, open_ports: List[Dict]):
        """Run service detection on host - USING NEW BANNER GRABBING"""
        if self.verbose > 0:
            print(f"[DEBUG] MAIN SCANNER: Starting service detection on {host['ip']}")
        
        try:
            # USE THE NEW SERVICE DETECTOR WITH BANNER GRABBING
            service_detector = ServiceDetector(timeout=self.timeout, verbose=self.verbose)
            services = service_detector.detect_services(host['ip'], open_ports)
            host['services'] = services
            
            # Debug output
            if self.verbose > 0:
                print(f"[+] Service detection completed for {host['ip']}")
                for port, service_info in services.items():
                    print(f"[DEBUG] Port {port}: {service_info['service']} -> '{service_info['version']}'")
                    
        except Exception as e:
            if self.verbose > 0:
                print(f"[-] Service detection failed for {host['ip']}: {e}")
            # Fallback: use basic service mapping
            service_detector = ServiceDetector()
            host['services'] = service_detector.detect_services(host['ip'], open_ports)
    
    def _run_os_detection(self, host: Dict):
        """Run OS detection on host"""
        try:
            from scan_types.os_detection import OSDetector
            detector = OSDetector(timeout=self.timeout, verbose=self.verbose)
            os_info = detector.detect_os(host['ip'])
            host['os_info'] = os_info
            if self.verbose > 0:
                os_family = os_info.get('os_family', 'Unknown')
                print(f"[+] OS Detection: {host['ip']} - {os_family}")
        except ImportError:
            if self.verbose > 0:
                print("[-] OS detection not available")
            
    def _run_vulnerability_scan(self):
        """Run vulnerability assessment"""
        print("[*] Starting vulnerability assessment...")
        
        # First do a comprehensive port scan
        self._run_port_scan()
        
        # Then run vulnerability checks
        vuln_scanner = VulnerabilityScanner()
        for host in self.results['hosts']:
            if host.get('ports'):
                host['vulnerabilities'] = vuln_scanner.scan_host(host)
                if self.verbose > 0 and host.get('vulnerabilities'):
                    print(f"[+] Found {len(host['vulnerabilities'])} vulnerabilities on {host['ip']}")
                
    def _get_local_network(self) -> str:
        """Get local network range"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            network = ".".join(local_ip.split(".")[:3]) + ".0/24"
            return network
        except:
            return "192.168.1.0/24"  # Fallback
            
    def _get_command_line(self) -> str:
        """Reconstruct command line for results"""
        cmd_parts = [f"nrvs {self.target}"]
        
        # Scan type flags
        scan_flags = {
            'syn': '-sS', 'udp': '-sU', 'discover': '--discover', 
            'vulnerability': '--vuln-scan', 'ping': '--ping-sweep',
            'arp': '--arp-scan', 'ack': '--ack-scan', 'fin': '--fin-scan',
            'null': '--null-scan', 'xmas': '--xmas-scan'
        }
        
        if self.scan_type in scan_flags:
            cmd_parts.append(scan_flags[self.scan_type])
            
        if self.ports != "1-1000":
            cmd_parts.extend(["-p", self.ports])
            
        if self.top_ports:
            cmd_parts.extend(["--top-ports", str(self.top_ports)])
            
        if self.service_detection:
            cmd_parts.append("-sV")
            
        if self.os_detection:
            cmd_parts.append("-O")
            
        if self.timing != 3:
            cmd_parts.extend(["-T", str(self.timing)])
            
        if self.threads != 50:
            cmd_parts.extend(["--threads", str(self.threads)])
            
        return " ".join(cmd_parts)