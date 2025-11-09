#!/usr/bin/env python3
"""
Enhanced Service Version Detection for NRVS
"""

import socket
import time
import re
from typing import List, Dict, Any
from concurrent.futures import ThreadPoolExecutor

class VersionDetector:
    def __init__(self, timeout=3, verbose=0, max_workers=20):
        self.timeout = timeout
        self.verbose = verbose
        self.max_workers = max_workers
        
    def detect_versions(self, target: str, open_ports: List[Dict]) -> Dict[str, Any]:
        """Detect service versions for open ports"""
        print(f"[*] Detecting service versions on {target}...")
        start_time = time.time()
        
        service_versions = {}
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_port = {
                executor.submit(self._detect_service_version, target, port_info): port_info['port']
                for port_info in open_ports
            }
            
            for future in future_to_port:
                port = future_to_port[future]
                try:
                    result = future.result(timeout=self.timeout + 2)
                    if result:
                        service_versions[str(port)] = result
                        if self.verbose > 0:
                            service = result.get('service', 'unknown')
                            version = result.get('version', 'unknown')
                            print(f"[+] {target}:{port} - {service} {version}")
                except:
                    pass
        
        detection_time = time.time() - start_time
        print(f"[+] Version detection completed in {detection_time:.2f}s")
        
        return service_versions
    
    def _detect_service_version(self, target: str, port_info: Dict) -> Dict[str, Any]:
        """Detect version for a specific service"""
        port = port_info['port']
        service = port_info.get('service', 'unknown')
        
        version_info = {
            'port': port,
            'service': service,
            'protocol': 'tcp',
            'state': 'open'
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((target, port))
            
            # Enhanced service-specific version detection
            if service in ['http', 'https']:
                version_info.update(self._detect_web_server_version(sock, target, port))
            elif service in ['ssh', 'sftp']:
                version_info.update(self._detect_ssh_version(sock))
            elif service in ['ftp', 'ftps']:
                version_info.update(self._detect_ftp_version(sock))
            elif service in ['smtp', 'smtps']:
                version_info.update(self._detect_smtp_version(sock))
            elif service in ['pop3', 'pop3s']:
                version_info.update(self._detect_pop3_version(sock))
            elif service in ['imap', 'imaps']:
                version_info.update(self._detect_imap_version(sock))
            elif service in ['mysql', 'postgresql', 'mongodb', 'redis', 'mssql', 'oracle']:
                version_info.update(self._detect_database_version(sock, service))
            
            # Windows services
            elif service == 'microsoft-ds':
                version_info.update(self._detect_smb_version(sock))
            elif service == 'msrpc':
                version_info.update(self._detect_msrpc_version(sock))
            elif service == 'netbios-ssn':
                version_info.update(self._detect_netbios_version(sock))
            elif service == 'rdp':
                version_info.update(self._detect_rdp_version(sock))
            
            # VMware services
            elif service == 'vmware-auth':
                version_info.update(self._detect_vmware_version(sock, port))
            
            # Directory services
            elif service in ['ldap', 'ldaps']:
                version_info.update(self._detect_ldap_version(sock))
            elif service == 'dns':
                version_info.update(self._detect_dns_version(sock))
            
            # Network services
            elif service == 'telnet':
                version_info.update(self._detect_telnet_version(sock))
            elif service in ['snmp', 'snmptrap']:
                version_info.update(self._detect_snmp_version(sock))
            
            # Virtualization & Containers
            elif service == 'docker':
                version_info.update(self._detect_docker_version(sock))
            elif service == 'kubernetes':
                version_info.update(self._detect_kubernetes_version(sock))
            
            # Monitoring services
            elif service == 'prometheus':
                version_info.update(self._detect_prometheus_version(sock))
            elif service == 'grafana':
                version_info.update(self._detect_grafana_version(sock, target, port))
            
            else:
                # Generic banner grabbing with enhanced patterns
                banner = self._grab_enhanced_banner(sock, service)
                if banner:
                    version_info['banner'] = banner
                    version_info['version'] = self._parse_enhanced_version(banner, service)
                else:
                    # Enhanced fallback versions
                    version_info['version'] = self._get_enhanced_fallback_version(service)
            
            sock.close()
            
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] Version detection error for {target}:{port}: {e}")
            # Enhanced fallback version if connection fails
            version_info['version'] = self._get_enhanced_fallback_version(service)
        
        return version_info
    
    def _get_enhanced_fallback_version(self, service: str) -> str:
        """Get enhanced fallback version for services"""
        fallback_versions = {
            # Windows services
            'microsoft-ds': 'SMB',
            'msrpc': 'Windows RPC', 
            'netbios-ssn': 'Windows NetBIOS',
            'rdp': 'Remote Desktop',
            'wsman': 'Windows RM',
            
            # VMware services
            'vmware-auth': 'VMware',
            'vmware-console': 'VMware Console',
            
            # Database services
            'mysql': 'MySQL',
            'postgresql': 'PostgreSQL',
            'mongodb': 'MongoDB',
            'redis': 'Redis',
            'memcached': 'Memcached',
            'mssql': 'SQL Server',
            'oracle': 'Oracle',
            'elasticsearch': 'Elasticsearch',
            'cassandra': 'Cassandra',
            
            # Directory services
            'dns': 'DNS',
            'ldap': 'LDAP',
            'ldaps': 'LDAP SSL',
            
            # Network services
            'telnet': 'Telnet',
            'snmp': 'SNMP',
            'snmptrap': 'SNMP Trap',
            'syslog': 'Syslog',
            'radius': 'RADIUS',
            'ntp': 'NTP',
            'dhcp-server': 'DHCP Server',
            
            # Virtualization
            'docker': 'Docker',
            'docker-swarm': 'Docker Swarm',
            'kubernetes': 'Kubernetes',
            'etcd': 'etcd',
            'openshift': 'OpenShift',
            'proxmox': 'Proxmox',
            
            # Monitoring
            'prometheus': 'Prometheus',
            'grafana': 'Grafana',
            'zabbix': 'Zabbix',
            'nagios': 'Nagios',
            'node-exporter': 'Node Exporter',
            'alertmanager': 'Alertmanager',
            
            # Messaging
            'rabbitmq': 'RabbitMQ',
            'activemq': 'ActiveMQ',
            'kafka': 'Kafka',
            'mqtt': 'MQTT',
            
            # Application Services
            'jenkins': 'Jenkins',
            'gitlab': 'GitLab',
            'jira': 'Jira',
            'confluence': 'Confluence',
            'tomcat': 'Tomcat',
            'webmin': 'Webmin',
            
            # Gaming
            'minecraft': 'Minecraft',
            'steam': 'Steam',
            
            'unknown': 'unknown'
        }
        return fallback_versions.get(service, 'unknown')
    
    def _detect_web_server_version(self, sock: socket.socket, target: str, port: int) -> Dict[str, Any]:
        """Enhanced web server version detection"""
        try:
            protocol = "https" if port in [443, 8443, 9443] else "http"
            request = f"GET / HTTP/1.1\r\nHost: {target}\r\nUser-Agent: NRVS-Scanner/1.0\r\nAccept: */*\r\n\r\n"
            
            sock.send(request.encode())
            response = sock.recv(8192).decode('utf-8', errors='ignore')
            
            info = {}
            
            # Parse server header
            server_match = re.search(r'Server:\s*([^\r\n]+)', response, re.IGNORECASE)
            if server_match:
                info['server'] = server_match.group(1).strip()
                info['version'] = self._extract_enhanced_version(info['server'])
            
            # Parse X-Powered-By header
            powered_match = re.search(r'X-Powered-By:\s*([^\r\n]+)', response, re.IGNORECASE)
            if powered_match:
                info['powered_by'] = powered_match.group(1).strip()
            
            # Parse X-AspNet-Version header
            aspnet_match = re.search(r'X-AspNet-Version:\s*([^\r\n]+)', response, re.IGNORECASE)
            if aspnet_match:
                info['aspnet_version'] = aspnet_match.group(1).strip()
            
            # Detect specific web technologies
            tech_indicators = {
                'apache': ('Apache', r'Apache/([\d\.]+)'),
                'nginx': ('nginx', r'nginx/([\d\.]+)'),
                'iis': ('IIS', r'Microsoft-IIS/([\d\.]+)'),
                'tomcat': ('Tomcat', r'Tomcat/([\d\.]+)'),
                'nodejs': ('Node.js', r'Node\.js/([\d\.]+)'),
                'express': ('Express', r'Express'),
                'wordpress': ('WordPress', r'WordPress ([\d\.]+)'),
                'drupal': ('Drupal', r'Drupal ([\d\.]+)'),
                'joomla': ('Joomla', r'Joomla! ([\d\.]+)'),
                'lighttpd': ('lighttpd', r'lighttpd/([\d\.]+)'),
                'caddy': ('Caddy', r'Caddy/([\d\.]+)'),
            }
            
            for tech, (name, pattern) in tech_indicators.items():
                if name in response:
                    info['technology'] = tech
                    match = re.search(pattern, response, re.IGNORECASE)
                    if match:
                        info['version'] = match.group(1)
                    break
            
            return info
            
        except Exception as e:
            return {}
    
    def _detect_database_version(self, sock: socket.socket, db_type: str) -> Dict[str, Any]:
        """Enhanced database version detection"""
        try:
            banner = self._grab_enhanced_banner(sock, db_type)
            info = {'banner': banner.strip() if banner else ''}
            
            db_patterns = {
                'mysql': [
                    r'([\d\.]+)-MySQL',
                    r'MySQL ([\d\.]+)',
                    r'mysql.*?([\d\.]+)',
                    r'MariaDB.*?([\d\.]+)'
                ],
                'postgresql': [
                    r'PostgreSQL ([\d\.]+)',
                    r'Postgres ([\d\.]+)'
                ],
                'mongodb': [
                    r'MongoDB ([\d\.]+)',
                    r'mongod ([\d\.]+)'
                ],
                'redis': [
                    r'Redis ([\d\.]+)',
                    r'redis.*?([\d\.]+)'
                ],
                'mssql': [
                    r'Microsoft SQL Server ([\d\.]+)',
                    r'SQL Server ([\d\.]+)'
                ],
                'oracle': [
                    r'Oracle ([\d\.]+)',
                    r'Oracle Database ([\d\.]+)'
                ],
                'elasticsearch': [
                    r'Elasticsearch ([\d\.]+)',
                    r'\"number\"\s*:\s*\"([\d\.]+)\"'
                ]
            }
            
            patterns = db_patterns.get(db_type, [])
            for pattern in patterns:
                if banner:
                    match = re.search(pattern, banner, re.IGNORECASE)
                    if match:
                        info['version'] = match.group(1)
                        break
            
            return info
            
        except:
            return {}
    
    def _detect_ssh_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Enhanced SSH version detection"""
        try:
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            info = {'banner': banner.strip()}
            
            # Parse SSH version with enhanced patterns
            ssh_patterns = [
                r'SSH-([\d\.]+)-([^\s]+)',
                r'OpenSSH_([\d\.\w]+)',
                r'Dropbear_([\d\.]+)'
            ]
            
            for pattern in ssh_patterns:
                match = re.search(pattern, banner)
                if match:
                    info['ssh_version'] = match.group(1)
                    if len(match.groups()) > 1:
                        info['software'] = match.group(2)
                    info['version'] = f"SSH {match.group(1)}"
                    break
            
            return info
            
        except:
            return {}
    
    def _detect_ftp_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Enhanced FTP version detection"""
        try:
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            info = {'banner': banner.strip()}
            
            ftp_servers = {
                'vsFTPd': (r'vsFTPd\s+([\d\.]+)', 'vsFTPd'),
                'ProFTPD': (r'ProFTPD\s+([\d\.]+)', 'ProFTPD'),
                'Pure-FTPd': (r'Pure-FTPd\s+([\d\.]+)', 'Pure-FTPd'),
                'FileZilla': (r'FileZilla Server\s+([\d\.]+)', 'FileZilla'),
                'Microsoft FTP': (r'Microsoft FTP Service', 'Microsoft FTP')
            }
            
            for server, (pattern, name) in ftp_servers.items():
                if server in banner:
                    info['server'] = name
                    match = re.search(pattern, banner)
                    if match:
                        info['version'] = match.group(1)
                    break
            
            return info
            
        except:
            return {}
    
    def _detect_smtp_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Enhanced SMTP version detection"""
        try:
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            info = {'banner': banner.strip()}
            
            smtp_servers = {
                'Postfix': (r'Postfix\s+\(([\d\.]+)\)', 'Postfix'),
                'Exim': (r'Exim\s+([\d\.]+)', 'Exim'),
                'Sendmail': (r'Sendmail\s+([\d\.]+)', 'Sendmail'),
                'Microsoft Exchange': (r'Microsoft ESMTP MAIL Service', 'Exchange'),
                'qmail': (r'qmail', 'qmail')
            }
            
            for server, (pattern, name) in smtp_servers.items():
                if server in banner:
                    info['server'] = name
                    match = re.search(pattern, banner)
                    if match:
                        info['version'] = match.group(1)
                    break
            
            return info
            
        except:
            return {}
    
    def _detect_pop3_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Detect POP3 server version"""
        try:
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            info = {'banner': banner.strip()}
            
            if '+OK' in banner:
                info['server'] = 'POP3'
                # Try to extract version
                version_match = re.search(r'v?(\d+\.\d+(?:\.\d+)?)', banner)
                if version_match:
                    info['version'] = version_match.group(1)
            
            return info
            
        except:
            return {}
    
    def _detect_imap_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Detect IMAP server version"""
        try:
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            info = {'banner': banner.strip()}
            
            if '* OK' in banner:
                info['server'] = 'IMAP'
                # Try to extract version
                version_match = re.search(r'v?(\d+\.\d+(?:\.\d+)?)', banner)
                if version_match:
                    info['version'] = version_match.group(1)
            
            return info
            
        except:
            return {}
    
    def _detect_ldap_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Detect LDAP server version"""
        try:
            banner = self._grab_enhanced_banner(sock, 'ldap')
            info = {'banner': banner.strip() if banner else 'LDAP Service'}
            
            ldap_patterns = [
                r'OpenLDAP.*?([\d\.]+)',
                r'Microsoft Active Directory',
                r'389 Directory Server'
            ]
            
            for pattern in ldap_patterns:
                if banner and re.search(pattern, banner, re.IGNORECASE):
                    match = re.search(r'([\d\.]+)', banner)
                    if match:
                        info['version'] = match.group(1)
                    break
            
            return info
            
        except:
            return {'version': 'LDAP', 'banner': 'LDAP Service'}
    
    def _detect_dns_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Detect DNS server version"""
        try:
            # Send DNS version query
            dns_query = bytes.fromhex('0000010000010000000000000767657273696f6e0462696e640000100001')
            sock.send(dns_query)
            response = sock.recv(1024)
            
            info = {'banner': 'DNS Service'}
            # Basic DNS version detection
            if b'BIND' in response:
                info['server'] = 'BIND'
            elif b'dnsmasq' in response:
                info['server'] = 'dnsmasq'
            
            return info
            
        except:
            return {'version': 'DNS', 'banner': 'DNS Service'}
    
    def _detect_docker_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Detect Docker version"""
        try:
            # Try to get Docker API info
            request = "GET /version HTTP/1.1\r\nHost: localhost\r\n\r\n"
            sock.send(request.encode())
            response = sock.recv(4096).decode('utf-8', errors='ignore')
            
            info = {'banner': 'Docker API'}
            
            # Parse Docker version from JSON response
            version_match = re.search(r'"Version"\s*:\s*"([^"]+)"', response)
            if version_match:
                info['version'] = version_match.group(1)
            
            return info
            
        except:
            return {'version': 'Docker', 'banner': 'Docker API'}
    
    def _detect_prometheus_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Detect Prometheus version"""
        try:
            request = "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n"
            sock.send(request.encode())
            response = sock.recv(4096).decode('utf-8', errors='ignore')
            
            info = {'banner': 'Prometheus Metrics'}
            
            # Look for Prometheus version in metrics
            version_match = re.search(r'prometheus_build_info.*?version="([^"]+)"', response)
            if version_match:
                info['version'] = version_match.group(1)
            
            return info
            
        except:
            return {'version': 'Prometheus', 'banner': 'Prometheus Metrics'}
    
    # Keep your existing Windows/VMware detection methods
    def _detect_smb_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Detect SMB version"""
        try:
            smb_negotiate = bytes.fromhex(
                '00000054ff534d4272000000001801280000000000000000000000000000'
                '000000000000000000000000000000000000000000000000000000000000'
                '000000000000000000000000000000000000000000000000000000000000'
                '00000000'
            )
            sock.send(smb_negotiate)
            response = sock.recv(4096)
            
            info = {'banner': 'SMB File Sharing Service'}
            
            if len(response) > 0:
                if b'SMB' in response:
                    info['version'] = 'SMB'
                else:
                    info['version'] = 'Windows File Sharing'
            
            return info
            
        except:
            return {'version': 'SMB', 'banner': 'SMB File Sharing Service'}
    
    def _detect_msrpc_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Detect MSRPC version"""
        try:
            banner = self._grab_enhanced_banner(sock, 'msrpc')
            return {
                'banner': banner if banner else 'Microsoft RPC',
                'version': 'Windows RPC'
            }
        except:
            return {'version': 'Windows RPC', 'banner': 'Microsoft RPC Endpoint Mapper'}
    
    def _detect_netbios_version(self, sock: socket.socket) -> Dict[str, Any]:
        """Detect NetBIOS version"""
        try:
            banner = self._grab_enhanced_banner(sock, 'netbios')
            return {
                'banner': banner if banner else 'NetBIOS Session Service',
                'version': 'Windows NetBIOS'
            }
        except:
            return {'version': 'Windows NetBIOS', 'banner': 'NetBIOS Session Service'}
    
    def _detect_vmware_version(self, sock: socket.socket, port: int) -> Dict[str, Any]:
        """Detect VMware version"""
        try:
            banner = self._grab_enhanced_banner(sock, 'vmware')
            if banner:
                version = self._parse_enhanced_version(banner, 'vmware')
                return {
                    'banner': banner,
                    'version': version if version != 'unknown' else 'VMware'
                }
            else:
                return {
                    'banner': 'VMware Authentication Daemon',
                    'version': '1.x'
                }
        except:
            return {'version': 'VMware', 'banner': 'VMware Service'}
    
    def _grab_enhanced_banner(self, sock: socket.socket, service: str) -> str:
        """Enhanced banner grabbing with service-specific timeouts"""
        try:
            # Adjust timeout based on service type
            timeout = 2.0
            if service in ['http', 'https', 'smtp']:
                timeout = 3.0
            elif service in ['ssh', 'ftp']:
                timeout = 2.5
            
            sock.settimeout(timeout)
            banner = sock.recv(2048).decode('utf-8', errors='ignore')
            return banner.strip()
        except:
            return None
    
    def _parse_enhanced_version(self, banner: str, service: str) -> str:
        """Enhanced version parsing with service-specific patterns"""
        # Service-specific version patterns
        service_patterns = {
            'apache': [r'Apache/([\d\.]+)'],
            'nginx': [r'nginx/([\d\.]+)'],
            'iis': [r'IIS/([\d\.]+)', r'Microsoft-IIS/([\d\.]+)'],
            'tomcat': [r'Tomcat/([\d\.]+)'],
            'mysql': [r'([\d\.]+)-MySQL', r'MySQL ([\d\.]+)'],
            'postgresql': [r'PostgreSQL ([\d\.]+)'],
            'redis': [r'Redis ([\d\.]+)'],
            'mongodb': [r'MongoDB ([\d\.]+)'],
            'docker': [r'Docker/([\d\.]+)'],
            'kubernetes': [r'Kubernetes/([\d\.]+)'],
            'vmware': [r'VMware[^\d]*([\d\.]+)'],
        }
        
        # Try service-specific patterns first
        patterns = service_patterns.get(service, [])
        for pattern in patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                return match.group(1)
        
        # Fallback to generic patterns
        generic_patterns = [
            r'v?(\d+\.\d+(?:\.\d+)*(?:-\w+)?)',
            r'version[\s:]*([^\s,\r\n]+)',
            r'([0-9]+\.[0-9]+\.[0-9]+)',
            r'(\d+\.\d+)',
            r'v([\d\.]+)',
            r'([0-9]+\.[0-9]+)',
            r'(\d+\.\d+\.\d+\.\d+)',
        ]
        
        for pattern in generic_patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                version = match.group(1)
                # Clean up version string
                version = re.sub(r'^v', '', version)
                version = re.sub(r'[^\d\.\-]', '', version)
                return version
        
        return 'unknown'
    
    def _extract_enhanced_version(self, text: str) -> str:
        """Enhanced version extraction"""
        version_match = re.search(r'(\d+\.\d+(?:\.\d+)?(?:-\w+)?)', text)
        return version_match.group(1) if version_match else 'unknown'
    
    # Add stubs for other detection methods
    def _detect_rdp_version(self, sock: socket.socket) -> Dict[str, Any]:
        return {'version': 'RDP', 'banner': 'Remote Desktop Protocol'}
    
    def _detect_telnet_version(self, sock: socket.socket) -> Dict[str, Any]:
        return {'version': 'Telnet', 'banner': 'Telnet Service'}
    
    def _detect_snmp_version(self, sock: socket.socket) -> Dict[str, Any]:
        return {'version': 'SNMP', 'banner': 'SNMP Service'}
    
    def _detect_kubernetes_version(self, sock: socket.socket) -> Dict[str, Any]:
        return {'version': 'Kubernetes', 'banner': 'Kubernetes API'}
    
    def _detect_grafana_version(self, sock: socket.socket, target: str, port: int) -> Dict[str, Any]:
        return {'version': 'Grafana', 'banner': 'Grafana Dashboard'}