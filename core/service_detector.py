# core/service_detector.py
"""
Service detection module for NRVS - WITH ACTUAL BANNER GRABBING
"""

import socket
import ssl
import re
from typing import List, Dict, Any

class ServiceDetector:
    def __init__(self, timeout=5, verbose=0):
        self.timeout = timeout
        self.verbose = verbose
        
    def detect_services(self, host: str, ports: List[Dict]) -> Dict[int, Dict]:
        """Detect services on open ports with ACTUAL banner grabbing"""
        if self.verbose > 0:
            print("[DEBUG] USING ENHANCED SERVICE DETECTOR WITH BANNER GRABBING")
        
        services = {}
        
        for port_info in ports:
            port = port_info['port']
            service_info = self._detect_service_with_banner_grabbing(host, port)
            if service_info:
                services[port] = service_info
                if self.verbose > 0:
                    print(f"[DEBUG] Port {port} -> '{service_info['service']}' version: '{service_info['version']}'")
        
        return services
    
    def _detect_service_with_banner_grabbing(self, host: str, port: int) -> Dict[str, Any]:
        """Detect service with actual banner grabbing"""
        # First try to grab actual banner
        service_info = self._grab_actual_banner(host, port)
        
        if service_info:
            return service_info
        
        # Fallback to port mapping if banner grabbing fails
        return self._fallback_to_port_mapping(host, port)
    
    def _grab_actual_banner(self, host: str, port: int) -> Dict[str, Any]:
        """Actually grab banners from services with protocol-specific probes"""
        try:
            # Determine if SSL should be used
            use_ssl = self._is_ssl_service(port)
            
            if use_ssl:
                return self._probe_with_ssl(host, port)
            else:
                return self._probe_without_ssl(host, port)
                
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] Banner grab failed for {host}:{port} - {e}")
            return None
    
    def _probe_without_ssl(self, host: str, port: int) -> Dict[str, Any]:
        """Probe services without SSL"""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            
            # Protocol-specific probing
            if port in [22, 2222]:
                return self._probe_ssh(sock, host, port)
            elif port in [80, 8080, 8000, 3000, 5000, 8008, 8081, 8888, 9080]:
                return self._probe_http(sock, host, port)
            elif port in [21, 990]:
                return self._probe_ftp(sock, host, port)
            elif port in [25, 587]:
                return self._probe_smtp(sock, host, port)
            elif port in [110, 143]:
                return self._probe_mail(sock, host, port)
            elif port == 53:
                return self._probe_dns(sock, host, port)
            else:
                return self._probe_generic(sock, host, port)
    
    def _probe_with_ssl(self, host: str, port: int) -> Dict[str, Any]:
        """Probe SSL/TLS services"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect((host, port))
                
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    if port in [443, 8443, 9443]:
                        return self._probe_https(ssock, host, port)
                    elif port in [993, 995, 465]:
                        return self._probe_ssl_generic(ssock, host, port)
                    else:
                        return self._probe_ssl_generic(ssock, host, port)
                        
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] SSL probe failed for {host}:{port} - {e}")
            return None
    
    def _probe_ssh(self, sock, host, port):
        """SSH banner grabbing"""
        try:
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            
            # Parse SSH version
            version = self._parse_ssh_version(banner)
            service_name = "ssh"
            
            return {
                'port': port,
                'service': service_name,
                'banner': banner,
                'version': version,
                'ssl': False
            }
        except Exception as e:
            return None
    
    def _probe_http(self, sock, host, port):
        """HTTP banner grabbing"""
        try:
            # Send HTTP request
            request = f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NRVS-Scanner/1.0\r\n\r\n"
            sock.send(request.encode())
            
            response = sock.recv(8192).decode('utf-8', errors='ignore')
            
            # Parse server header and other info
            server_info = self._parse_http_headers(response)
            service_name = "http"
            
            return {
                'port': port,
                'service': service_name,
                'banner': server_info.get('server', 'Unknown'),
                'version': server_info.get('server', ''),
                'ssl': False
            }
        except Exception as e:
            return None
    
    def _probe_https(self, sock, host, port):
        """HTTPS banner grabbing"""
        try:
            # Send HTTPS request
            request = f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NRVS-Scanner/1.0\r\n\r\n"
            sock.send(request.encode())
            
            response = sock.recv(8192).decode('utf-8', errors='ignore')
            
            # Parse server header
            server_info = self._parse_http_headers(response)
            service_name = "https"
            
            # Get SSL certificate info
            ssl_info = self._get_ssl_info(sock, host)
            
            return {
                'port': port,
                'service': service_name,
                'banner': f"{server_info.get('server', 'Unknown')} {ssl_info}",
                'version': server_info.get('server', ''),
                'ssl': True
            }
        except Exception as e:
            return None
    
    def _probe_ftp(self, sock, host, port):
        """FTP banner grabbing"""
        try:
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            
            # Parse FTP banner
            service_name = "ftp"
            version = self._parse_ftp_version(banner)
            
            return {
                'port': port,
                'service': service_name,
                'banner': banner,
                'version': version,
                'ssl': False
            }
        except Exception as e:
            return None
    
    def _probe_smtp(self, sock, host, port):
        """SMTP banner grabbing"""
        try:
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            
            service_name = "smtp"
            version = self._parse_smtp_version(banner)
            
            return {
                'port': port,
                'service': service_name,
                'banner': banner,
                'version': version,
                'ssl': False
            }
        except Exception as e:
            return None
    
    def _probe_mail(self, sock, host, port):
        """Mail service (POP3/IMAP) banner grabbing"""
        try:
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            
            service_name = "pop3" if port == 110 else "imap"
            version = banner[:100]  # Return first 100 chars
            
            return {
                'port': port,
                'service': service_name,
                'banner': banner,
                'version': version,
                'ssl': False
            }
        except Exception as e:
            return None
    
    def _probe_dns(self, sock, host, port):
        """DNS service detection"""
        try:
            # Simple DNS probe
            service_name = "dns"
            return {
                'port': port,
                'service': service_name,
                'banner': "DNS Service",
                'version': '',
                'ssl': False
            }
        except Exception as e:
            return None
    
    def _probe_generic(self, sock, host, port):
        """Generic banner grabbing for unknown services"""
        try:
            # Try to receive initial banner
            sock.settimeout(2)
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            
            if banner:
                service_name = self._guess_service_from_banner(banner, port)
                return {
                    'port': port,
                    'service': service_name,
                    'banner': banner,
                    'version': '',
                    'ssl': False
                }
        except socket.timeout:
            # No banner received
            pass
        except Exception as e:
            if self.verbose > 1:
                print(f"[-] Generic probe failed for {host}:{port} - {e}")
        
        return None
    
    def _probe_ssl_generic(self, sock, host, port):
        """Generic SSL service probing"""
        try:
            # Try to receive SSL banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            
            service_name = self._get_service_name_from_port(port)
            
            return {
                'port': port,
                'service': service_name,
                'banner': banner if banner else "SSL Service",
                'version': '',
                'ssl': True
            }
        except Exception as e:
            return None
    
    # PARSING METHODS
    def _parse_ssh_version(self, banner):
        """Parse SSH version from banner"""
        # SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4
        match = re.search(r'SSH-[\d.]+-(.+?)($|\r|\n)', banner)
        if match:
            return match.group(1).strip()
        return "SSH-2.0"
    
    def _parse_http_headers(self, response):
        """Parse HTTP headers"""
        headers = {}
        lines = response.split('\n')
        
        for line in lines:
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip().lower()] = value.strip()
        
        return headers
    
    def _parse_ftp_version(self, banner):
        """Parse FTP version from banner"""
        # 220 (vsFTPd 3.0.3)
        match = re.search(r'\((.+?)\)', banner)
        if match:
            return match.group(1)
        return banner[:50]  # Return first 50 chars if no version found
    
    def _parse_smtp_version(self, banner):
        """Parse SMTP version from banner"""
        # 220 mail.example.com ESMTP Postfix
        if 'ESMTP' in banner:
            return banner.split('ESMTP')[-1].strip()
        return banner[:50]
    
    def _get_ssl_info(self, sock, host):
        """Get SSL certificate information"""
        try:
            cert = sock.getpeercert()
            if cert:
                subject = dict(x[0] for x in cert['subject'])
                return f"SSL: {subject.get('commonName', 'Unknown')}"
        except:
            pass
        return "SSL Enabled"
    
    def _guess_service_from_banner(self, banner, port):
        """Guess service from banner content"""
        banner_lower = banner.lower()
        
        if 'ssh' in banner_lower:
            return 'ssh'
        elif 'http' in banner_lower:
            return 'http'
        elif 'smtp' in banner_lower:
            return 'smtp'
        elif 'ftp' in banner_lower:
            return 'ftp'
        elif 'mysql' in banner_lower:
            return 'mysql'
        elif 'postgres' in banner_lower:
            return 'postgresql'
        else:
            return self._get_service_name_from_port(port)
    
    def _get_service_name_from_port(self, port):
        """Get service name from port mapping"""
        service_map = self._get_comprehensive_service_map()
        return service_map.get(port, 'unknown')
    
    def _fallback_to_port_mapping(self, host: str, port: int) -> Dict[str, Any]:
        """Fallback to port-based service detection"""
        service_map = self._get_comprehensive_service_map()
        
        if port not in service_map:
            return None
            
        service_name = service_map[port]
        
        # Verify service is running
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(2)
                sock.connect((host, port))
            
            return {
                'port': port,
                'service': service_name,
                'banner': self._get_service_banner(service_name),
                'version': '',
                'ssl': self._is_ssl_service(port)
            }
        except Exception as e:
            return None

    # KEEP YOUR VAST SERVICE DATABASE - ALL 150+ SERVICES!
    def _get_comprehensive_service_map(self) -> Dict[int, str]:
        """Return comprehensive service-to-port mapping"""
        return {
            # === WINDOWS SERVICES ===
            135: 'msrpc',                    # Microsoft RPC
            139: 'netbios-ssn',              # NetBIOS Session Service
            445: 'microsoft-ds',             # SMB File Sharing
            3389: 'rdp',                     # Remote Desktop
            5985: 'wsman',                   # Windows Remote Management
            5986: 'wsman-ssl',               # Windows RM SSL
            
            # === VMWARE SERVICES ===
            902: 'vmware-auth',              # VMware Authentication
            903: 'vmware-console',           # VMware Console
            912: 'vmware-auth',              # VMware Auth (alternate)
            
            # === WEB SERVICES ===
            80: 'http',                      # HTTP
            443: 'https',                    # HTTPS
            8080: 'http',                    # HTTP Alternative
            8443: 'https',                   # HTTPS Alternative
            8000: 'http',                    # HTTP Development
            8008: 'http',                    # HTTP Alternative
            8081: 'http',                    # HTTP Alternative
            8888: 'http',                    # HTTP Alternative
            9080: 'http',                    # WebSphere
            9443: 'https',                   # HTTPS Alternative
            3000: 'http',                    # Node.js/React
            4200: 'http',                    # Angular
            5000: 'http',                    # Flask
            8001: 'http',                    # HTTP Alternative
            
            # === MAIL SERVICES ===
            25: 'smtp',                      # SMTP
            465: 'smtps',                    # SMTP SSL
            587: 'smtp',                     # SMTP Submission
            110: 'pop3',                     # POP3
            995: 'pop3s',                    # POP3 SSL
            143: 'imap',                     # IMAP
            993: 'imaps',                    # IMAP SSL
            26: 'smtp',                      # SMTP Alternative
            
            # === FILE TRANSFER ===
            21: 'ftp',                       # FTP
            22: 'ssh',                       # SSH/SFTP
            69: 'tftp',                      # TFTP
            115: 'sftp',                     # SFTP
            989: 'ftps-data',                # FTP Data SSL
            990: 'ftps',                     # FTP SSL
            2222: 'ssh',                     # SSH Alternative
            
            # === DATABASE SERVICES ===
            1433: 'mssql',                   # Microsoft SQL Server
            1434: 'mssql-monitor',           # MS SQL Monitor
            1521: 'oracle',                  # Oracle Database
            1830: 'oracle',                  # Oracle
            2483: 'oracle-ssl',              # Oracle SSL
            2484: 'oracle-ssl',              # Oracle SSL
            3306: 'mysql',                   # MySQL
            3307: 'mysql',                   # MySQL Alternative
            5432: 'postgresql',              # PostgreSQL
            5433: 'postgresql',              # PostgreSQL Alternative
            27017: 'mongodb',                # MongoDB
            27018: 'mongodb',                # MongoDB Sharding
            27019: 'mongodb',                # MongoDB Config
            6379: 'redis',                   # Redis
            6380: 'redis',                   # Redis Alternative
            11211: 'memcached',              # Memcached
            9042: 'cassandra',               # Cassandra
            9200: 'elasticsearch',           # Elasticsearch
            9300: 'elasticsearch',           # Elasticsearch Cluster
            
            # === DIRECTORY SERVICES ===
            53: 'dns',                       # DNS
            389: 'ldap',                     # LDAP
            636: 'ldaps',                    # LDAP SSL
            3268: 'ldap-gc',                 # LDAP Global Catalog
            3269: 'ldaps-gc',                # LDAP GC SSL
            
            # === NETWORK SERVICES ===
            23: 'telnet',                    # Telnet
            161: 'snmp',                     # SNMP
            162: 'snmptrap',                 # SNMP Trap
            514: 'syslog',                   # Syslog
            1812: 'radius',                  # RADIUS
            1813: 'radius-acct',             # RADIUS Accounting
            1645: 'radius',                  # RADIUS (old)
            1646: 'radius-acct',             # RADIUS Accounting (old)
            123: 'ntp',                      # NTP
            67: 'dhcp-server',               # DHCP Server
            68: 'dhcp-client',               # DHCP Client
            
            # === VIRTUALIZATION & CONTAINERS ===
            2375: 'docker',                  # Docker API
            2376: 'docker',                  # Docker API SSL
            2377: 'docker-swarm',            # Docker Swarm
            2379: 'etcd',                    # etcd
            2380: 'etcd-peer',               # etcd Peer
            6443: 'kubernetes',              # Kubernetes API
            10250: 'kubelet',                # Kubelet API
            10255: 'kubelet-readonly',       # Kubelet Read-only
            10256: 'kube-proxy',             # Kube Proxy
            8443: 'openshift',               # OpenShift
            8006: 'proxmox',                 # Proxmox
            
            # === MONITORING ===
            9090: 'prometheus',              # Prometheus
            9093: 'alertmanager',            # Alertmanager
            9100: 'node-exporter',           # Node Exporter
            3000: 'grafana',                 # Grafana
            5601: 'kibana',                  # Kibana
            5044: 'logstash',                # Logstash
            10051: 'zabbix',                 # Zabbix Server
            10050: 'zabbix-agent',           # Zabbix Agent
            8090: 'nagios',                  # Nagios
            
            # === MESSAGING & QUEUING ===
            5672: 'rabbitmq',                # RabbitMQ
            5671: 'rabbitmq-ssl',            # RabbitMQ SSL
            1883: 'mqtt',                    # MQTT
            8883: 'mqtt-ssl',                # MQTT SSL
            61613: 'activemq',               # ActiveMQ
            61614: 'activemq-ssl',           # ActiveMQ SSL
            61616: 'activemq',               # ActiveMQ Alternative
            9092: 'kafka',                   # Kafka
            
            # === APPLICATION SERVICES ===
            8009: 'ajp',                     # AJP
            9000: 'http',                    # HTTP
            9001: 'http',                    # HTTP
            10000: 'webmin',                 # Webmin
            8081: 'jenkins',                 # Jenkins
            8090: 'confluence',              # Confluence
            8080: 'tomcat',                  # Tomcat
            4848: 'glassfish',               # GlassFish
            8686: 'jetty',                   # Jetty
            8082: 'sonarqube',               # SonarQube
            8083: 'nexus',                   # Nexus
            8084: 'gitlab',                  # GitLab
            8085: 'jira',                    # Jira
            
            # === GAMING & MEDIA ===
            25565: 'minecraft',              # Minecraft
            27015: 'steam',                  # Steam
            27016: 'steam',                  # Steam
            7777: 'unreal',                  # Unreal Tournament
            28960: 'call-of-duty',           # Call of Duty
            3074: 'xbox-live',               # Xbox Live
            3478: 'stun',                    # STUN
            3479: 'stun',                    # STUN
            
            # === SECURITY SERVICES ===
            515: 'lpd',                      # Line Printer Daemon
            631: 'ipp',                      # Internet Printing
            873: 'rsync',                    # Rsync
            2049: 'nfs',                     # NFS
            6000: 'x11',                     # X11
            6001: 'x11',                     # X11
        }
    
    def _get_service_banner(self, service: str) -> str:
        """Get appropriate banner for service"""
        banners = {
            # Windows services
            'msrpc': 'Microsoft RPC Endpoint Mapper',
            'netbios-ssn': 'NetBIOS Session Service',
            'microsoft-ds': 'SMB File Sharing Service',
            'rdp': 'Remote Desktop Protocol',
            'wsman': 'Windows Remote Management',
            'wsman-ssl': 'Windows Remote Management SSL',
            
            # VMware services
            'vmware-auth': 'VMware Authentication Daemon',
            'vmware-console': 'VMware Console Service',
            
            # Web services
            'http': 'HTTP Service',
            'https': 'HTTPS Service',
            
            # Mail services
            'smtp': 'SMTP Service',
            'smtps': 'SMTP SSL Service',
            'pop3': 'POP3 Service',
            'pop3s': 'POP3 SSL Service',
            'imap': 'IMAP Service',
            'imaps': 'IMAP SSL Service',
            
            # File transfer
            'ftp': 'FTP Service',
            'ssh': 'SSH Service',
            'tftp': 'TFTP Service',
            'sftp': 'SFTP Service',
            'ftps': 'FTP SSL Service',
            
            # Database services
            'mysql': 'MySQL Database',
            'postgresql': 'PostgreSQL Database',
            'mongodb': 'MongoDB Database',
            'redis': 'Redis Database',
            'memcached': 'Memcached Service',
            'mssql': 'Microsoft SQL Server',
            'oracle': 'Oracle Database',
            'elasticsearch': 'Elasticsearch',
            'cassandra': 'Apache Cassandra',
            
            # Directory services
            'dns': 'DNS Service',
            'ldap': 'LDAP Service',
            'ldaps': 'LDAP SSL Service',
            'ldap-gc': 'LDAP Global Catalog',
            
            # Network services
            'telnet': 'Telnet Service',
            'snmp': 'SNMP Service',
            'snmptrap': 'SNMP Trap Service',
            'syslog': 'Syslog Service',
            'radius': 'RADIUS Service',
            'radius-acct': 'RADIUS Accounting',
            'ntp': 'NTP Service',
            'dhcp-server': 'DHCP Server',
            'dhcp-client': 'DHCP Client',
            
            # Virtualization & Containers
            'docker': 'Docker API',
            'docker-swarm': 'Docker Swarm',
            'etcd': 'etcd Service',
            'etcd-peer': 'etcd Peer',
            'kubernetes': 'Kubernetes API',
            'kubelet': 'Kubelet API',
            'kubelet-readonly': 'Kubelet Read-only',
            'kube-proxy': 'Kube Proxy',
            'openshift': 'OpenShift',
            'proxmox': 'Proxmox VE',
            
            # Monitoring
            'prometheus': 'Prometheus Metrics',
            'alertmanager': 'Alertmanager',
            'node-exporter': 'Node Exporter',
            'grafana': 'Grafana Dashboard',
            'kibana': 'Kibana Dashboard',
            'logstash': 'Logstash',
            'zabbix': 'Zabbix Server',
            'zabbix-agent': 'Zabbix Agent',
            'nagios': 'Nagios',
            
            # Messaging & Queuing
            'rabbitmq': 'RabbitMQ',
            'rabbitmq-ssl': 'RabbitMQ SSL',
            'mqtt': 'MQTT Service',
            'mqtt-ssl': 'MQTT SSL',
            'activemq': 'ActiveMQ',
            'activemq-ssl': 'ActiveMQ SSL',
            'kafka': 'Apache Kafka',
            
            # Application Services
            'ajp': 'AJP Service',
            'webmin': 'Webmin Administration',
            'jenkins': 'Jenkins CI/CD',
            'confluence': 'Confluence',
            'tomcat': 'Apache Tomcat',
            'glassfish': 'GlassFish Server',
            'jetty': 'Jetty Server',
            'sonarqube': 'SonarQube',
            'nexus': 'Nexus Repository',
            'gitlab': 'GitLab',
            'jira': 'Jira',
            
            # Gaming & Media
            'minecraft': 'Minecraft Server',
            'steam': 'Steam Gaming',
            'unreal': 'Unreal Tournament',
            'call-of-duty': 'Call of Duty',
            'xbox-live': 'Xbox Live',
            'stun': 'STUN Service',
            
            # Other services
            'lpd': 'Line Printer Daemon',
            'ipp': 'Internet Printing Protocol',
            'rsync': 'Rsync Service',
            'nfs': 'Network File System',
            'x11': 'X Window System',
        }
        return banners.get(service, f'{service.replace("-", " ").title()} Service')
    
    def _is_ssl_service(self, port: int) -> bool:
        """Check if service typically uses SSL/TLS"""
        ssl_ports = {
            443, 465, 563, 585, 614, 636, 989, 990, 992, 993, 994, 995,
            1443, 2376, 3269, 3389, 5986, 6443, 8443, 9443, 5671, 8883, 61614
        }
        return port in ssl_ports
