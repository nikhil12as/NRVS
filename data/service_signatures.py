# data/service_signatures.py
"""
Comprehensive Service Signatures and Banners for NRVS
"""

# Extensive service banners for identification
SERVICE_SIGNATURES = {
    # === WINDOWS SERVICES ===
    'msrpc': [
        'MSRPC', 'Microsoft RPC', 'RPC', 'endpoint mapper'
    ],
    'netbios-ssn': [
        'NetBIOS', 'Session Service', 'SMB'
    ],
    'microsoft-ds': [
        'SMB', 'Server Service', 'Microsoft-DS', 'LANMAN', 'CIFS'
    ],
    'rdp': [
        'Microsoft Terminal Services', 'RDP', 'Remote Desktop'
    ],
    'wsman': [
        'WS-Management', 'WinRM', 'Windows Remote Management'
    ],
    
    # === VMWARE SERVICES ===
    'vmware-auth': [
        'VMware', 'VMware Authentication Daemon', 'VMware Server'
    ],
    'vmware-web': [
        'VMware Web', 'VMware HTTPS', 'VMware VirtualCenter'
    ],
    
    # === WEB SERVERS ===
    'http': [
        'HTTP', 'Server:', 'Content-Type:', 'Location:'
    ],
    'https': [
        'HTTPS', 'HTTP', 'Server:', 'Content-Type:'
    ],
    'apache': [
        'Apache', 'Apache/', 'httpd'
    ],
    'nginx': [
        'nginx', 'nginx/'
    ],
    'iis': [
        'IIS', 'Microsoft-IIS', 'Internet Information Services'
    ],
    'tomcat': [
        'Tomcat', 'Apache-Coyote', 'Jakarta'
    ],
    'nodejs': [
        'Node.js', 'Express'
    ],
    'lighttpd': [
        'lighttpd'
    ],
    'caddy': [
        'Caddy'
    ],
    
    # === MAIL SERVICES ===
    'smtp': [
        'SMTP', 'ESMTP', '220', '250', 'Sendmail', 'Postfix', 'Exim'
    ],
    'pop3': [
        'POP3', '+OK', 'POP3 server ready'
    ],
    'imap': [
        'IMAP', '* OK', 'IMAP4rev1'
    ],
    'exchange': [
        'Microsoft Exchange'
    ],
    
    # === FILE TRANSFER ===
    'ftp': [
        'FTP', '220', '331', 'vsFTPd', 'ProFTPD', 'FileZilla'
    ],
    'ssh': [
        'SSH', 'OpenSSH', 'Dropbear'
    ],
    'sftp': [
        'SFTP'
    ],
    'tftp': [
        'TFTP'
    ],
    
    # === DATABASE SERVICES ===
    'mysql': [
        'mysql', 'MariaDB', 'MySQL'
    ],
    'postgresql': [
        'PostgreSQL'
    ],
    'mongodb': [
        'MongoDB'
    ],
    'redis': [
        'Redis'
    ],
    'memcached': [
        'memcached'
    ],
    'oracle': [
        'Oracle', 'Oracle Database'
    ],
    'mssql': [
        'Microsoft SQL Server', 'SQL Server'
    ],
    'elasticsearch': [
        'Elasticsearch'
    ],
    
    # === DIRECTORY SERVICES ===
    'ldap': [
        'LDAP', 'OpenLDAP', '389'
    ],
    'ad': [
        'Active Directory', 'Domain Controller'
    ],
    'kerberos': [
        'Kerberos'
    ],
    
    # === NETWORK SERVICES ===
    'dns': [
        'DNS', 'BIND', 'dnsmasq'
    ],
    'dhcp': [
        'DHCP'
    ],
    'ntp': [
        'NTP'
    ],
    'snmp': [
        'SNMP'
    ],
    'syslog': [
        'syslog', 'RSYSLOG'
    ],
    'radius': [
        'RADIUS', 'FreeRADIUS'
    ],
    
    # === VIRTUALIZATION & CLOUD ===
    'docker': [
        'Docker', 'Docker Engine'
    ],
    'kubernetes': [
        'Kubernetes', 'kube'
    ],
    'openshift': [
        'OpenShift'
    ],
    'proxmox': [
        'Proxmox'
    ],
    'xen': [
        'Xen'
    ],
    
    # === MONITORING ===
    'prometheus': [
        'Prometheus'
    ],
    'grafana': [
        'Grafana'
    ],
    'zabbix': [
        'Zabbix'
    ],
    'nagios': [
        'Nagios'
    ],
    
    # === MESSAGING ===
    'rabbitmq': [
        'RabbitMQ'
    ],
    'kafka': [
        'Kafka'
    ],
    'activemq': [
        'ActiveMQ'
    ],
    
    # === APPLICATION SERVICES ===
    'jenkins': [
        'Jenkins'
    ],
    'gitlab': [
        'GitLab'
    ],
    'jira': [
        'Jira'
    ],
    'confluence': [
        'Confluence'
    ],
    'wordpress': [
        'WordPress'
    ],
    'drupal': [
        'Drupal'
    ],
    'joomla': [
        'Joomla'
    ]
}

# Comprehensive version patterns
VERSION_PATTERNS = {
    # Web Servers
    'apache': r'Apache/([\d\.]+)',
    'nginx': r'nginx/([\d\.]+)',
    'iis': r'Microsoft-IIS/([\d\.]+)',
    'tomcat': r'Tomcat/([\d\.]+)',
    'lighttpd': r'lighttpd/([\d\.]+)',
    
    # Mail Servers
    'postfix': r'Postfix ([\d\.]+)',
    'exim': r'Exim ([\d\.]+)',
    'sendmail': r'Sendmail ([\d\.]+)',
    'dovecot': r'Dovecot ([\d\.]+)',
    
    # Database Servers
    'mysql': r'([\d\.]+)-MySQL|MySQL ([\d\.]+)',
    'postgresql': r'PostgreSQL ([\d\.]+)',
    'mongodb': r'MongoDB ([\d\.]+)',
    'redis': r'Redis ([\d\.]+)',
    
    # SSH Servers
    'openssh': r'OpenSSH_([\d\.\w]+)',
    'dropbear': r'Dropbear_([\d\.]+)',
    
    # FTP Servers
    'vsftpd': r'vsFTPd ([\d\.]+)',
    'proftpd': r'ProFTPD ([\d\.]+)',
    
    # Virtualization
    'vmware': r'VMware[^\d]*([\d\.]+)',
    'docker': r'Docker[^\d]*([\d\.]+)',
    'kubernetes': r'Kubernetes[^\d]*([\d\.]+)',
    
    # Monitoring
    'prometheus': r'Prometheus/([\d\.]+)',
    'grafana': r'Grafana/([\d\.]+)',
    
    # Application Servers
    'jenkins': r'Jenkins ([\d\.]+)',
    'gitlab': r'GitLab ([\d\.]+)',
    
    # Generic patterns
    'generic': [
        r'v?(\d+\.\d+(?:\.\d+)*(?:-\w+)?)',
        r'version[\s:]*([^\s,\r\n]+)',
        r'([0-9]+\.[0-9]+\.[0-9]+)',
        r'(\d+\.\d+)',
        r'v([\d\.]+)'
    ]
}

def identify_service(banner: str) -> str:
    """Identify service from banner with priority matching"""
    if not banner:
        return 'unknown'
        
    banner_upper = banner.upper()
    
    # Priority matching for more specific services first
    priority_services = ['microsoft-ds', 'vmware-auth', 'apache', 'nginx', 'iis', 'mysql']
    
    for service in priority_services:
        if service in SERVICE_SIGNATURES:
            for signature in SERVICE_SIGNATURES[service]:
                if signature.upper() in banner_upper:
                    return service
    
    # General matching for other services
    for service, signatures in SERVICE_SIGNATURES.items():
        if service not in priority_services:  # Skip already checked services
            for signature in signatures:
                if signature.upper() in banner_upper:
                    return service
                    
    return 'unknown'

def extract_version(banner: str, service: str) -> str:
    """Extract version from banner for specific service"""
    import re
    
    # Try service-specific patterns first
    pattern = VERSION_PATTERNS.get(service.lower())
    if pattern and banner:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            # Return the first non-empty group
            for group in match.groups():
                if group:
                    return group
    
    # Try generic patterns as fallback
    for pattern in VERSION_PATTERNS.get('generic', []):
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            version = match.group(1)
            # Clean up the version string
            version = re.sub(r'^v', '', version)
            version = re.sub(r'[^\d\.\-]', '', version)
            return version
    
    return ''

def get_service_default_port(service: str) -> int:
    """Get default port for service - COMPREHENSIVE"""
    default_ports = {
        # Windows services
        'msrpc': 135,
        'netbios-ssn': 139,
        'microsoft-ds': 445,
        'rdp': 3389,
        'wsman': 5985,
        
        # VMware services
        'vmware-auth': 902,
        'vmware-web': 443,
        
        # Web services
        'http': 80,
        'https': 443,
        'apache': 80,
        'nginx': 80,
        'iis': 80,
        'tomcat': 8080,
        
        # Mail services
        'smtp': 25,
        'pop3': 110,
        'imap': 143,
        'exchange': 443,
        
        # File transfer
        'ftp': 21,
        'ssh': 22,
        'sftp': 22,
        'tftp': 69,
        
        # Database services
        'mysql': 3306,
        'postgresql': 5432,
        'mongodb': 27017,
        'redis': 6379,
        'memcached': 11211,
        'oracle': 1521,
        'mssql': 1433,
        'elasticsearch': 9200,
        
        # Directory services
        'ldap': 389,
        'ad': 389,
        'kerberos': 88,
        
        # Network services
        'dns': 53,
        'dhcp': 67,
        'ntp': 123,
        'snmp': 161,
        'syslog': 514,
        'radius': 1812,
        
        # Virtualization & Cloud
        'docker': 2375,
        'kubernetes': 6443,
        'openshift': 8443,
        'proxmox': 8006,
        
        # Monitoring
        'prometheus': 9090,
        'grafana': 3000,
        'zabbix': 10051,
        'nagios': 80,
        
        # Messaging
        'rabbitmq': 5672,
        'kafka': 9092,
        'activemq': 61616,
        
        # Application Services
        'jenkins': 8080,
        'gitlab': 80,
        'jira': 8080,
        'confluence': 8090,
        'wordpress': 80,
        'drupal': 80,
        'joomla': 80
    }
    return default_ports.get(service.lower(), 0)# data/service_signatures.py
"""
Comprehensive Service Signatures and Banners for NRVS
"""

# Extensive service banners for identification
SERVICE_SIGNATURES = {
    # === WINDOWS SERVICES ===
    'msrpc': [
        'MSRPC', 'Microsoft RPC', 'RPC', 'endpoint mapper'
    ],
    'netbios-ssn': [
        'NetBIOS', 'Session Service', 'SMB'
    ],
    'microsoft-ds': [
        'SMB', 'Server Service', 'Microsoft-DS', 'LANMAN', 'CIFS'
    ],
    'rdp': [
        'Microsoft Terminal Services', 'RDP', 'Remote Desktop'
    ],
    'wsman': [
        'WS-Management', 'WinRM', 'Windows Remote Management'
    ],
    
    # === VMWARE SERVICES ===
    'vmware-auth': [
        'VMware', 'VMware Authentication Daemon', 'VMware Server'
    ],
    'vmware-web': [
        'VMware Web', 'VMware HTTPS', 'VMware VirtualCenter'
    ],
    
    # === WEB SERVERS ===
    'http': [
        'HTTP', 'Server:', 'Content-Type:', 'Location:'
    ],
    'https': [
        'HTTPS', 'HTTP', 'Server:', 'Content-Type:'
    ],
    'apache': [
        'Apache', 'Apache/', 'httpd'
    ],
    'nginx': [
        'nginx', 'nginx/'
    ],
    'iis': [
        'IIS', 'Microsoft-IIS', 'Internet Information Services'
    ],
    'tomcat': [
        'Tomcat', 'Apache-Coyote', 'Jakarta'
    ],
    'nodejs': [
        'Node.js', 'Express'
    ],
    'lighttpd': [
        'lighttpd'
    ],
    'caddy': [
        'Caddy'
    ],
    
    # === MAIL SERVICES ===
    'smtp': [
        'SMTP', 'ESMTP', '220', '250', 'Sendmail', 'Postfix', 'Exim'
    ],
    'pop3': [
        'POP3', '+OK', 'POP3 server ready'
    ],
    'imap': [
        'IMAP', '* OK', 'IMAP4rev1'
    ],
    'exchange': [
        'Microsoft Exchange'
    ],
    
    # === FILE TRANSFER ===
    'ftp': [
        'FTP', '220', '331', 'vsFTPd', 'ProFTPD', 'FileZilla'
    ],
    'ssh': [
        'SSH', 'OpenSSH', 'Dropbear'
    ],
    'sftp': [
        'SFTP'
    ],
    'tftp': [
        'TFTP'
    ],
    
    # === DATABASE SERVICES ===
    'mysql': [
        'mysql', 'MariaDB', 'MySQL'
    ],
    'postgresql': [
        'PostgreSQL'
    ],
    'mongodb': [
        'MongoDB'
    ],
    'redis': [
        'Redis'
    ],
    'memcached': [
        'memcached'
    ],
    'oracle': [
        'Oracle', 'Oracle Database'
    ],
    'mssql': [
        'Microsoft SQL Server', 'SQL Server'
    ],
    'elasticsearch': [
        'Elasticsearch'
    ],
    
    # === DIRECTORY SERVICES ===
    'ldap': [
        'LDAP', 'OpenLDAP', '389'
    ],
    'ad': [
        'Active Directory', 'Domain Controller'
    ],
    'kerberos': [
        'Kerberos'
    ],
    
    # === NETWORK SERVICES ===
    'dns': [
        'DNS', 'BIND', 'dnsmasq'
    ],
    'dhcp': [
        'DHCP'
    ],
    'ntp': [
        'NTP'
    ],
    'snmp': [
        'SNMP'
    ],
    'syslog': [
        'syslog', 'RSYSLOG'
    ],
    'radius': [
        'RADIUS', 'FreeRADIUS'
    ],
    
    # === VIRTUALIZATION & CLOUD ===
    'docker': [
        'Docker', 'Docker Engine'
    ],
    'kubernetes': [
        'Kubernetes', 'kube'
    ],
    'openshift': [
        'OpenShift'
    ],
    'proxmox': [
        'Proxmox'
    ],
    'xen': [
        'Xen'
    ],
    
    # === MONITORING ===
    'prometheus': [
        'Prometheus'
    ],
    'grafana': [
        'Grafana'
    ],
    'zabbix': [
        'Zabbix'
    ],
    'nagios': [
        'Nagios'
    ],
    
    # === MESSAGING ===
    'rabbitmq': [
        'RabbitMQ'
    ],
    'kafka': [
        'Kafka'
    ],
    'activemq': [
        'ActiveMQ'
    ],
    
    # === APPLICATION SERVICES ===
    'jenkins': [
        'Jenkins'
    ],
    'gitlab': [
        'GitLab'
    ],
    'jira': [
        'Jira'
    ],
    'confluence': [
        'Confluence'
    ],
    'wordpress': [
        'WordPress'
    ],
    'drupal': [
        'Drupal'
    ],
    'joomla': [
        'Joomla'
    ]
}

# Comprehensive version patterns
VERSION_PATTERNS = {
    # Web Servers
    'apache': r'Apache/([\d\.]+)',
    'nginx': r'nginx/([\d\.]+)',
    'iis': r'Microsoft-IIS/([\d\.]+)',
    'tomcat': r'Tomcat/([\d\.]+)',
    'lighttpd': r'lighttpd/([\d\.]+)',
    
    # Mail Servers
    'postfix': r'Postfix ([\d\.]+)',
    'exim': r'Exim ([\d\.]+)',
    'sendmail': r'Sendmail ([\d\.]+)',
    'dovecot': r'Dovecot ([\d\.]+)',
    
    # Database Servers
    'mysql': r'([\d\.]+)-MySQL|MySQL ([\d\.]+)',
    'postgresql': r'PostgreSQL ([\d\.]+)',
    'mongodb': r'MongoDB ([\d\.]+)',
    'redis': r'Redis ([\d\.]+)',
    
    # SSH Servers
    'openssh': r'OpenSSH_([\d\.\w]+)',
    'dropbear': r'Dropbear_([\d\.]+)',
    
    # FTP Servers
    'vsftpd': r'vsFTPd ([\d\.]+)',
    'proftpd': r'ProFTPD ([\d\.]+)',
    
    # Virtualization
    'vmware': r'VMware[^\d]*([\d\.]+)',
    'docker': r'Docker[^\d]*([\d\.]+)',
    'kubernetes': r'Kubernetes[^\d]*([\d\.]+)',
    
    # Monitoring
    'prometheus': r'Prometheus/([\d\.]+)',
    'grafana': r'Grafana/([\d\.]+)',
    
    # Application Servers
    'jenkins': r'Jenkins ([\d\.]+)',
    'gitlab': r'GitLab ([\d\.]+)',
    
    # Generic patterns
    'generic': [
        r'v?(\d+\.\d+(?:\.\d+)*(?:-\w+)?)',
        r'version[\s:]*([^\s,\r\n]+)',
        r'([0-9]+\.[0-9]+\.[0-9]+)',
        r'(\d+\.\d+)',
        r'v([\d\.]+)'
    ]
}

def identify_service(banner: str) -> str:
    """Identify service from banner with priority matching"""
    if not banner:
        return 'unknown'
        
    banner_upper = banner.upper()
    
    # Priority matching for more specific services first
    priority_services = ['microsoft-ds', 'vmware-auth', 'apache', 'nginx', 'iis', 'mysql']
    
    for service in priority_services:
        if service in SERVICE_SIGNATURES:
            for signature in SERVICE_SIGNATURES[service]:
                if signature.upper() in banner_upper:
                    return service
    
    # General matching for other services
    for service, signatures in SERVICE_SIGNATURES.items():
        if service not in priority_services:  # Skip already checked services
            for signature in signatures:
                if signature.upper() in banner_upper:
                    return service
                    
    return 'unknown'

def extract_version(banner: str, service: str) -> str:
    """Extract version from banner for specific service"""
    import re
    
    # Try service-specific patterns first
    pattern = VERSION_PATTERNS.get(service.lower())
    if pattern and banner:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            # Return the first non-empty group
            for group in match.groups():
                if group:
                    return group
    
    # Try generic patterns as fallback
    for pattern in VERSION_PATTERNS.get('generic', []):
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            version = match.group(1)
            # Clean up the version string
            version = re.sub(r'^v', '', version)
            version = re.sub(r'[^\d\.\-]', '', version)
            return version
    
    return ''

def get_service_default_port(service: str) -> int:
    """Get default port for service - COMPREHENSIVE"""
    default_ports = {
        # Windows services
        'msrpc': 135,
        'netbios-ssn': 139,
        'microsoft-ds': 445,
        'rdp': 3389,
        'wsman': 5985,
        
        # VMware services
        'vmware-auth': 902,
        'vmware-web': 443,
        
        # Web services
        'http': 80,
        'https': 443,
        'apache': 80,
        'nginx': 80,
        'iis': 80,
        'tomcat': 8080,
        
        # Mail services
        'smtp': 25,
        'pop3': 110,
        'imap': 143,
        'exchange': 443,
        
        # File transfer
        'ftp': 21,
        'ssh': 22,
        'sftp': 22,
        'tftp': 69,
        
        # Database services
        'mysql': 3306,
        'postgresql': 5432,
        'mongodb': 27017,
        'redis': 6379,
        'memcached': 11211,
        'oracle': 1521,
        'mssql': 1433,
        'elasticsearch': 9200,
        
        # Directory services
        'ldap': 389,
        'ad': 389,
        'kerberos': 88,
        
        # Network services
        'dns': 53,
        'dhcp': 67,
        'ntp': 123,
        'snmp': 161,
        'syslog': 514,
        'radius': 1812,
        
        # Virtualization & Cloud
        'docker': 2375,
        'kubernetes': 6443,
        'openshift': 8443,
        'proxmox': 8006,
        
        # Monitoring
        'prometheus': 9090,
        'grafana': 3000,
        'zabbix': 10051,
        'nagios': 80,
        
        # Messaging
        'rabbitmq': 5672,
        'kafka': 9092,
        'activemq': 61616,
        
        # Application Services
        'jenkins': 8080,
        'gitlab': 80,
        'jira': 8080,
        'confluence': 8090,
        'wordpress': 80,
        'drupal': 80,
        'joomla': 80
    }
    return default_ports.get(service.lower(), 0)# data/service_signatures.py
"""
Comprehensive Service Signatures and Banners for NRVS
"""

# Extensive service banners for identification
SERVICE_SIGNATURES = {
    # === WINDOWS SERVICES ===
    'msrpc': [
        'MSRPC', 'Microsoft RPC', 'RPC', 'endpoint mapper'
    ],
    'netbios-ssn': [
        'NetBIOS', 'Session Service', 'SMB'
    ],
    'microsoft-ds': [
        'SMB', 'Server Service', 'Microsoft-DS', 'LANMAN', 'CIFS'
    ],
    'rdp': [
        'Microsoft Terminal Services', 'RDP', 'Remote Desktop'
    ],
    'wsman': [
        'WS-Management', 'WinRM', 'Windows Remote Management'
    ],
    
    # === VMWARE SERVICES ===
    'vmware-auth': [
        'VMware', 'VMware Authentication Daemon', 'VMware Server'
    ],
    'vmware-web': [
        'VMware Web', 'VMware HTTPS', 'VMware VirtualCenter'
    ],
    
    # === WEB SERVERS ===
    'http': [
        'HTTP', 'Server:', 'Content-Type:', 'Location:'
    ],
    'https': [
        'HTTPS', 'HTTP', 'Server:', 'Content-Type:'
    ],
    'apache': [
        'Apache', 'Apache/', 'httpd'
    ],
    'nginx': [
        'nginx', 'nginx/'
    ],
    'iis': [
        'IIS', 'Microsoft-IIS', 'Internet Information Services'
    ],
    'tomcat': [
        'Tomcat', 'Apache-Coyote', 'Jakarta'
    ],
    'nodejs': [
        'Node.js', 'Express'
    ],
    'lighttpd': [
        'lighttpd'
    ],
    'caddy': [
        'Caddy'
    ],
    
    # === MAIL SERVICES ===
    'smtp': [
        'SMTP', 'ESMTP', '220', '250', 'Sendmail', 'Postfix', 'Exim'
    ],
    'pop3': [
        'POP3', '+OK', 'POP3 server ready'
    ],
    'imap': [
        'IMAP', '* OK', 'IMAP4rev1'
    ],
    'exchange': [
        'Microsoft Exchange'
    ],
    
    # === FILE TRANSFER ===
    'ftp': [
        'FTP', '220', '331', 'vsFTPd', 'ProFTPD', 'FileZilla'
    ],
    'ssh': [
        'SSH', 'OpenSSH', 'Dropbear'
    ],
    'sftp': [
        'SFTP'
    ],
    'tftp': [
        'TFTP'
    ],
    
    # === DATABASE SERVICES ===
    'mysql': [
        'mysql', 'MariaDB', 'MySQL'
    ],
    'postgresql': [
        'PostgreSQL'
    ],
    'mongodb': [
        'MongoDB'
    ],
    'redis': [
        'Redis'
    ],
    'memcached': [
        'memcached'
    ],
    'oracle': [
        'Oracle', 'Oracle Database'
    ],
    'mssql': [
        'Microsoft SQL Server', 'SQL Server'
    ],
    'elasticsearch': [
        'Elasticsearch'
    ],
    
    # === DIRECTORY SERVICES ===
    'ldap': [
        'LDAP', 'OpenLDAP', '389'
    ],
    'ad': [
        'Active Directory', 'Domain Controller'
    ],
    'kerberos': [
        'Kerberos'
    ],
    
    # === NETWORK SERVICES ===
    'dns': [
        'DNS', 'BIND', 'dnsmasq'
    ],
    'dhcp': [
        'DHCP'
    ],
    'ntp': [
        'NTP'
    ],
    'snmp': [
        'SNMP'
    ],
    'syslog': [
        'syslog', 'RSYSLOG'
    ],
    'radius': [
        'RADIUS', 'FreeRADIUS'
    ],
    
    # === VIRTUALIZATION & CLOUD ===
    'docker': [
        'Docker', 'Docker Engine'
    ],
    'kubernetes': [
        'Kubernetes', 'kube'
    ],
    'openshift': [
        'OpenShift'
    ],
    'proxmox': [
        'Proxmox'
    ],
    'xen': [
        'Xen'
    ],
    
    # === MONITORING ===
    'prometheus': [
        'Prometheus'
    ],
    'grafana': [
        'Grafana'
    ],
    'zabbix': [
        'Zabbix'
    ],
    'nagios': [
        'Nagios'
    ],
    
    # === MESSAGING ===
    'rabbitmq': [
        'RabbitMQ'
    ],
    'kafka': [
        'Kafka'
    ],
    'activemq': [
        'ActiveMQ'
    ],
    
    # === APPLICATION SERVICES ===
    'jenkins': [
        'Jenkins'
    ],
    'gitlab': [
        'GitLab'
    ],
    'jira': [
        'Jira'
    ],
    'confluence': [
        'Confluence'
    ],
    'wordpress': [
        'WordPress'
    ],
    'drupal': [
        'Drupal'
    ],
    'joomla': [
        'Joomla'
    ]
}

# Comprehensive version patterns
VERSION_PATTERNS = {
    # Web Servers
    'apache': r'Apache/([\d\.]+)',
    'nginx': r'nginx/([\d\.]+)',
    'iis': r'Microsoft-IIS/([\d\.]+)',
    'tomcat': r'Tomcat/([\d\.]+)',
    'lighttpd': r'lighttpd/([\d\.]+)',
    
    # Mail Servers
    'postfix': r'Postfix ([\d\.]+)',
    'exim': r'Exim ([\d\.]+)',
    'sendmail': r'Sendmail ([\d\.]+)',
    'dovecot': r'Dovecot ([\d\.]+)',
    
    # Database Servers
    'mysql': r'([\d\.]+)-MySQL|MySQL ([\d\.]+)',
    'postgresql': r'PostgreSQL ([\d\.]+)',
    'mongodb': r'MongoDB ([\d\.]+)',
    'redis': r'Redis ([\d\.]+)',
    
    # SSH Servers
    'openssh': r'OpenSSH_([\d\.\w]+)',
    'dropbear': r'Dropbear_([\d\.]+)',
    
    # FTP Servers
    'vsftpd': r'vsFTPd ([\d\.]+)',
    'proftpd': r'ProFTPD ([\d\.]+)',
    
    # Virtualization
    'vmware': r'VMware[^\d]*([\d\.]+)',
    'docker': r'Docker[^\d]*([\d\.]+)',
    'kubernetes': r'Kubernetes[^\d]*([\d\.]+)',
    
    # Monitoring
    'prometheus': r'Prometheus/([\d\.]+)',
    'grafana': r'Grafana/([\d\.]+)',
    
    # Application Servers
    'jenkins': r'Jenkins ([\d\.]+)',
    'gitlab': r'GitLab ([\d\.]+)',
    
    # Generic patterns
    'generic': [
        r'v?(\d+\.\d+(?:\.\d+)*(?:-\w+)?)',
        r'version[\s:]*([^\s,\r\n]+)',
        r'([0-9]+\.[0-9]+\.[0-9]+)',
        r'(\d+\.\d+)',
        r'v([\d\.]+)'
    ]
}

def identify_service(banner: str) -> str:
    """Identify service from banner with priority matching"""
    if not banner:
        return 'unknown'
        
    banner_upper = banner.upper()
    
    # Priority matching for more specific services first
    priority_services = ['microsoft-ds', 'vmware-auth', 'apache', 'nginx', 'iis', 'mysql']
    
    for service in priority_services:
        if service in SERVICE_SIGNATURES:
            for signature in SERVICE_SIGNATURES[service]:
                if signature.upper() in banner_upper:
                    return service
    
    # General matching for other services
    for service, signatures in SERVICE_SIGNATURES.items():
        if service not in priority_services:  # Skip already checked services
            for signature in signatures:
                if signature.upper() in banner_upper:
                    return service
                    
    return 'unknown'

def extract_version(banner: str, service: str) -> str:
    """Extract version from banner for specific service"""
    import re
    
    # Try service-specific patterns first
    pattern = VERSION_PATTERNS.get(service.lower())
    if pattern and banner:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            # Return the first non-empty group
            for group in match.groups():
                if group:
                    return group
    
    # Try generic patterns as fallback
    for pattern in VERSION_PATTERNS.get('generic', []):
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            version = match.group(1)
            # Clean up the version string
            version = re.sub(r'^v', '', version)
            version = re.sub(r'[^\d\.\-]', '', version)
            return version
    
    return ''

def get_service_default_port(service: str) -> int:
    """Get default port for service - COMPREHENSIVE"""
    default_ports = {
        # Windows services
        'msrpc': 135,
        'netbios-ssn': 139,
        'microsoft-ds': 445,
        'rdp': 3389,
        'wsman': 5985,
        
        # VMware services
        'vmware-auth': 902,
        'vmware-web': 443,
        
        # Web services
        'http': 80,
        'https': 443,
        'apache': 80,
        'nginx': 80,
        'iis': 80,
        'tomcat': 8080,
        
        # Mail services
        'smtp': 25,
        'pop3': 110,
        'imap': 143,
        'exchange': 443,
        
        # File transfer
        'ftp': 21,
        'ssh': 22,
        'sftp': 22,
        'tftp': 69,
        
        # Database services
        'mysql': 3306,
        'postgresql': 5432,
        'mongodb': 27017,
        'redis': 6379,
        'memcached': 11211,
        'oracle': 1521,
        'mssql': 1433,
        'elasticsearch': 9200,
        
        # Directory services
        'ldap': 389,
        'ad': 389,
        'kerberos': 88,
        
        # Network services
        'dns': 53,
        'dhcp': 67,
        'ntp': 123,
        'snmp': 161,
        'syslog': 514,
        'radius': 1812,
        
        # Virtualization & Cloud
        'docker': 2375,
        'kubernetes': 6443,
        'openshift': 8443,
        'proxmox': 8006,
        
        # Monitoring
        'prometheus': 9090,
        'grafana': 3000,
        'zabbix': 10051,
        'nagios': 80,
        
        # Messaging
        'rabbitmq': 5672,
        'kafka': 9092,
        'activemq': 61616,
        
        # Application Services
        'jenkins': 8080,
        'gitlab': 80,
        'jira': 8080,
        'confluence': 8090,
        'wordpress': 80,
        'drupal': 80,
        'joomla': 80
    }
    return default_ports.get(service.lower(), 0)# data/service_signatures.py
"""
Comprehensive Service Signatures and Banners for NRVS
"""

# Extensive service banners for identification
SERVICE_SIGNATURES = {
    # === WINDOWS SERVICES ===
    'msrpc': [
        'MSRPC', 'Microsoft RPC', 'RPC', 'endpoint mapper'
    ],
    'netbios-ssn': [
        'NetBIOS', 'Session Service', 'SMB'
    ],
    'microsoft-ds': [
        'SMB', 'Server Service', 'Microsoft-DS', 'LANMAN', 'CIFS'
    ],
    'rdp': [
        'Microsoft Terminal Services', 'RDP', 'Remote Desktop'
    ],
    'wsman': [
        'WS-Management', 'WinRM', 'Windows Remote Management'
    ],
    
    # === VMWARE SERVICES ===
    'vmware-auth': [
        'VMware', 'VMware Authentication Daemon', 'VMware Server'
    ],
    'vmware-web': [
        'VMware Web', 'VMware HTTPS', 'VMware VirtualCenter'
    ],
    
    # === WEB SERVERS ===
    'http': [
        'HTTP', 'Server:', 'Content-Type:', 'Location:'
    ],
    'https': [
        'HTTPS', 'HTTP', 'Server:', 'Content-Type:'
    ],
    'apache': [
        'Apache', 'Apache/', 'httpd'
    ],
    'nginx': [
        'nginx', 'nginx/'
    ],
    'iis': [
        'IIS', 'Microsoft-IIS', 'Internet Information Services'
    ],
    'tomcat': [
        'Tomcat', 'Apache-Coyote', 'Jakarta'
    ],
    'nodejs': [
        'Node.js', 'Express'
    ],
    'lighttpd': [
        'lighttpd'
    ],
    'caddy': [
        'Caddy'
    ],
    
    # === MAIL SERVICES ===
    'smtp': [
        'SMTP', 'ESMTP', '220', '250', 'Sendmail', 'Postfix', 'Exim'
    ],
    'pop3': [
        'POP3', '+OK', 'POP3 server ready'
    ],
    'imap': [
        'IMAP', '* OK', 'IMAP4rev1'
    ],
    'exchange': [
        'Microsoft Exchange'
    ],
    
    # === FILE TRANSFER ===
    'ftp': [
        'FTP', '220', '331', 'vsFTPd', 'ProFTPD', 'FileZilla'
    ],
    'ssh': [
        'SSH', 'OpenSSH', 'Dropbear'
    ],
    'sftp': [
        'SFTP'
    ],
    'tftp': [
        'TFTP'
    ],
    
    # === DATABASE SERVICES ===
    'mysql': [
        'mysql', 'MariaDB', 'MySQL'
    ],
    'postgresql': [
        'PostgreSQL'
    ],
    'mongodb': [
        'MongoDB'
    ],
    'redis': [
        'Redis'
    ],
    'memcached': [
        'memcached'
    ],
    'oracle': [
        'Oracle', 'Oracle Database'
    ],
    'mssql': [
        'Microsoft SQL Server', 'SQL Server'
    ],
    'elasticsearch': [
        'Elasticsearch'
    ],
    
    # === DIRECTORY SERVICES ===
    'ldap': [
        'LDAP', 'OpenLDAP', '389'
    ],
    'ad': [
        'Active Directory', 'Domain Controller'
    ],
    'kerberos': [
        'Kerberos'
    ],
    
    # === NETWORK SERVICES ===
    'dns': [
        'DNS', 'BIND', 'dnsmasq'
    ],
    'dhcp': [
        'DHCP'
    ],
    'ntp': [
        'NTP'
    ],
    'snmp': [
        'SNMP'
    ],
    'syslog': [
        'syslog', 'RSYSLOG'
    ],
    'radius': [
        'RADIUS', 'FreeRADIUS'
    ],
    
    # === VIRTUALIZATION & CLOUD ===
    'docker': [
        'Docker', 'Docker Engine'
    ],
    'kubernetes': [
        'Kubernetes', 'kube'
    ],
    'openshift': [
        'OpenShift'
    ],
    'proxmox': [
        'Proxmox'
    ],
    'xen': [
        'Xen'
    ],
    
    # === MONITORING ===
    'prometheus': [
        'Prometheus'
    ],
    'grafana': [
        'Grafana'
    ],
    'zabbix': [
        'Zabbix'
    ],
    'nagios': [
        'Nagios'
    ],
    
    # === MESSAGING ===
    'rabbitmq': [
        'RabbitMQ'
    ],
    'kafka': [
        'Kafka'
    ],
    'activemq': [
        'ActiveMQ'
    ],
    
    # === APPLICATION SERVICES ===
    'jenkins': [
        'Jenkins'
    ],
    'gitlab': [
        'GitLab'
    ],
    'jira': [
        'Jira'
    ],
    'confluence': [
        'Confluence'
    ],
    'wordpress': [
        'WordPress'
    ],
    'drupal': [
        'Drupal'
    ],
    'joomla': [
        'Joomla'
    ]
}

# Comprehensive version patterns
VERSION_PATTERNS = {
    # Web Servers
    'apache': r'Apache/([\d\.]+)',
    'nginx': r'nginx/([\d\.]+)',
    'iis': r'Microsoft-IIS/([\d\.]+)',
    'tomcat': r'Tomcat/([\d\.]+)',
    'lighttpd': r'lighttpd/([\d\.]+)',
    
    # Mail Servers
    'postfix': r'Postfix ([\d\.]+)',
    'exim': r'Exim ([\d\.]+)',
    'sendmail': r'Sendmail ([\d\.]+)',
    'dovecot': r'Dovecot ([\d\.]+)',
    
    # Database Servers
    'mysql': r'([\d\.]+)-MySQL|MySQL ([\d\.]+)',
    'postgresql': r'PostgreSQL ([\d\.]+)',
    'mongodb': r'MongoDB ([\d\.]+)',
    'redis': r'Redis ([\d\.]+)',
    
    # SSH Servers
    'openssh': r'OpenSSH_([\d\.\w]+)',
    'dropbear': r'Dropbear_([\d\.]+)',
    
    # FTP Servers
    'vsftpd': r'vsFTPd ([\d\.]+)',
    'proftpd': r'ProFTPD ([\d\.]+)',
    
    # Virtualization
    'vmware': r'VMware[^\d]*([\d\.]+)',
    'docker': r'Docker[^\d]*([\d\.]+)',
    'kubernetes': r'Kubernetes[^\d]*([\d\.]+)',
    
    # Monitoring
    'prometheus': r'Prometheus/([\d\.]+)',
    'grafana': r'Grafana/([\d\.]+)',
    
    # Application Servers
    'jenkins': r'Jenkins ([\d\.]+)',
    'gitlab': r'GitLab ([\d\.]+)',
    
    # Generic patterns
    'generic': [
        r'v?(\d+\.\d+(?:\.\d+)*(?:-\w+)?)',
        r'version[\s:]*([^\s,\r\n]+)',
        r'([0-9]+\.[0-9]+\.[0-9]+)',
        r'(\d+\.\d+)',
        r'v([\d\.]+)'
    ]
}

def identify_service(banner: str) -> str:
    """Identify service from banner with priority matching"""
    if not banner:
        return 'unknown'
        
    banner_upper = banner.upper()
    
    # Priority matching for more specific services first
    priority_services = ['microsoft-ds', 'vmware-auth', 'apache', 'nginx', 'iis', 'mysql']
    
    for service in priority_services:
        if service in SERVICE_SIGNATURES:
            for signature in SERVICE_SIGNATURES[service]:
                if signature.upper() in banner_upper:
                    return service
    
    # General matching for other services
    for service, signatures in SERVICE_SIGNATURES.items():
        if service not in priority_services:  # Skip already checked services
            for signature in signatures:
                if signature.upper() in banner_upper:
                    return service
                    
    return 'unknown'

def extract_version(banner: str, service: str) -> str:
    """Extract version from banner for specific service"""
    import re
    
    # Try service-specific patterns first
    pattern = VERSION_PATTERNS.get(service.lower())
    if pattern and banner:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            # Return the first non-empty group
            for group in match.groups():
                if group:
                    return group
    
    # Try generic patterns as fallback
    for pattern in VERSION_PATTERNS.get('generic', []):
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            version = match.group(1)
            # Clean up the version string
            version = re.sub(r'^v', '', version)
            version = re.sub(r'[^\d\.\-]', '', version)
            return version
    
    return ''

def get_service_default_port(service: str) -> int:
    """Get default port for service - COMPREHENSIVE"""
    default_ports = {
        # Windows services
        'msrpc': 135,
        'netbios-ssn': 139,
        'microsoft-ds': 445,
        'rdp': 3389,
        'wsman': 5985,
        
        # VMware services
        'vmware-auth': 902,
        'vmware-web': 443,
        
        # Web services
        'http': 80,
        'https': 443,
        'apache': 80,
        'nginx': 80,
        'iis': 80,
        'tomcat': 8080,
        
        # Mail services
        'smtp': 25,
        'pop3': 110,
        'imap': 143,
        'exchange': 443,
        
        # File transfer
        'ftp': 21,
        'ssh': 22,
        'sftp': 22,
        'tftp': 69,
        
        # Database services
        'mysql': 3306,
        'postgresql': 5432,
        'mongodb': 27017,
        'redis': 6379,
        'memcached': 11211,
        'oracle': 1521,
        'mssql': 1433,
        'elasticsearch': 9200,
        
        # Directory services
        'ldap': 389,
        'ad': 389,
        'kerberos': 88,
        
        # Network services
        'dns': 53,
        'dhcp': 67,
        'ntp': 123,
        'snmp': 161,
        'syslog': 514,
        'radius': 1812,
        
        # Virtualization & Cloud
        'docker': 2375,
        'kubernetes': 6443,
        'openshift': 8443,
        'proxmox': 8006,
        
        # Monitoring
        'prometheus': 9090,
        'grafana': 3000,
        'zabbix': 10051,
        'nagios': 80,
        
        # Messaging
        'rabbitmq': 5672,
        'kafka': 9092,
        'activemq': 61616,
        
        # Application Services
        'jenkins': 8080,
        'gitlab': 80,
        'jira': 8080,
        'confluence': 8090,
        'wordpress': 80,
        'drupal': 80,
        'joomla': 80
    }
    return default_ports.get(service.lower(), 0)