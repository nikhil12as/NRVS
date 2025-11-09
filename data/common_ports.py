# data/common_ports.py
"""
Common port lists for NRVS
"""

# Top 100 TCP ports (most common services)
TOP_100_TCP_PORTS = [
    21,    # FTP
    22,    # SSH
    23,    # Telnet
    25,    # SMTP
    53,    # DNS
    80,    # HTTP
    110,   # POP3
    111,   # RPC
    135,   # MSRPC
    139,   # NetBIOS
    143,   # IMAP
    443,   # HTTPS
    445,   # SMB
    993,   # IMAPS
    995,   # POP3S
    1723,  # PPTP
    3306,  # MySQL
    3389,  # RDP
    5432,  # PostgreSQL
    5900,  # VNC
    6379,  # Redis
    27017, # MongoDB
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389,
    5432, 5900, 6379, 27017, 8080, 8443, 9000,
    10000, 11211, 27018, 50000, 50030, 50070
]

# Top 50 UDP ports
TOP_50_UDP_PORTS = [
    53,    # DNS
    67,    # DHCP
    68,    # DHCP
    69,    # TFTP
    123,   # NTP
    161,   # SNMP
    162,   # SNMP
    500,   # IPSec
    514,   # Syslog
    520,   # RIP
    1900,  # UPnP
    4500,  # IPSec
    5353,  # mDNS
    53, 67, 68, 69, 123, 161, 162, 500, 514, 520,
    1900, 4500, 5353, 137, 138, 631, 1434, 1812,
    1813, 2427, 5060, 6771, 6772, 10000, 17185
]

# Web application ports
WEB_PORTS = [80, 443, 8080, 8443, 8000, 3000, 5000, 9000]

# Database ports
DATABASE_PORTS = [1433, 1521, 3306, 5432, 27017, 6379, 9200, 9300]

# Remote access ports
REMOTE_ACCESS_PORTS = [22, 23, 3389, 5900, 5800, 5631, 5632]

def get_top_ports(count: int = 100, protocol: str = 'tcp') -> list:
    """Get top N most common ports"""
    if protocol.lower() == 'tcp':
        if count <= 100:
            return TOP_100_TCP_PORTS[:count]
        else:
            # Generate additional common TCP ports
            base_ports = set(TOP_100_TCP_PORTS)
            additional_ports = [p for p in range(1, 1001) if p not in base_ports]
            return list(base_ports) + additional_ports[:count - 100]
    elif protocol.lower() == 'udp':
        return TOP_50_UDP_PORTS[:min(count, 50)]
    else:
        return []

def get_ports_by_category(category: str) -> list:
    """Get ports by category"""
    categories = {
        'web': WEB_PORTS,
        'database': DATABASE_PORTS,
        'remote': REMOTE_ACCESS_PORTS,
        'all': list(set(TOP_100_TCP_PORTS + TOP_50_UDP_PORTS))
    }
    return categories.get(category.lower(), [])