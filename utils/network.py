# utils/network.py
"""
Network utilities for NRVS
"""

import socket
import netifaces
import ipaddress
from typing import List, Dict, Optional

def get_local_ip() -> str:
    """Get local IP address"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except:
        return "127.0.0.1"

def get_network_interfaces() -> List[Dict]:
    """Get list of network interfaces"""
    interfaces = []
    try:
        for interface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(interface)
            if netifaces.AF_INET in addrs:
                ip_info = addrs[netifaces.AF_INET][0]
                interfaces.append({
                    'name': interface,
                    'ip': ip_info.get('addr'),
                    'netmask': ip_info.get('netmask'),
                    'broadcast': ip_info.get('broadcast')
                })
    except:
        pass
    return interfaces

def is_port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    """Check if a port is open"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            return result == 0
    except:
        return False

def resolve_hostname(hostname: str) -> Optional[str]:
    """Resolve hostname to IP address"""
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None

def get_hostname(ip: str) -> Optional[str]:
    """Get hostname from IP address"""
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return None

def calculate_subnet(ip: str, prefix_len: int = 24) -> str:
    """Calculate subnet for an IP address"""
    try:
        network = ipaddress.ip_network(f"{ip}/{prefix_len}", strict=False)
        return str(network)
    except:
        return f"{'.'.join(ip.split('.')[:3])}.0/{prefix_len}"