# core/utils.py
"""
Utility functions for NRVS
"""

import ipaddress
import socket
import re
from typing import List, Union, Optional, Dict, Any

def validate_target(target: str) -> bool:
    """Validate target specification"""
    # Special cases
    if target in ['localhost', 'local', '127.0.0.1']:
        return True
        
    try:
        if '/' in target:
            ipaddress.ip_network(target, strict=False)
            return True
        elif '-' in target:
            parts = target.split('-')
            if len(parts) == 2:
                start_ip = ipaddress.ip_address(parts[0].strip())
                end_ip = ipaddress.ip_address(parts[1].strip())
                return start_ip <= end_ip
        else:
            ipaddress.ip_address(target)
            return True
    except:
        # Might be a hostname
        try:
            socket.gethostbyname(target)
            return True
        except:
            return False
            
    return False

def parse_port_range(port_spec: str) -> List[int]:
    """
    Parse port range specification
    Examples: '80', '1-100', '80,443,22', '1-100,443,8080'
    """
    if not port_spec:
        return []
        
    ports = set()
    parts = port_spec.split(',')
    
    for part in parts:
        part = part.strip()
        if '-' in part:
            try:
                start, end = part.split('-')
                start_port = int(start)
                end_port = int(end)
                if 1 <= start_port <= 65535 and 1 <= end_port <= 65535 and start_port <= end_port:
                    # Limit to 2000 ports for performance
                    end_port = min(end_port, start_port + 2000)
                    ports.update(range(start_port, end_port + 1))
            except ValueError:
                continue
        else:
            try:
                port = int(part)
                if 1 <= port <= 65535:
                    ports.add(port)
            except ValueError:
                continue
                
    return sorted(list(ports))

def get_network_range(ip: str) -> Optional[str]:
    """Get network range for an IP address"""
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.version == 4:
            network = ipaddress.ip_network(f"{ip}/24", strict=False)
            return str(network)
        else:
            network = ipaddress.ip_network(f"{ip}/64", strict=False)
            return str(network)
    except:
        return None

def resolve_hostname(hostname: str) -> str:
    """Resolve hostname to IP address"""
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return hostname

def is_private_ip(ip: str) -> bool:
    """Check if IP is in private range"""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private
    except:
        return False

def calculate_network_stats(network_range: str) -> Dict[str, Any]:
    """Calculate network statistics"""
    try:
        network = ipaddress.ip_network(network_range, strict=False)
        return {
            'network': str(network.network_address),
            'netmask': str(network.netmask),
            'broadcast': str(network.broadcast_address) if network.version == 4 else None,
            'total_hosts': network.num_addresses - 2,  # Exclude network and broadcast
            'first_host': str(list(network.hosts())[0]) if network.num_addresses > 2 else None,
            'last_host': str(list(network.hosts())[-1]) if network.num_addresses > 2 else None
        }
    except:
        return {}