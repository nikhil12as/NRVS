# utils/validator.py
"""
Input validation utilities for NRVS
"""

import ipaddress
import socket
import re
from typing import Union

def validate_ip_address(ip: str) -> bool:
    """Validate IP address"""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def validate_network_range(network: str) -> bool:
    """Validate network range (CIDR notation)"""
    try:
        ipaddress.ip_network(network, strict=False)
        return True
    except ValueError:
        return False

def validate_port(port: Union[int, str]) -> bool:
    """Validate port number"""
    try:
        port_num = int(port)
        return 1 <= port_num <= 65535
    except (ValueError, TypeError):
        return False

def validate_port_range(port_range: str) -> bool:
    """Validate port range specification"""
    if not port_range:
        return False
    
    parts = port_range.split(',')
    for part in parts:
        part = part.strip()
        if '-' in part:
            range_parts = part.split('-')
            if len(range_parts) != 2:
                return False
            start, end = range_parts
            if not validate_port(start) or not validate_port(end):
                return False
            if int(start) > int(end):
                return False
        else:
            if not validate_port(part):
                return False
    return True

def validate_hostname(hostname: str) -> bool:
    """Validate hostname"""
    if len(hostname) > 255:
        return False
    if hostname[-1] == ".":
        hostname = hostname[:-1]
    allowed = re.compile("(?!-)[A-Z\\d-]{1,63}(?<!-)$", re.IGNORECASE)
    return all(allowed.match(x) for x in hostname.split("."))

def validate_scan_timing(timing: int) -> bool:
    """Validate scan timing value"""
    return 0 <= timing <= 5