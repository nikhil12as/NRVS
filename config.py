# config.py
"""
NRVS Configuration
"""

import os
from typing import Dict, Any

# Default configuration
DEFAULT_CONFIG: Dict[str, Any] = {
    'scan': {
        'default_timeout': 2,
        'max_threads': 100,
        'max_ports_per_scan': 1000,
        'retries': 2,
    },
    'discovery': {
        'ping_timeout': 1,
        'arp_timeout': 2,
        'syn_timeout': 3,
    },
    'ports': {
        'top_tcp_ports': [21, 22, 23, 25, 53, 80, 110, 443, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 27017],
        'top_udp_ports': [53, 67, 68, 69, 123, 161, 162, 514, 520, 1900, 4500, 5353],
    },
    'output': {
        'default_format': 'console',
        'color_output': True,
        'show_banner': True,
    },
    'logging': {
        'level': 'INFO',
        'file': 'nrvs.log',
    }
}

def get_config() -> Dict[str, Any]:
    """Get configuration (can be extended to load from file)"""
    return DEFAULT_CONFIG.copy()