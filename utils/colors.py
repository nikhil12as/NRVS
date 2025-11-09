# utils/colors.py
"""
Color output utilities for NRVS
"""

import sys

# ANSI color codes
class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'

def colorize(text: str, color: str) -> str:
    """Colorize text if output is a terminal"""
    if sys.stdout.isatty():
        return f"{color}{text}{Colors.END}"
    return text

def print_success(message: str):
    """Print success message in green"""
    print(f"{colorize('✅', Colors.GREEN)} {message}")

def print_error(message: str):
    """Print error message in red"""
    print(f"{colorize('❌', Colors.RED)} {message}")

def print_warning(message: str):
    """Print warning message in yellow"""
    print(f"{colorize('⚠️', Colors.YELLOW)} {message}")

def print_info(message: str):
    """Print info message in blue"""
    print(f"{colorize('ℹ️', Colors.BLUE)} {message}")

def print_scanning(message: str):
    """Print scanning message in cyan"""
    print(f"{colorize('🔍', Colors.CYAN)} {message}")