#!/usr/bin/env python3
"""
NRVS - Network Reconnaissance & Vulnerability Scanner
Advanced network scanning and security assessment tool
"""

import argparse
import sys
import os
import signal
import time

# Add current directory to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import scanner
from core.scanner import NRVSScanner
from output.console import display_scan_results

# Global variable to track interruption
interrupted = False

def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully"""
    global interrupted
    if not interrupted:
        interrupted = True
        print("\n\n⚠️  Scan interrupted by user (Ctrl+C)")
        print("🛑 Stopping scan gracefully...")
        
        # Try to stop the scanner if it's running
        try:
            if 'scanner' in locals():
                scanner.stop_scan()
        except:
            pass
        
        sys.exit(1)

def print_banner():
    """Display NRVS banner"""
    banner = """
    ╔══════════════════════════════════════════╗
    ║                  NRVS                    ║
    ║   Network Reconnaissance & Vulnerability ║
    ║                 Scanner                  ║
    ║                  v1.0.0                  ║
    ╚══════════════════════════════════════════╝
    """
    print(banner)

def main():
    # Set up signal handler for Ctrl+C
    signal.signal(signal.SIGINT, signal_handler)
    
    parser = argparse.ArgumentParser(
        description='NRVS - Network Reconnaissance & Vulnerability Scanner',
        epilog="""
TARGET can be:
  IP address (192.168.1.1)
  Hostname (scanme.nmap.org)  
  Network range (192.168.1.0/24)
  IP range (192.168.1.1-100)
  'local' for local network scan
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    # Required target argument
    parser.add_argument('target', nargs='?', help='Target to scan')
    
    # Scan type options
    scan_group = parser.add_argument_group('Scan Types')
    scan_group.add_argument('--discover', action='store_true', 
                           help='Discover devices on network')
    scan_group.add_argument('-sS', '--syn-scan', action='store_true', 
                           help='TCP SYN stealth scan')
    scan_group.add_argument('-sT', '--tcp-scan', action='store_true', 
                           help='TCP connect scan')
    scan_group.add_argument('-sU', '--udp-scan', action='store_true', 
                           help='UDP scan')
    scan_group.add_argument('--vuln-scan', action='store_true',
                           help='Vulnerability assessment')
    
    # Advanced scan types
    scan_group.add_argument('--ping-sweep', action='store_true',
                           help='Ping sweep discovery')
    scan_group.add_argument('--arp-scan', action='store_true',
                           help='ARP scan discovery')
    scan_group.add_argument('--fin-scan', action='store_true', 
                           help='FIN stealth scan')
    scan_group.add_argument('--null-scan', action='store_true', 
                           help='NULL scan')
    scan_group.add_argument('--xmas-scan', action='store_true', 
                           help='XMAS scan')
    scan_group.add_argument('--ack-scan', action='store_true', 
                           help='ACK scan (firewall detection)')
    
    # Port and service options
    port_group = parser.add_argument_group('Port Scanning')
    port_group.add_argument('-p', '--ports', default='1-1000',
                           help='Ports to scan (e.g., 80,443 or 1-1000)')
    port_group.add_argument('--top-ports', type=int,
                           help='Scan top N most common ports')
    
    # Advanced options
    advanced_group = parser.add_argument_group('Advanced Scanning')
    advanced_group.add_argument('-sV', '--version-scan', action='store_true',
                               help='Detect service versions')
    advanced_group.add_argument('-O', '--os-scan', action='store_true',
                               help='Detect operating systems')
    advanced_group.add_argument('-A', '--aggressive', action='store_true',
                               help='Aggressive scan (OS + Version + Script)')
    
    # Performance options
    perf_group = parser.add_argument_group('Performance')
    perf_group.add_argument('-T', '--timing', type=int, choices=range(0, 6), default=3,
                           help='Timing template (0=slow, 5=fast)')
    perf_group.add_argument('--threads', type=int, default=50,
                           help='Number of threads (default: 50)')
    
    # Output options
    output_group = parser.add_argument_group('Output')
    output_group.add_argument('-v', '--verbose', action='count', default=0,
                             help='Verbose output (-v, -vv, -vvv)')
    output_group.add_argument('--output', choices=['console', 'json', 'csv', 'html'], 
                             default='console', help='Output format')
    output_group.add_argument('--output-file', help='Output file name')
    
    # Information
    parser.add_argument('--version', action='store_true', help='Show version')
    
    args = parser.parse_args()
    
    # Handle version flag
    if args.version:
        print("NRVS v1.0.0 - Network Reconnaissance & Vulnerability Scanner")
        return
    
    # Check if target is provided
    if not args.target:
        parser.print_help()
        print("\n[!] Error: Target is required")
        sys.exit(1)
    
    # Display banner
    print_banner()
    
    try:
        # Create scanner instance
        scanner = NRVSScanner()
        
        # Configure scanner
        scanner.target = args.target
        scanner.ports = args.ports
        scanner.timing = args.timing
        scanner.threads = args.threads
        scanner.verbose = args.verbose
        
        # Determine scan type - NO EXTRA SPACES!
        scan_type_set = False
        
        if args.ack_scan:
            scanner.scan_type = 'ack'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        elif args.fin_scan:
            scanner.scan_type = 'fin'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        elif args.null_scan:
            scanner.scan_type = 'null'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        elif args.xmas_scan:
            scanner.scan_type = 'xmas'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        elif args.ping_sweep:
            scanner.scan_type = 'ping'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        elif args.arp_scan:
            scanner.scan_type = 'arp'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        elif args.syn_scan:
            scanner.scan_type = 'syn'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        elif args.udp_scan:
            scanner.scan_type = 'udp'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        elif args.vuln_scan:
            scanner.scan_type = 'vulnerability'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        elif args.discover:
            scanner.scan_type = 'discover'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        elif args.tcp_scan:
            scanner.scan_type = 'tcp'
            scan_type_set = True
            print(f"[*] MAIN: Setting scan_type to '{scanner.scan_type}'")
        else:
            # Default scan type
            scanner.scan_type = 'tcp'
            print(f"[*] MAIN: Using default scan_type '{scanner.scan_type}'")
        
        # Set advanced options
        scanner.top_ports = args.top_ports
        scanner.service_detection = args.version_scan or args.aggressive
        scanner.os_detection = args.os_scan or args.aggressive
        
        # Debug output
        if args.verbose > 0:
            print(f"[*] MAIN: Final scan_type = '{scanner.scan_type}'")
            print(f"[*] MAIN: Service detection = {scanner.service_detection}")
            print(f"[*] MAIN: OS detection = {scanner.os_detection}")
            print(f"[*] MAIN: Top ports = {scanner.top_ports}")
        
        # Run the scan
        print(f"[*] Starting {scanner.scan_type} scan on {args.target}")
        
        # Show root requirement warning for stealth scans
        stealth_scans = ['syn', 'fin', 'null', 'xmas', 'ack']
        if scanner.scan_type in stealth_scans and os.geteuid() != 0:
            print("⚠️  WARNING: Stealth scans require root privileges. Use 'sudo' for full functionality.")
        
        results = scanner.run_scan()
        
        # Display results
        display_scan_results(results, output_format=args.output, output_file=args.output_file)
        
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        if args.verbose > 0:
            import traceback
            traceback.print_exc()
        sys.exit(1)

if __name__ == '__main__':
    main()