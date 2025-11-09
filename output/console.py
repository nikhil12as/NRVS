# output/console.py
"""
Console output formatter for NRVS
"""

from tabulate import tabulate
from typing import Dict, Any, Optional
import sys

def display_scan_results(results: Dict[str, Any], output_format: str = 'console', 
                        output_file: Optional[str] = None):
    """Display scan results in specified format"""
    
    if output_format == 'console':
        _display_console(results)
    elif output_format == 'json':
        _display_json(results, output_file)
    elif output_format == 'csv':
        _display_csv(results, output_file)
    elif output_format == 'html':
        _display_html(results, output_file)

def _display_console(results: Dict[str, Any]):
    """Display results in console format"""
    
    scan_info = results.get('scan_info', {})
    
    print(f"\n{'='*60}")
    print("NRVS SCAN RESULTS")
    print(f"{'='*60}")
    print(f"Target: {scan_info.get('target', 'Unknown')}")
    print(f"Scan Type: {scan_info.get('scan_type', 'Unknown')}")
    print(f"Duration: {scan_info.get('duration', 0):.2f} seconds")
    print(f"Command: {scan_info.get('command_line', 'Unknown')}")
    
    # Display hosts
    hosts = results.get('hosts', [])
    if hosts:
        print(f"\n{'='*60}")
        print(f"DISCOVERED HOSTS ({len(hosts)} found)")
        print(f"{'='*60}")
        
        table_data = []
        for host in hosts:
            ip = host.get('ip', 'Unknown')
            hostname = host.get('hostname', 'N/A')
            status = host.get('status', 'unknown')
            mac = host.get('mac', 'N/A')
            
            # Count open ports
            open_ports = len(host.get('ports', []))
            port_info = f"{open_ports} open" if open_ports > 0 else "None"
            
            table_data.append([ip, hostname, mac, status, port_info])
            
        headers = ["IP Address", "Hostname", "MAC", "Status", "Open Ports"]
        print(tabulate(table_data, headers=headers, tablefmt="grid"))
        
        # Display detailed port information
        for host in hosts:
            ports = host.get('ports', [])
            if ports:
                print(f"\n📡 Open ports on {host['ip']} ({host.get('hostname', '')}):")
                port_table = []
                for port in ports:
                    port_table.append([port['port'], port['protocol'], port['state']])
                print(tabulate(port_table, headers=["Port", "Protocol", "State"], tablefmt="simple"))
            
            # Display services
            services = host.get('services', {})
            if services:
                print(f"\n🛠️  Services on {host['ip']}:")
                service_table = []
                for port, service in services.items():
                    service_table.append([
                        port, 
                        service.get('service', 'unknown'),
                        service.get('version', ''),
                        service.get('ssl', False)
                    ])
                print(tabulate(service_table, headers=["Port", "Service", "Version", "SSL"], tablefmt="simple"))
            
            # Display vulnerabilities
            vulnerabilities = host.get('vulnerabilities', [])
            if vulnerabilities:
                print(f"\n⚠️  Vulnerabilities on {host['ip']}:")
                vuln_table = []
                for vuln in vulnerabilities:
                    vuln_table.append([
                        vuln.get('port', ''),
                        vuln.get('severity', '').upper(),
                        vuln.get('description', ''),
                        vuln.get('recommendation', '')[:50] + '...' if len(vuln.get('recommendation', '')) > 50 else vuln.get('recommendation', '')
                    ])
                print(tabulate(vuln_table, headers=["Port", "Severity", "Description", "Recommendation"], tablefmt="simple"))
    
    else:
        print("\n❌ No hosts found or scan completed with no results.")
    
    print(f"\n{'='*60}")
    print("SCAN COMPLETE")
    print(f"{'='*60}")

def _display_json(results: Dict[str, Any], output_file: Optional[str] = None):
    """Display results in JSON format"""
    import json
    
    # Clean up the results for JSON serialization
    def clean_for_json(obj):
        if isinstance(obj, dict):
            return {k: clean_for_json(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [clean_for_json(item) for item in obj]
        elif isinstance(obj, (int, float, str, bool, type(None))):
            return obj
        else:
            return str(obj)
    
    cleaned_results = clean_for_json(results)
    output = json.dumps(cleaned_results, indent=2)
    
    if output_file:
        with open(output_file, 'w') as f:
            f.write(output)
        print(f"[+] JSON results saved to: {output_file}")
    else:
        print(output)

def _display_csv(results: Dict[str, Any], output_file: Optional[str] = None):
    """Display results in CSV format"""
    import csv
    
    hosts = results.get('hosts', [])
    
    if output_file:
        with open(output_file, 'w', newline='') as f:
            writer = csv.writer(f)
            
            # Write header
            writer.writerow(['IP', 'Hostname', 'MAC', 'Status', 'Open Ports', 'Services', 'Vulnerabilities'])
            
            # Write host data
            for host in hosts:
                ip = host.get('ip', '')
                hostname = host.get('hostname', '')
                mac = host.get('mac', '')
                status = host.get('status', '')
                
                # Format ports
                ports = host.get('ports', [])
                port_list = ', '.join([f"{p['port']}/{p['protocol']}" for p in ports])
                
                # Format services
                services = host.get('services', {})
                service_list = ', '.join([f"{port}:{svc.get('service', '')}" for port, svc in services.items()])
                
                # Format vulnerabilities
                vulnerabilities = host.get('vulnerabilities', [])
                vuln_list = ', '.join([f"{v.get('port', '')}:{v.get('description', '')[:30]}" for v in vulnerabilities])
                
                writer.writerow([ip, hostname, mac, status, port_list, service_list, vuln_list])
        
        print(f"[+] CSV results saved to: {output_file}")
    else:
        print("CSV output requires --output-file parameter")

def _display_html(results: Dict[str, Any], output_file: Optional[str] = None):
    """Display results in HTML format"""
    if not output_file:
        print("HTML output requires --output-file parameter")
        return
        
    try:
        from jinja2 import Template
    except ImportError:
        print("Jinja2 is required for HTML output. Install with: pip install Jinja2")
        return
    
    html_template = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>NRVS Scan Report</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 20px; }
            .header { background: #2c3e50; color: white; padding: 20px; border-radius: 5px; }
            .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
            table { width: 100%; border-collapse: collapse; margin: 10px 0; }
            th, td { padding: 8px; text-align: left; border-bottom: 1px solid #ddd; }
            th { background-color: #f2f2f2; }
            .high { color: red; font-weight: bold; }
            .medium { color: orange; }
            .low { color: green; }
        </style>
    </head>
    <body>
        <div class="header">
            <h1>NRVS Scan Report</h1>
            <p>Generated on: {{ scan_info.start_time|default('Unknown') }}</p>
        </div>
        
        <div class="section">
            <h2>Scan Information</h2>
            <p><strong>Target:</strong> {{ scan_info.target|default('Unknown') }}</p>
            <p><strong>Scan Type:</strong> {{ scan_info.scan_type|default('Unknown') }}</p>
            <p><strong>Duration:</strong> {{ "%.2f"|format(scan_info.duration|default(0)) }} seconds</p>
        </div>
        
        {% if hosts %}
        <div class="section">
            <h2>Discovered Hosts ({{ hosts|length }})</h2>
            <table>
                <tr>
                    <th>IP Address</th>
                    <th>Hostname</th>
                    <th>MAC Address</th>
                    <th>Status</th>
                    <th>Open Ports</th>
                </tr>
                {% for host in hosts %}
                <tr>
                    <td>{{ host.ip }}</td>
                    <td>{{ host.hostname|default('N/A') }}</td>
                    <td>{{ host.mac|default('N/A') }}</td>
                    <td>{{ host.status }}</td>
                    <td>{{ host.ports|length if host.ports else 0 }}</td>
                </tr>
                {% endfor %}
            </table>
        </div>
        {% endif %}
        
        {% for host in hosts %}
        {% if host.ports %}
        <div class="section">
            <h3>Open Ports on {{ host.ip }}</h3>
            <table>
                <tr>
                    <th>Port</th>
                    <th>Protocol</th>
                    <th>State</th>
                </tr>
                {% for port in host.ports %}
                <tr>
                    <td>{{ port.port }}</td>
                    <td>{{ port.protocol }}</td>
                    <td>{{ port.state }}</td>
                </tr>
                {% endfor %}
            </table>
        </div>
        {% endif %}
        
        {% if host.vulnerabilities %}
        <div class="section">
            <h3>Vulnerabilities on {{ host.ip }}</h3>
            <table>
                <tr>
                    <th>Port</th>
                    <th>Severity</th>
                    <th>Description</th>
                    <th>Recommendation</th>
                </tr>
                {% for vuln in host.vulnerabilities %}
                <tr>
                    <td>{{ vuln.port }}</td>
                    <td class="{{ vuln.severity }}">{{ vuln.severity|upper }}</td>
                    <td>{{ vuln.description }}</td>
                    <td>{{ vuln.recommendation }}</td>
                </tr>
                {% endfor %}
            </table>
        </div>
        {% endif %}
        {% endfor %}
    </body>
    </html>
    """
    
    try:
        template = Template(html_template)
        html_output = template.render(**results)
        
        with open(output_file, 'w') as f:
            f.write(html_output)
        
        print(f"[+] HTML report saved to: {output_file}")
    except Exception as e:
        print(f"[-] Error generating HTML report: {e}")