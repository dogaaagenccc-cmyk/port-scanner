import nmap
from jinja2 import Template

def scan_ports(ip_range, port_range):
    nm = nmap.PortScanner()
    scan_results = []
    firewall_present = False  # Başlangıçta firewall varlığı yok olarak ayarlanır
    for ip in ip_range:
        print(f"Scanning ports for {ip}:")
        result = nm.scan(ip, ','.join(map(str, port_range)), arguments='-sV')  # Birden fazla port için tek bir tarama yapmak için
        if ip in result['scan']:  # Eğer IP adresi tarama sonucunda varsa
            open_ports = [port for port in result['scan'][ip]['tcp'] if result['scan'][ip]['tcp'][port]['state'] == 'open']
            if not open_ports:  # Eğer hiçbir açık port yoksa
                firewall_present = True
                print(f"All ports are closed or filtered (possibly due to a firewall)")
            else:
                for port in open_ports:
                    print(f"Port {port} is open")
                    scan_results.append({'ip': ip, 'port': port})
        else:
            print(f"No results found for {ip}")
        print("-" * 30)
    if firewall_present:
        print("Firewall detected.")
    else:
        print("No firewall detected.")
    return scan_results



def generate_ip_range(ip):
    ip_parts = ip.split('.')
    base_ip = '.'.join(ip_parts[:-1])
    ip_range = [base_ip + '.' + str(i) for i in range(1, 255)]
    return ip_range

def generate_html_report(scan_results):
    with open('report_template.html') as file:
        template = Template(file.read())
    html_output = template.render(scan_results=scan_results)
    with open('scan_report.html', 'w') as file:
        file.write(html_output)
    print("HTML report generated: scan_report.html")

if __name__ == "__main__":
    ip = input("Enter an IP address or network range (e.g., 192.168.1.1 or 192.168.1.0/24): ")
    port_start = int(input("Enter the start port: "))
    port_end = int(input("Enter the end port: "))
    
    ip_range = []
    if '/' in ip:  
        ip_range = generate_ip_range(ip)
    else:  
        ip_range.append(ip)

    port_range = range(port_start, port_end + 1)

    print("Scanning...")
    scan_results = scan_ports(ip_range, port_range)

    print("Generating HTML report...")
    generate_html_report(scan_results)
