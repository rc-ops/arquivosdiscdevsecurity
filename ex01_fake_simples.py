ports = [21, 22, 80, 443]
ips = ["192.168.0.10", "192.168.0.11", "192.168.0.18"] 

def scan_port(ip, port):
    print(f"Testando o IP {ip} e a porta {port}")

for ip in ips:
    for port in ports:
        scan_port(ip, port)
