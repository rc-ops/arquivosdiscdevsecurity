import sys 
import socket


ports = [7, 19, 20, 21, 22, 23, 25, 42, 43, 49, 53, 67, 68, 69, 70, 79, 80, 88, 102, 110, 113, 119, 123, 135, 137, 138, 139, 143, 161, 162, 177, 179, 194, 201, 264, 318, 381, 383, 389, 411, 412, 427, 443, 445, 464, 465, 497, 500, 512, 513, 514, 515, 520, 521, 540, 548, 554, 546, 547, 560, 563, 587, 591, 593, 596, 631, 636, 639, 646, 691, 860, 873, 902, 989, 990, 993, 995]
# ports = [80, 443]

ip = ''
port = ''

ip = sys.argv[1]


def show_results(port, res):
    # print("Dentro de show_results, valor de res:", res)
    if res == 0:
        print(f"Porta {port} [ABERTA]")
    else:
        print(f"Porta {port} fechada")

def scan(ip, port=0):
    print("==== ESCANEANDO ====")
    print(f"== Alvo: {ip} ==")
    
    if port != 0:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            result = s.connect_ex((ip, port))
            show_results(port, result)
    else:
        for port in ports:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1)
                result = s.connect_ex((ip, port))
                show_results(port, result)
            

if len(sys.argv) == 2:
    scan(ip)
elif len(sys.argv) == 3:
    port = int(sys.argv[2])
    scan(ip, port)
else:
    print("Quantidade de argumentos desocnhecida")
