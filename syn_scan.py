import sys
from scapy.all import IP, TCP, sr1, conf

# Suppress Scapy verbosity
conf.verb = 0

def syn_scan(target_ip, port):
    print(f"[*] Scanning {target_ip}:{port} with TCP SYN packet...")
    
    # 1. Craft the SYN packet
    # IP Layer: Dest = target
    # TCP Layer: Flags = "S" (SYN), Sport = random
    ip_layer = IP(dst=target_ip)
    tcp_layer = TCP(sport=12345, dport=port, flags="S")
    packet = ip_layer / tcp_layer
    
    # 2. Send and Wait for Response (sr1 = send/receive 1)
    response = sr1(packet, timeout=2)
    
    if not response:
        print(f"[-] {port}: Filtered/Silently Dropped (No response)")
        return

    # 3. Analyze Response Flags
    if response.haslayer(TCP):
        flags = response.getlayer(TCP).flags
        
        # 0x12 is SYN+ACK (SYN=0x02, ACK=0x10)
        if flags == 0x12:
            print(f"[+] {port}: OPEN (Received SYN-ACK)")
            
            # Polite scanner: Send RST to close the half-open connection
            rst_pkt = IP(dst=target_ip) / TCP(sport=12345, dport=port, flags="R")
            sr1(rst_pkt, timeout=1)
            print("[*] Sent RST to close connection.")
            
        # 0x14 is RST+ACK (RST=0x04, ACK=0x10)
        elif flags == 0x14:
            print(f"[-] {port}: CLOSED (Received RST-ACK)")
        else:
            print(f"[?] {port}: Unknown flags: {flags}")
    else:
        print(f"[?] Received non-TCP response.")

if __name__ == "__main__":
    target = "127.0.0.1"
    # Default to port 80 or take from args
    target_port = 80
    
    if len(sys.argv) > 1:
        target_port = int(sys.argv[1])
        
    syn_scan(target, target_port)
