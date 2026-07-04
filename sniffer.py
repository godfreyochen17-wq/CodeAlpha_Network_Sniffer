from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

# Counters to track protocol totals
packet_count = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
log_file = open("packet_log.txt", "a")

def packet_callback(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if packet.haslayer(TCP):
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            line = f"[{timestamp}] [TCP] {src_ip}:{src_port} --> {dst_ip}:{dst_port} | Size: {len(packet)} bytes"

        elif packet.haslayer(UDP):
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            line = f"[{timestamp}] [UDP] {src_ip}:{src_port} --> {dst_ip}:{dst_port} | Size: {len(packet)} bytes"

        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            line = f"[{timestamp}] [ICMP] {src_ip} --> {dst_ip} | Size: {len(packet)} bytes"

        else:
            protocol = "OTHER"
            line = f"[{timestamp}] [OTHER] {src_ip} --> {dst_ip} | Size: {len(packet)} bytes"

        packet_count[protocol] += 1
        print(line)
        log_file.write(line + "\n")

# Ask user how many packets to capture
num_packets = int(input("How many packets do you want to capture? "))

print("\nStarting packet sniffer... Press Ctrl+C to stop early.\n")
print("-" * 60)

sniff(prn=packet_callback, count=num_packets)

# Print summary
print("\n" + "-" * 60)
print("Capture Summary:")
print(f"Total packets captured: {sum(packet_count.values())}")
for proto, count in packet_count.items():
    print(f"  {proto}: {count}")

log_file.close()
print("\nFull log saved to packet_log.txt")