"""
sniffer.py
----------
Packet capture module using Scapy.
Can be imported by main.py (via start_sniffing and _parse_packet) or run
directly as a standalone packet sniffer.
"""

from datetime import datetime
import time
from scapy.all import ICMP, IP, TCP, UDP, sniff


def _parse_packet(packet):
    """Extract normalized IPv4 packet fields for the NIDS detector."""
    if not packet.haslayer(IP):
        return None

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    src_port = None
    dst_port = None
    flags = ""

    if packet.haslayer(TCP):
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        flags = str(packet[TCP].flags)
    elif packet.haslayer(UDP):
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
    else:
        protocol = "OTHER"

    return {
        "timestamp": time.time(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "flags": flags,
        "size": len(packet),
    }


def start_sniffing(on_packet, iface=None, count: int = 0):
    """Capture live packets and forward parsed IPv4 packets to on_packet."""
    def _handle(pkt):
        parsed = _parse_packet(pkt)
        if parsed is not None:
            on_packet(parsed)

    sniff(prn=_handle, store=False, iface=iface, count=count)


def _run_standalone():
    """Original standalone packet sniffer CLI."""
    packet_count = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
    num_packets = int(input("How many packets do you want to capture? "))

    print("\nStarting packet sniffer... Press Ctrl+C to stop early.\n")
    print("-" * 60)

    with open("packet_log.txt", "a", encoding="utf-8") as log_file:
        def packet_callback(packet):
            parsed = _parse_packet(packet)
            if not parsed:
                return

            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            proto = parsed["protocol"]
            src_ip = parsed["src_ip"]
            dst_ip = parsed["dst_ip"]
            size = parsed["size"]

            if proto in ("TCP", "UDP"):
                line = f"[{timestamp}] [{proto}] {src_ip}:{parsed['src_port']} --> {dst_ip}:{parsed['dst_port']} | Size: {size} bytes"
            else:
                line = f"[{timestamp}] [{proto}] {src_ip} --> {dst_ip} | Size: {size} bytes"

            packet_count[proto] += 1
            print(line)
            log_file.write(line + "\n")

        sniff(prn=packet_callback, store=False, count=num_packets)

    print("\n" + "-" * 60)
    print("Capture Summary:")
    print(f"Total packets captured: {sum(packet_count.values())}")
    for proto, count in packet_count.items():
        print(f"  {proto}: {count}")
    print("\nFull log saved to packet_log.txt")


if __name__ == "__main__":
    _run_standalone()
