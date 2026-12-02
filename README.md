# CodeAlpha Network Sniffer

A basic network packet sniffer built in Python using the Scapy library. This tool captures live network traffic and displays key details about each packet, including source/destination IP, port, protocol, and packet size.

## Features

- Captures live network packets in real time
- Identifies protocol type (TCP, UDP, ICMP, or Other)
- Displays source and destination IP addresses and ports
- Shows packet size in bytes
- Timestamps every captured packet
- Logs all captured packets to `packet_log.txt`
- Displays a summary of total packets captured, broken down by protocol
- User can specify how many packets to capture

## Tech Stack

- **Python 3**
- **Scapy** — for packet capture and analysis
- **Npcap** — packet capture driver (required on Windows)

## How It Works

1. The script uses Scapy's `sniff()` function to capture live packets from the network interface.
2. Each captured packet is checked for an IP layer, then further inspected to determine if it's TCP, UDP, or ICMP.
3. Relevant details (IP addresses, ports, size, timestamp) are printed to the console and saved to a log file.
4. After capturing the specified number of packets, a summary is displayed showing the total count and breakdown by protocol.

## How to Run

### Prerequisites

- Python 3.8+
- [Npcap](https://npcap.com/#download) installed (Windows only) — check "Install Npcap in WinPcap API-compatible Mode" during setup
- Scapy installed:

  ```bash
  pip install scapy
  ```
