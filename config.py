"""
config.py
---------
Central configuration for the Network Intrusion Detection System (NIDS).
"""

# Where persistent alerts are written
LOG_FILE = "alerts.log"

# Detection window and thresholds
TIME_WINDOW = 10            # seconds
PORT_SCAN_THRESHOLD = 10    # distinct destination ports from one IP within TIME_WINDOW
SYN_FLOOD_THRESHOLD = 20    # TCP SYN packets (without ACK) from one IP within TIME_WINDOW
ALERT_COOLDOWN = 15         # seconds before re-alerting for the same (category, src_ip)

# Well-known sensitive or commonly targeted ports
SUSPICIOUS_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    445: "SMB",
    3389: "RDP",
    4444: "Metasploit / Reverse Shell",
    5900: "VNC",
    6667: "IRC",
}

# Known malicious / blocked IPs (RFC 5737 test IPs included as examples)
BLACKLISTED_IPS = {
    "192.0.2.1",
    "198.51.100.1",
}

# Flask dashboard settings
DASHBOARD_HOST = "127.0.0.1"
DASHBOARD_PORT = 5000
