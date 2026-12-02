"""
detector.py
-----------
Rule-based Network Intrusion Detection System (NIDS) engine.
Analyzes parsed packet dictionaries from sniffer.py and raises alerts via logger.py.
"""

from collections import defaultdict, deque
import threading
import time

from config import (
    ALERT_COOLDOWN,
    BLACKLISTED_IPS,
    PORT_SCAN_THRESHOLD,
    SUSPICIOUS_PORTS,
    SYN_FLOOD_THRESHOLD,
    TIME_WINDOW,
)
from logger import log_alert


class IntrusionDetector:
    """Thread-safe packet analyzer that tracks traffic stats and detects anomalies."""

    def __init__(self):
        self._lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
        self.alert_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
        self.recent_packets = deque(maxlen=50)

        # Sliding-window state per source IP
        self._port_history = defaultdict(deque)  # src_ip -> deque[(timestamp, dst_port)]
        self._syn_history = defaultdict(deque)   # src_ip -> deque[timestamp]
        self._last_alert = {}                    # (category, src_ip) -> timestamp

    def _should_alert(self, category: str, src_ip: str, now: float) -> bool:
        key = (category, src_ip)
        last = self._last_alert.get(key, 0.0)
        if now - last >= ALERT_COOLDOWN:
            self._last_alert[key] = now
            return True
        return False

    def _raise_alert(self, severity: str, category: str, src_ip: str, dst_ip: str, detail: str):
        self.alert_counts[severity] = self.alert_counts.get(severity, 0) + 1
        log_alert(severity, category, src_ip, dst_ip, detail)

    def process_packet(self, pkt: dict):
        """Inspect a parsed packet dict and trigger any matching detection rules."""
        if not pkt:
            return

        now = pkt.get("timestamp", time.time())
        src_ip = pkt["src_ip"]
        dst_ip = pkt["dst_ip"]
        proto = pkt.get("protocol", "OTHER")
        dst_port = pkt.get("dst_port")
        flags = pkt.get("flags", "")
        size = pkt.get("size", 0)

        with self._lock:
            self.total_packets += 1
            self.total_bytes += size
            self.protocol_counts[proto] = self.protocol_counts.get(proto, 0) + 1
            self.recent_packets.appendleft({
                "timestamp": time.strftime("%H:%M:%S", time.localtime(now)),
                "protocol": proto,
                "src": f"{src_ip}:{pkt['src_port']}" if pkt.get("src_port") is not None else src_ip,
                "dst": f"{dst_ip}:{dst_port}" if dst_port is not None else dst_ip,
                "size": size,
            })

            # 1. Blacklisted IP check
            if src_ip in BLACKLISTED_IPS or dst_ip in BLACKLISTED_IPS:
                flagged_ip = src_ip if src_ip in BLACKLISTED_IPS else dst_ip
                if self._should_alert("BLACKLIST", flagged_ip, now):
                    self._raise_alert(
                        "HIGH",
                        "BLACKLIST",
                        src_ip,
                        dst_ip,
                        f"Traffic involving blacklisted IP {flagged_ip}",
                    )

            # 2. Suspicious destination port check
            if dst_port in SUSPICIOUS_PORTS:
                service = SUSPICIOUS_PORTS[dst_port]
                severity = "MEDIUM" if dst_port == 4444 else "LOW"
                if self._should_alert(f"SUSPICIOUS_PORT_{dst_port}", src_ip, now):
                    self._raise_alert(
                        severity,
                        "SUSPICIOUS_PORT",
                        src_ip,
                        dst_ip,
                        f"Connection attempt to sensitive port {dst_port} ({service})",
                    )

            # 3. Port scan detection (many distinct destination ports in TIME_WINDOW)
            if dst_port is not None:
                ports_q = self._port_history[src_ip]
                ports_q.append((now, dst_port))
                while ports_q and now - ports_q[0][0] > TIME_WINDOW:
                    ports_q.popleft()

                unique_ports = {p for _, p in ports_q}
                if len(unique_ports) >= PORT_SCAN_THRESHOLD:
                    if self._should_alert("PORT_SCAN", src_ip, now):
                        self._raise_alert(
                            "MEDIUM",
                            "PORT_SCAN",
                            src_ip,
                            dst_ip,
                            f"Scanned {len(unique_ports)} distinct ports in {TIME_WINDOW}s",
                        )

            # 4. SYN flood detection (many SYN packets without ACK in TIME_WINDOW)
            if proto == "TCP" and "S" in flags and "A" not in flags:
                syn_q = self._syn_history[src_ip]
                syn_q.append(now)
                while syn_q and now - syn_q[0] > TIME_WINDOW:
                    syn_q.popleft()

                if len(syn_q) >= SYN_FLOOD_THRESHOLD:
                    if self._should_alert("SYN_FLOOD", src_ip, now):
                        self._raise_alert(
                            "HIGH",
                            "SYN_FLOOD",
                            src_ip,
                            dst_ip,
                            f"High SYN rate: {len(syn_q)} SYN packets in {TIME_WINDOW}s",
                        )

    def get_stats(self) -> dict:
        """Return a thread-safe snapshot of current traffic and alert metrics."""
        with self._lock:
            return {
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "protocol_counts": dict(self.protocol_counts),
                "alert_counts": dict(self.alert_counts),
                "total_alerts": sum(self.alert_counts.values()),
                "recent_packets": list(self.recent_packets),
            }

    def print_summary(self):
        """Print a capture and detection summary to the console."""
        stats = self.get_stats()
        print("\n" + "=" * 60)
        print("NIDS Capture & Detection Summary")
        print("=" * 60)
        print(f"Total packets analyzed : {stats['total_packets']}")
        print(f"Total traffic volume   : {stats['total_bytes']} bytes")
        print("Protocol breakdown:")
        for proto, count in stats["protocol_counts"].items():
            print(f"  {proto:<6}: {count}")
        print(f"Total alerts raised    : {stats['total_alerts']}")
        for sev, count in stats["alert_counts"].items():
            print(f"  {sev:<6}: {count}")
        print("=" * 60)
