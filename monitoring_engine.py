#!/usr/bin/env python3
"""
Advanced Intrusion Detection System Engine - Snort Style
ONLY shows alerts for suspicious activity:
- SYN scans, FIN scans, NULL scans, XMAS scans
- ICMP ping sweeps
- Port scans
Ignores ALL normal TCP/UDP traffic, DNS, web traffic
"""

import threading
import time
from datetime import datetime
from collections import defaultdict
from typing import Dict, List, Optional
import json
import ipaddress
import subprocess
from pathlib import Path

# Try to import Scapy
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] Scapy not installed. Run: pip install scapy")

# Paths
BASE_DIR = Path(__file__).resolve().parent
LOGS_DIR = BASE_DIR / "logs"
ALERTS_FILE = LOGS_DIR / "alerts.json"
TRAFFIC_FILE = LOGS_DIR / "traffic_logs.json"

LOGS_DIR.mkdir(exist_ok=True)


class IDSEngine:
    """Snort-style IDS - Only alerts on suspicious activity"""
    
    def __init__(self):
        self.running = False
        self.sniffer_thread = None
        self.interface = "eth0"
        
        # Detection thresholds
        self.port_scan_threshold = 1     # 3 ports triggers alert
        self.scan_window = 10            # 10 seconds window
        self.icmp_sweep_threshold = 3    # 3 ICMP requests triggers alert
        self.icmp_window = 5             # 5 seconds window
        
        # Tracking structures
        self.port_scan_tracker = defaultdict(list)
        self.icmp_tracker = defaultdict(list)
        
        # Statistics
        self.stats = {
            "alerts": 0,
            "syn_scans": 0,
            "null_scans": 0,
            "fin_scans": 0,
            "xmas_scans": 0,
            "icmp_sweeps": 0,
            "port_scans": 0,
            "start_time": None,
            "running": False,
            "blocked_ips": 0
        }
        
        # Configuration
        self.target_ip = None
        self.monitor_ports = set()
        self.monitor_all_ports = True
        self.enable_blocking = False
        self.blocked_ips = set()
        
        # Critical ports for monitoring
        self.critical_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 111: "RPC", 135: "RPC", 139: "NetBIOS", 443: "HTTPS",
            445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 
            5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-Alt"
        }
    
    def configure(self, start_ip: str, end_ip: str = None, ports: List[int] = None,
                  monitor_all_ports: bool = True, interface: str = "eth0",
                  enable_blocking: bool = False) -> bool:
        """Configure monitoring for a single target IP"""
        try:
            if start_ip:
                ipaddress.ip_address(start_ip)
                self.target_ip = start_ip
                print(f"[+] Target IP: {self.target_ip}")
            
            self.interface = interface
            self.monitor_all_ports = monitor_all_ports
            self.enable_blocking = enable_blocking
            
            if not monitor_all_ports and ports:
                self.monitor_ports = set(ports)
            else:
                self.monitor_ports = set(self.critical_ports.keys())
            
            return True
        except Exception as e:
            print(f"[!] Configuration error: {e}")
            return False
    
    def is_target_ip(self, ip: str) -> bool:
        """Check if IP is our target"""
        if not self.target_ip:
            return True
        return ip == self.target_ip
    
    def classify_tcp_scan(self, flags, dst_port) -> Optional[str]:
        """
        Classify TCP scan types based on flag combinations
        Returns scan type or None if normal
        """
        syn = bool(flags & 0x02)
        ack = bool(flags & 0x10)
        fin = bool(flags & 0x01)
        rst = bool(flags & 0x04)
        urg = bool(flags & 0x20)
        psh = bool(flags & 0x08)
        
        # Only log if port is in monitored range
        if not (self.monitor_all_ports or dst_port in self.monitor_ports):
            return None
        
        # SYN Scan (half-open)
        if syn and not ack and not fin and not rst:
            return "SYN Scan"
        
        # NULL Scan (no flags)
        if not (syn or ack or fin or rst or urg or psh):
            return "NULL Scan"
        
        # FIN Scan (only FIN)
        if fin and not (syn or ack or rst or urg or psh):
            return "FIN Scan"
        
        # XMAS Scan (FIN + URG + PSH)
        if fin and urg and psh and not (syn or ack or rst):
            return "XMAS Scan"
        
        # Normal connection - ignore
        return None
    
    def detect_port_scan(self, src_ip: str, dst_port: int, scan_type: str) -> bool:
        """Detect port scans with Snort-style alerts"""
        current_time = time.time()
        
        # Clean old entries
        self.port_scan_tracker[src_ip] = [
            (ts, port, stype) for ts, port, stype in self.port_scan_tracker[src_ip]
            if current_time - ts <= self.scan_window
        ]
        
        # Add current attempt
        self.port_scan_tracker[src_ip].append((current_time, dst_port, scan_type))
        
        # Count unique ports
        unique_ports = {port for ts, port, stype in self.port_scan_tracker[src_ip]}
        
        if len(unique_ports) >= self.port_scan_threshold:
            # Determine severity
            severity = "HIGH" if scan_type in ["SYN Scan", "XMAS Scan"] else "MEDIUM"
            
            # Snort-style alert message
            alert_msg = f"""
[**] [1:1000001:1] {scan_type.upper()} DETECTED [**]
[Priority: {severity}]
{datetime.now().strftime("%m/%d-%H:%M:%S")}
SRC: {src_ip}
TARGET: {self.target_ip}
PORTS SCANNED: {list(unique_ports)[:10]}
"""
            print(alert_msg)
            
            # Save alert
            alert_data = {
                "timestamp": datetime.now().isoformat(),
                "source_ip": src_ip,
                "attack_type": scan_type,
                "scan_type": scan_type,
                "severity": severity,
                "details": f"Scanned {len(unique_ports)} ports in {self.scan_window}s",
                "ports_scanned": list(unique_ports)[:15]
            }
            self.log_alert(alert_data)
            
            # Log to traffic table (for dashboard)
            traffic_data = {
                "timestamp": datetime.now().isoformat(),
                "source_ip": src_ip,
                "destination_ip": self.target_ip,
                "port": dst_port,
                "protocol": "TCP",
                "scan_type": scan_type,
                "alert": True,
                "attack_type": scan_type
            }
            self.save_traffic_log(traffic_data)
            
            # Update stats
            self.stats["alerts"] += 1
            self.stats["port_scans"] += 1
            
            if scan_type == "SYN Scan":
                self.stats["syn_scans"] += 1
            elif scan_type == "NULL Scan":
                self.stats["null_scans"] += 1
            elif scan_type == "FIN Scan":
                self.stats["fin_scans"] += 1
            elif scan_type == "XMAS Scan":
                self.stats["xmas_scans"] += 1
            
            if self.enable_blocking:
                self.block_ip(src_ip)
            
            return True
        
        return False
    
    def detect_icmp_sweep(self, src_ip: str) -> bool:
        """Detect ICMP ping sweeps with Snort-style alerts"""
        current_time = time.time()
        
        self.icmp_tracker[src_ip] = [
            ts for ts in self.icmp_tracker[src_ip]
            if current_time - ts <= self.icmp_window
        ]
        
        self.icmp_tracker[src_ip].append(current_time)
        
        if len(self.icmp_tracker[src_ip]) >= self.icmp_sweep_threshold:
            # Snort-style alert message
            alert_msg = f"""
[**] [1:1000002:1] ICMP PING SWEEP DETECTED [**]
[Priority: MEDIUM]
{datetime.now().strftime("%m/%d-%H:%M:%S")}
SRC: {src_ip}
TARGET: {self.target_ip}
PING COUNT: {len(self.icmp_tracker[src_ip])}
"""
            print(alert_msg)
            
            alert_data = {
                "timestamp": datetime.now().isoformat(),
                "source_ip": src_ip,
                "attack_type": "ICMP Ping Sweep",
                "scan_type": "ICMP Sweep",
                "severity": "MEDIUM",
                "details": f"{len(self.icmp_tracker[src_ip])} ICMP requests in {self.icmp_window}s"
            }
            self.log_alert(alert_data)
            
            # Log to traffic table
            traffic_data = {
                "timestamp": datetime.now().isoformat(),
                "source_ip": src_ip,
                "destination_ip": self.target_ip,
                "port": 0,
                "protocol": "ICMP",
                "scan_type": "ICMP Sweep",
                "alert": True,
                "attack_type": "ICMP Ping Sweep"
            }
            self.save_traffic_log(traffic_data)
            
            self.stats["icmp_sweeps"] += 1
            self.stats["alerts"] += 1
            
            if self.enable_blocking:
                self.block_ip(src_ip)
            
            return True
        
        return False
    
    def block_ip(self, ip_address: str):
        """Block IP using iptables"""
        if ip_address in self.blocked_ips:
            return
        
        try:
            result = subprocess.run(
                ['iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP'],
                capture_output=True, text=True, timeout=5
            )
            
            if result.returncode == 0:
                self.blocked_ips.add(ip_address)
                self.stats["blocked_ips"] = len(self.blocked_ips)
                print(f"[+] BLOCKED: {ip_address}")
        except Exception as e:
            print(f"[!] Block error: {e}")
    
    def process_packet(self, packet):
        """Process packet - ONLY log suspicious activity"""
        if not self.running:
            return
        
        if not packet.haslayer(IP):
            return
        
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        
        # Only monitor traffic involving target IP
        if not (self.is_target_ip(src_ip) or self.is_target_ip(dst_ip)):
            return
        
        # ICMP Ping Sweep Detection
        if packet.haslayer(ICMP):
            icmp_type = packet[ICMP].type
            # ICMP Echo Request (ping) to our target
            if icmp_type == 8 and dst_ip == self.target_ip:
                self.detect_icmp_sweep(src_ip)
            return
        
        # TCP Scan Detection (NO normal TCP logging)
        if packet.haslayer(TCP):
            dst_port = packet[TCP].dport
            tcp_flags = packet[TCP].flags
            
            # Check if port is in monitored range
            if not (self.monitor_all_ports or dst_port in self.monitor_ports):
                return
            
            # Classify scan type
            scan_type = self.classify_tcp_scan(tcp_flags, dst_port)
            
            if scan_type:
                # This is a scan - log it
                self.detect_port_scan(src_ip, dst_port, scan_type)
            # ELSE: Normal TCP traffic - COMPLETELY IGNORED (no logging)
            return
        
        # UDP - COMPLETELY IGNORED (no logging at all)
        # This eliminates all DNS and normal UDP traffic
        return
    
    def sniff_packets(self):
        """Main packet sniffing loop"""
        if not SCAPY_AVAILABLE:
            print("[!] Scapy not available")
            return
        
        print(f"\n{'='*60}")
        print(f" SNORT-STYLE IDS ACTIVE")
        print(f"{'='*60}")
        print(f" Interface: {self.interface}")
        print(f" Target IP: {self.target_ip}")
        print(f" Detecting: SYN, FIN, NULL, XMAS scans, ICMP sweeps")
        print(f" Logging:   ALERTS ONLY (no normal traffic)")
        print(f"{'='*60}\n")
        
        try:
            sniff(
                iface=self.interface,
                prn=self.process_packet,
                store=False,
                stop_filter=lambda x: not self.running
            )
        except PermissionError:
            print("[!] Run with sudo for packet sniffing")
            self.running = False
        except Exception as e:
            print(f"[!] Sniffer error: {e}")
            self.running = False
    
    def start(self):
        """Start IDS engine"""
        if self.running:
            return
        
        if not SCAPY_AVAILABLE:
            print("[!] Install: pip install scapy")
            return
        
        if not self.target_ip:
            print("[!] No target IP configured")
            return
        
        self.running = True
        self.stats["start_time"] = datetime.now().isoformat()
        self.stats["running"] = True
        
        # Reset trackers
        self.port_scan_tracker.clear()
        self.icmp_tracker.clear()
        
        self.sniffer_thread = threading.Thread(target=self.sniff_packets, daemon=True)
        self.sniffer_thread.start()
    
    def stop(self):
        """Stop IDS engine"""
        print("\n[*] Stopping IDS...")
        self.running = False
        self.stats["running"] = False
        
        if self.sniffer_thread:
            self.sniffer_thread.join(timeout=5)
        
        print(f"\n{'='*60}")
        print(f" IDS SUMMARY")
        print(f"{'='*60}")
        print(f" Total Alerts: {self.stats['alerts']}")
        print(f"   - SYN Scans:   {self.stats['syn_scans']}")
        print(f"   - NULL Scans:  {self.stats['null_scans']}")
        print(f"   - FIN Scans:   {self.stats['fin_scans']}")
        print(f"   - XMAS Scans:  {self.stats['xmas_scans']}")
        print(f"   - ICMP Sweeps: {self.stats['icmp_sweeps']}")
        print(f" Blocked IPs: {len(self.blocked_ips)}")
        print(f"{'='*60}\n")
    
    def log_alert(self, alert_data: Dict):
        """Save alert to JSON"""
        try:
            with open(ALERTS_FILE, 'r') as f:
                alerts = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            alerts = []
        
        alerts.append(alert_data)
        if len(alerts) > 500:
            alerts = alerts[-500:]
        
        with open(ALERTS_FILE, 'w') as f:
            json.dump(alerts, f, indent=2)
    
    def save_traffic_log(self, traffic_data: Dict):
        """Save ONLY alerts to traffic log"""
        try:
            with open(TRAFFIC_FILE, 'r') as f:
                logs = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            logs = []
        
        logs.append(traffic_data)
        if len(logs) > 500:
            logs = logs[-500:]
        
        with open(TRAFFIC_FILE, 'w') as f:
            json.dump(logs, f, indent=2)
    
    def get_stats(self) -> Dict:
        return {
            "alerts": self.stats["alerts"],
            "port_scans": self.stats["port_scans"],
            "syn_scans": self.stats["syn_scans"],
            "null_scans": self.stats["null_scans"],
            "fin_scans": self.stats["fin_scans"],
            "xmas_scans": self.stats["xmas_scans"],
            "icmp_sweeps": self.stats["icmp_sweeps"],
            "start_time": self.stats["start_time"],
            "running": self.running,
            "blocked_ips": len(self.blocked_ips),
            "target_ip": self.target_ip
        }
    
    def get_config(self) -> Dict:
        return {
            "target_ip": self.target_ip,
            "interface": self.interface,
            "monitor_all_ports": self.monitor_all_ports,
            "enable_blocking": self.enable_blocking
        }


_ids_engine_instance = None


def get_ids_engine() -> IDSEngine:
    global _ids_engine_instance
    if _ids_engine_instance is None:
        _ids_engine_instance = IDSEngine()
    return _ids_engine_instance


ids_engine = get_ids_engine()
