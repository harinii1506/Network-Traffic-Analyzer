import asyncio
import threading
import time
import random
from datetime import datetime
from typing import List, Dict, Any, Optional
from fastapi import WebSocket
from scapy.all import AsyncSniffer, conf, get_if_list, IP, TCP, UDP, ICMP, Raw, wrpcap
from pcap_parser import parse_scapy_packet, make_hexdump

class CaptureManager:
    _instance = None
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(CaptureManager, cls).__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self.packets: List[Dict[str, Any]] = []
        self.scapy_packets: List[Any] = []
        self.alerts: List[Dict[str, Any]] = []
        self.port_scan_tracker: Dict[str, set] = {}
        self.active_connections: List[WebSocket] = []
        self.running = False
        self.sniffer: Optional[AsyncSniffer] = None
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        
        # Thread handles
        self.mock_thread: Optional[threading.Thread] = None
        self.mock_active = False
        self.is_mock_mode = False
        self.selected_interface = None
        self._initialized = True
        self.packet_dedup_set = set()

    def set_loop(self, loop: asyncio.AbstractEventLoop):
        self.loop = loop

    def get_interfaces(self) -> List[Dict[str, str]]:
        """Returns list of network interfaces ready for capture."""
        interfaces = []
        try:
            iflist = get_if_list()
            for iface in iflist:
                interfaces.append({
                    "name": iface,
                    "description": str(iface)
                })
        except Exception as e:
            print(f"Warning listing interfaces: {e}")
            interfaces = [{"name": "Default", "description": "Default sniffer interface"}]
        return interfaces

    def add_packet(self, parsed: Dict[str, Any], scapy_pkt=None) -> bool:
        """Adds a parsed packet to the session after ensuring fields and checking deduplication."""
        if not parsed:
            return False
            
        # Ensure new schema fields exist (mainly for mock packets)
        if "tcp_flags" not in parsed or parsed["tcp_flags"] is None:
            parsed["tcp_flags"] = "S" if parsed.get("protocol") in ["TCP", "HTTP"] else None
        if "src_mac" not in parsed or parsed["src_mac"] is None:
            parsed["src_mac"] = "00:50:56:c0:00:08" if "src_ip" in parsed else None
        if "dst_mac" not in parsed or parsed["dst_mac"] is None:
            parsed["dst_mac"] = "00:0c:29:43:b7:ef" if "dst_ip" in parsed else None

        # Deduplication signature
        # We use a tuple of (src_ip, dst_ip, protocol, src_port, dst_port, length, parsed["time"])
        sig = (
            parsed.get("src_ip"),
            parsed.get("dst_ip"),
            parsed.get("protocol"),
            parsed.get("src_port"),
            parsed.get("dst_port"),
            parsed.get("length"),
            parsed.get("time")
        )
        if sig in self.packet_dedup_set:
            return False # Duplicate, ignore
            
        self.packet_dedup_set.add(sig)
        
        # Limit dedup set size to avoid memory leak
        if len(self.packet_dedup_set) > 10000:
            self.packet_dedup_set.clear()
            
        self.packets.append(parsed)
        if scapy_pkt is not None:
            self.scapy_packets.append(scapy_pkt)
            
        if len(self.packets) > 2500:
            self.packets.pop(0)
        if len(self.scapy_packets) > 2500:
            self.scapy_packets.pop(0)
            
        return True

    def start_capture(self, interface: Optional[str] = None) -> Dict[str, Any]:
        """Starts background packet capture. Backs off to simulator mode if privilege/Npcap error occurs."""
        if self.running:
            return {"status": "already_running", "is_mock": self.is_mock_mode}

        self.packets.clear()
        self.scapy_packets.clear()
        self.alerts.clear()
        self.port_scan_tracker.clear()
        self.packet_dedup_set.clear()
        self.running = True
        self.is_mock_mode = False
        self.selected_interface = interface

        iface_to_use = None
        if interface and interface != "Default":
            iface_to_use = interface

        print(f"Starting capture on interface: {iface_to_use or 'Default (conf.iface)'}")

        try:
            self.sniffer = AsyncSniffer(
                filter="ip",
                prn=self._packet_callback,
                store=False,
                iface=iface_to_use
            )
            self.sniffer.start()
            print("Scapy AsyncSniffer started successfully.")
            return {"status": "started", "is_mock": False}

        except Exception as scapy_err:
            print(f"Scapy Sniffer failed to start: {scapy_err}")
            print("Falling back to simulated packet capture mode (Mock Mode)...")
            
            self.is_mock_mode = True
            self.mock_active = True
            self.mock_thread = threading.Thread(target=self._run_mock_generator, daemon=True)
            self.mock_thread.start()
            return {
                "status": "started_mock", 
                "is_mock": True,
                "warning": "Could not open raw sockets (requires admin rights and Npcap/WinPcap installed on Windows). Running in Mock Simulation Mode."
            }

    def stop_capture(self) -> Dict[str, Any]:
        """Instantly stops the live capture thread/simulation."""
        if not self.running:
            return {"status": "already_stopped", "count": len(self.packets)}

        self.running = False
        
        if self.sniffer:
            try:
                self.sniffer.stop()
            except Exception as e:
                print(f"Error stopping Scapy sniffer: {e}")
            self.sniffer = None

        if self.mock_active:
            self.mock_active = False
            if self.mock_thread:
                self.mock_thread.join(timeout=1.0)
                self.mock_thread = None

        print(f"Capture stopped. Captured total: {len(self.packets)}")
        return {"status": "stopped", "count": len(self.packets)}

    def clear_session(self):
        """Clears packets but maintains ws sessions."""
        self.packets.clear()
        self.scapy_packets.clear()
        self.alerts.clear()
        self.port_scan_tracker.clear()
        self.packet_dedup_set.clear()
        print("Live capture packets buffer cleared.")

    def _packet_callback(self, packet):
        """Executes in Scapy background thread for every captured packet."""
        if not self.running:
            return
            
        try:
            pkt_id = len(self.packets) + 1
            parsed = parse_scapy_packet(packet, pkt_id)
            if parsed:
                if self.add_packet(parsed, packet):
                    # Evaluate threat rules
                    self.analyze_threats_real(packet, parsed)
                    
                    if self.active_connections and self.loop:
                        asyncio.run_coroutine_threadsafe(
                            self.broadcast_packet(parsed),
                            self.loop
                        )
        except Exception as e:
            print(f"Error in Scapy callback thread: {e}")

    async def safe_send_json(self, ws: WebSocket, data: Any):
        """Sends JSON payload with serialization lock to prevent concurrent write exceptions."""
        if not hasattr(ws, "send_lock"):
            ws.send_lock = asyncio.Lock()
        async with ws.send_lock:
            await ws.send_json(data)

    async def safe_send_text(self, ws: WebSocket, data: str):
        """Sends string payload with serialization lock to prevent concurrent write exceptions."""
        if not hasattr(ws, "send_lock"):
            ws.send_lock = asyncio.Lock()
        async with ws.send_lock:
            await ws.send_text(data)

    async def broadcast_packet(self, packet_dict: Dict[str, Any]):
        """Streams packet payload direct to connected websockets."""
        disconnected = []
        for ws in list(self.active_connections):
            try:
                await self.safe_send_json(ws, packet_dict)
            except Exception as e:
                print(f"Broadcast packet failed for connection: {e}")
                disconnected.append(ws)
                
        for dead_ws in disconnected:
            if dead_ws in self.active_connections:
                self.active_connections.remove(dead_ws)

    async def broadcast_message(self, message_dict: Dict[str, Any]):
        """Streams arbitrary message structures to all active websocket terminals."""
        disconnected = []
        for ws in list(self.active_connections):
            try:
                await self.safe_send_json(ws, message_dict)
            except Exception as e:
                print(f"Broadcast message failed for connection: {e}")
                disconnected.append(ws)
                
        for dead_ws in disconnected:
            if dead_ws in self.active_connections:
                self.active_connections.remove(dead_ws)

    def analyze_threats_real(self, packet, parsed_pkt):
        """Rules-based threat alert detection engine for real captured packets."""
        if IP not in packet:
            return
            
        src = parsed_pkt["src_ip"]
        dst = parsed_pkt["dst_ip"]
        proto = parsed_pkt["protocol"]
        dst_port = parsed_pkt["dst_port"]
        pkt_len = parsed_pkt["length"]
        
        # 1. Port Scan Check
        if dst_port is not None:
            if src not in self.port_scan_tracker:
                self.port_scan_tracker[src] = set()
            self.port_scan_tracker[src].add(dst_port)
            
            if len(self.port_scan_tracker[src]) >= 8:
                alert = {
                    "id": len(self.alerts) + 1,
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "timestamp": time.time(),
                    "source": src,
                    "destination": dst,
                    "severity": "HIGH",
                    "title": "Port Scanning Activity",
                    "description": f"Host {src} accessed {len(self.port_scan_tracker[src])} distinct ports on destination hosts."
                }
                if not (self.alerts and self.alerts[-1]["title"] == "Port Scanning Activity" and self.alerts[-1]["source"] == src and time.time() - self.alerts[-1]["timestamp"] < 10):
                    self.alerts.append(alert)
                    if len(self.alerts) > 100: self.alerts.pop(0)
                    self.trigger_alert_stream(alert)
                    
        # 2. SSH/RDP connection warning
        if proto == "TCP" and dst_port in [22, 3389]:
            port_name = "SSH (22)" if dst_port == 22 else "RDP (3389)"
            alert = {
                "id": len(self.alerts) + 1,
                "time": datetime.now().strftime("%H:%M:%S"),
                "timestamp": time.time(),
                "source": src,
                "destination": dst,
                "severity": "MEDIUM",
                "title": f"{port_name} Probing Alert",
                "description": f"Connection handshake initialized to administrative endpoint on port {dst_port}."
            }
            if not (self.alerts and self.alerts[-1]["title"] == f"{port_name} Probing Alert" and self.alerts[-1]["source"] == src and time.time() - self.alerts[-1]["timestamp"] < 10):
                self.alerts.append(alert)
                if len(self.alerts) > 100: self.alerts.pop(0)
                self.trigger_alert_stream(alert)
                
        # 3. Cleartext credentials detection over unencrypted HTTP/FTP/Telnet
        if Raw in packet:
            try:
                payload = bytes(packet[Raw].load).decode("utf-8", errors="ignore").lower()
                if any(keyword in payload for keyword in ["username=", "password=", "user=", "pass=", "login=", "pwd="]):
                    alert = {
                        "id": len(self.alerts) + 1,
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "timestamp": time.time(),
                        "source": src,
                        "destination": dst,
                        "severity": "CRITICAL",
                        "title": "Cleartext Credentials Exposure",
                        "description": f"Sensitive plain-text auth tokens (user/pass) detected in unencrypted payload to {dst}."
                    }
                    self.alerts.append(alert)
                    if len(self.alerts) > 100: self.alerts.pop(0)
                    self.trigger_alert_stream(alert)
            except Exception:
                pass

        # 4. Large Data Volume Warning (DDoS or data exfiltration hint)
        if pkt_len > 1450:
            alert = {
                "id": len(self.alerts) + 1,
                "time": datetime.now().strftime("%H:%M:%S"),
                "timestamp": time.time(),
                "source": src,
                "destination": dst,
                "severity": "LOW",
                "title": "Exfiltration Warning / Jumbo Frame",
                "description": f"Large packet payload detected ({pkt_len} bytes) from {src}."
            }
            if not (self.alerts and self.alerts[-1]["title"] == "Exfiltration Warning / Jumbo Frame" and self.alerts[-1]["source"] == src and time.time() - self.alerts[-1]["timestamp"] < 15):
                self.alerts.append(alert)
                if len(self.alerts) > 100: self.alerts.pop(0)
                self.trigger_alert_stream(alert)
                
        # 5. ICMP Ping sweep
        if proto == "ICMP":
            alert = {
                "id": len(self.alerts) + 1,
                "time": datetime.now().strftime("%H:%M:%S"),
                "timestamp": time.time(),
                "source": src,
                "destination": dst,
                "severity": "LOW",
                "title": "ICMP Scanning Sweep",
                "description": f"Echo ping discovery packet request received from host {src}."
            }
            if not (self.alerts and self.alerts[-1]["title"] == "ICMP Scanning Sweep" and self.alerts[-1]["source"] == src and time.time() - self.alerts[-1]["timestamp"] < 10):
                self.alerts.append(alert)
                if len(self.alerts) > 100: self.alerts.pop(0)
                self.trigger_alert_stream(alert)

    def trigger_alert_stream(self, alert_dict):
        """Thread safe websocket streaming of threat alert notification events."""
        if self.active_connections and self.loop:
            asyncio.run_coroutine_threadsafe(
                self.broadcast_message({"type": "threat_alert", "alert": alert_dict}),
                self.loop
            )

    def _run_mock_generator(self):
        """Generates hyper-realistic simulated system traffic when sniffing is prohibited."""
        mock_ips = [
            "192.168.1.102", "192.168.1.150", "192.168.1.1", "10.0.0.45",
            "8.8.8.8", "8.8.4.4", "142.250.190.46", "31.13.71.36",
            "13.107.4.52", "204.79.197.200", "192.168.1.200", "10.0.0.1"
        ]
        
        protocols = ["TCP", "TCP", "TCP", "UDP", "UDP", "ICMP"]
        
        tcp_services = [
            (80, "HTTP Traffic", "HTTP GET /index.html"),
            (443, "HTTPS Traffic", "TLS Handshake Client Hello"),
            (22, "SSH Traffic", "SSH Session Exchange"),
            (3306, "MySQL Traffic", "SQL query command"),
            (445, "SMB Traffic", "SMB File Request"),
            (3389, "RDP Traffic", "RDP Protocol Stream")
        ]
        
        udp_services = [
            (53, "DNS Query", "DNS Query: google.com"),
            (123, "NTP Traffic", "Network Time Synchronization"),
            (161, "SNMP Traffic", "SNMP GET request")
        ]

        while self.running and self.mock_active:
            time.sleep(random.uniform(0.15, 0.7))
            
            if not self.running:
                break
                
            # Random chance to generate a simulated security threat cluster (7%)
            if random.random() < 0.07:
                threat_type = random.choice(["port_scan", "ssh_probe", "creds_leak", "icmp_sweep"])
                
                if threat_type == "port_scan":
                    scanner = random.choice(["192.168.1.150", "45.120.30.22", "88.243.12.80"])
                    target = "192.168.1.102"
                    scanned_ports = [21, 22, 23, 80, 443, 8080, 3306, 3389]
                    
                    # Generate fast consecutive hits
                    for idx, port in enumerate(scanned_ports):
                        time.sleep(0.02)
                        pkt_id = len(self.packets) + 1
                        
                        # Add mock parsed details
                        parsed = {
                            "id": pkt_id,
                            "time": datetime.now().strftime("%H:%M:%S"),
                            "timestamp": time.time(),
                            "src_ip": scanner,
                            "dst_ip": target,
                            "protocol": "TCP",
                            "src_port": random.randint(1024, 65535),
                            "dst_port": port,
                            "length": 64,
                            "payload_preview": f"SYN Scan Port {port}",
                            "hexdump": make_hexdump(b"Port Scan Probe Request"),
                            "layers": ["Ethernet", "IP", "TCP"],
                            "headers": {"IP": {"Source IP": scanner, "Destination IP": target}, "TCP": {"Source Port": 45112, "Destination Port": port, "Flags": "S"}},
                            "payload_ascii": "TCP Port Sweep Probe"
                        }
                        
                        mock_pkt = IP(src=scanner, dst=target)/TCP(sport=45000+idx, dport=port, flags="S")
                        if self.add_packet(parsed, mock_pkt):
                            if self.active_connections and self.loop:
                                asyncio.run_coroutine_threadsafe(self.broadcast_packet(parsed), self.loop)
                            
                    # Fire threat alert
                    alert = {
                        "id": len(self.alerts) + 1,
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "timestamp": time.time(),
                        "source": scanner,
                        "destination": target,
                        "severity": "HIGH",
                        "title": "Port Scanning Activity",
                        "description": f"Host {scanner} scanned {len(scanned_ports)} ports on destination {target}."
                    }
                    self.alerts.append(alert)
                    if len(self.alerts) > 100: self.alerts.pop(0)
                    self.trigger_alert_stream(alert)
                    continue

                elif threat_type == "ssh_probe":
                    attacker = random.choice(["80.45.101.21", "203.0.113.88"])
                    target = "192.168.1.1" # Mock Gateway Router
                    pkt_id = len(self.packets) + 1
                    
                    parsed = {
                        "id": pkt_id,
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "timestamp": time.time(),
                        "src_ip": attacker,
                        "dst_ip": target,
                        "protocol": "TCP",
                        "src_port": random.randint(30000, 60000),
                        "dst_port": 22,
                        "length": 84,
                        "payload_preview": "SSH Connection Probe",
                        "hexdump": make_hexdump(b"SSH Client Handshake Key Exchange Initiated"),
                        "layers": ["Ethernet", "IP", "TCP", "SSH"],
                        "headers": {"IP": {"Source IP": attacker, "Destination IP": target}, "TCP": {"Source Port": 38442, "Destination Port": 22, "Flags": "PA"}},
                        "payload_ascii": "SSH-2.0-OpenSSH_8.4p1"
                    }
                    mock_pkt = IP(src=attacker, dst=target)/TCP(sport=38442, dport=22, flags="PA")/Raw(load="SSH-2.0-OpenSSH_8.4p1")
                    if self.add_packet(parsed, mock_pkt):
                        if self.active_connections and self.loop:
                            asyncio.run_coroutine_threadsafe(self.broadcast_packet(parsed), self.loop)
                        
                    alert = {
                        "id": len(self.alerts) + 1,
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "timestamp": time.time(),
                        "source": attacker,
                        "destination": target,
                        "severity": "MEDIUM",
                        "title": "SSH Probing Alert",
                        "description": f"SSH connection handshake query initialized to secure terminal (port 22) from {attacker}."
                    }
                    self.alerts.append(alert)
                    if len(self.alerts) > 100: self.alerts.pop(0)
                    self.trigger_alert_stream(alert)
                    continue

                elif threat_type == "creds_leak":
                    client = "192.168.1.102"
                    dest_srv = "192.168.1.200"
                    payload_raw = "user=admin&pass=SUPER_SECRET_1234&submit=Login"
                    pkt_id = len(self.packets) + 1
                    
                    parsed = {
                        "id": pkt_id,
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "timestamp": time.time(),
                        "src_ip": client,
                        "dst_ip": dest_srv,
                        "protocol": "TCP",
                        "src_port": random.randint(1024, 65535),
                        "dst_port": 80,
                        "length": len(payload_raw) + 40,
                        "payload_preview": "HTTP POST /login",
                        "hexdump": make_hexdump(payload_raw.encode()),
                        "layers": ["Ethernet", "IP", "TCP", "Raw"],
                        "headers": {"IP": {"Source IP": client, "Destination IP": dest_srv}, "TCP": {"Source Port": 50123, "Destination Port": 80, "Flags": "PA"}},
                        "payload_ascii": payload_raw
                    }
                    mock_pkt = IP(src=client, dst=dest_srv)/TCP(sport=50123, dport=80, flags="PA")/Raw(load=payload_raw)
                    if self.add_packet(parsed, mock_pkt):
                        if self.active_connections and self.loop:
                            asyncio.run_coroutine_threadsafe(self.broadcast_packet(parsed), self.loop)
                        
                    alert = {
                        "id": len(self.alerts) + 1,
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "timestamp": time.time(),
                        "source": client,
                        "destination": dest_srv,
                        "severity": "CRITICAL",
                        "title": "Cleartext Credentials Exposure",
                        "description": f"Sensitive unencrypted auth parameters (pass=SUPER_SECRET_1234) detected over HTTP connection to {dest_srv}."
                    }
                    self.alerts.append(alert)
                    if len(self.alerts) > 100: self.alerts.pop(0)
                    self.trigger_alert_stream(alert)
                    continue

                elif threat_type == "icmp_sweep":
                    scanner = "192.168.1.254"
                    target = "10.0.0.1"
                    pkt_id = len(self.packets) + 1
                    
                    parsed = {
                        "id": pkt_id,
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "timestamp": time.time(),
                        "src_ip": scanner,
                        "dst_ip": target,
                        "protocol": "ICMP",
                        "src_port": None,
                        "dst_port": None,
                        "length": 42,
                        "payload_preview": "ICMP Ping Sweep echo-request",
                        "hexdump": make_hexdump(b"ICMP Discover Host Signal"),
                        "layers": ["Ethernet", "IP", "ICMP"],
                        "headers": {"IP": {"Source IP": scanner, "Destination IP": target}, "ICMP": {"Type": 8, "Code": 0}},
                        "payload_ascii": "Echo Request Signal Discovery"
                    }
                    mock_pkt = IP(src=scanner, dst=target)/ICMP(type=8)
                    if self.add_packet(parsed, mock_pkt):
                        if self.active_connections and self.loop:
                            asyncio.run_coroutine_threadsafe(self.broadcast_packet(parsed), self.loop)
                        
                    alert = {
                        "id": len(self.alerts) + 1,
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "timestamp": time.time(),
                        "source": scanner,
                        "destination": target,
                        "severity": "LOW",
                        "title": "ICMP Scanning Sweep",
                        "description": f"Discovery sweep packet (ICMP Echo request) detected from host {scanner}."
                    }
                    self.alerts.append(alert)
                    if len(self.alerts) > 100: self.alerts.pop(0)
                    self.trigger_alert_stream(alert)
                    continue
            
            # --- Standard Normal Simulated Traffic ---
            src = random.choice(mock_ips)
            dst = random.choice([ip for ip in mock_ips if ip != src])
            proto = random.choice(protocols)
            pkt_id = len(self.packets) + 1
            length = random.randint(40, 1500)
            
            src_port = random.randint(1024, 65535)
            dst_port = None
            info = "General Traffic"
            headers = {}
            payload_ascii = ""

            headers["IP"] = {
                "Version": 4,
                "IHL": 20,
                "TOS": 0,
                "Total Length": length,
                "Identification": random.randint(1000, 65000),
                "Flags": "DF",
                "TTL": random.choice([64, 128]),
                "Protocol": 6 if proto == "TCP" else 17 if proto == "UDP" else 1,
                "Checksum": random.randint(1000, 65000),
                "Source IP": src,
                "Destination IP": dst
            }

            if proto == "TCP":
                dst_port, service_name, info_str = random.choice(tcp_services)
                info = service_name
                payload_ascii = info_str
                if dst_port == 80:
                    proto = "HTTP"
                headers["TCP"] = {
                    "Source Port": src_port,
                    "Destination Port": dst_port,
                    "Sequence Number": random.randint(10000, 999999),
                    "Acknowledgment Number": random.randint(10000, 999999),
                    "Offset": 20,
                    "Flags": "PA" if random.random() > 0.3 else "S",
                    "Window Size": 8192,
                    "Checksum": random.randint(1000, 50000),
                    "Urgent Pointer": 0
                }
                mock_pkt = IP(src=src, dst=dst)/TCP(sport=src_port, dport=dst_port, flags="PA" if "HTTP" in service_name else "S")
            elif proto == "UDP":
                dst_port, service_name, info_str = random.choice(udp_services)
                info = service_name
                payload_ascii = info_str
                headers["UDP"] = {
                    "Source Port": src_port,
                    "Destination Port": dst_port,
                    "Length": length - 20,
                    "Checksum": random.randint(1000, 50000)
                }
                mock_pkt = IP(src=src, dst=dst)/UDP(sport=src_port, dport=dst_port)
            elif proto == "ICMP":
                info = "ICMP Packet"
                payload_ascii = "Ping request / reply Echo"
                headers["ICMP"] = {
                    "Type": random.choice([8, 0]),
                    "Code": 0,
                    "Checksum": random.randint(1000, 50000)
                }
                mock_pkt = IP(src=src, dst=dst)/ICMP(type=8)

            if payload_ascii:
                mock_pkt = mock_pkt / Raw(load=payload_ascii.encode("utf-8"))

            hex_data = bytearray(random.getrandbits(8) for _ in range(min(length, 128)))
            if payload_ascii:
                ascii_bytes = payload_ascii.encode("utf-8")
                hex_data[:len(ascii_bytes)] = ascii_bytes
            hexdump_str = make_hexdump(bytes(hex_data))

            parsed = {
                "id": pkt_id,
                "time": datetime.now().strftime("%H:%M:%S"),
                "timestamp": time.time(),
                "src_ip": src,
                "dst_ip": dst,
                "protocol": proto,
                "src_port": src_port,
                "dst_port": dst_port,
                "length": length,
                "payload_preview": info,
                "hexdump": hexdump_str,
                "layers": ["Ethernet", "IP", proto, "Raw"] if payload_ascii else ["Ethernet", "IP", proto],
                "headers": headers,
                "payload_ascii": payload_ascii
            }

            # Evaluate Jumbo Frame checks for mock packets
            if length > 1450:
                alert = {
                    "id": len(self.alerts) + 1,
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "timestamp": time.time(),
                    "source": src,
                    "destination": dst,
                    "severity": "LOW",
                    "title": "Exfiltration Warning / Jumbo Frame",
                    "description": f"Large packet transaction ({length} bytes) matched from node {src}."
                }
                if not (self.alerts and self.alerts[-1]["title"] == "Exfiltration Warning / Jumbo Frame" and self.alerts[-1]["source"] == src and time.time() - self.alerts[-1]["timestamp"] < 15):
                    self.alerts.append(alert)
                    if len(self.alerts) > 100: self.alerts.pop(0)
                    self.trigger_alert_stream(alert)

            if self.add_packet(parsed, mock_pkt):
                if self.active_connections and self.loop:
                    asyncio.run_coroutine_threadsafe(
                        self.broadcast_packet(parsed),
                        self.loop
                    )
