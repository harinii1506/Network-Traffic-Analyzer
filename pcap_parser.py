from scapy.all import IP, TCP, UDP, ICMP, Raw, rdpcap, Ether
from scapy.packet import NoPayload
from datetime import datetime
from collections import Counter
import os
from typing import Dict, Any, List

def make_hexdump(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        hex_part = hex_part.ljust(47)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:04x}  {hex_part}  {ascii_part}")
    return "\n".join(lines)

def parse_scapy_packet(packet, packet_id: int) -> dict:
    if IP not in packet:
        return {}

    src_mac = packet[Ether].src if Ether in packet else None
    dst_mac = packet[Ether].dst if Ether in packet else None

    ip_layer = packet[IP]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst
    length = len(packet)
    
    # Handle Scapy's float/decimal timestamp field safely
    timestamp = float(packet.time)
    time_str = datetime.fromtimestamp(timestamp).strftime("%H:%M:%S")

    protocol = "OTHER"
    src_port = None
    dst_port = None
    info = "No Payload"
    tcp_flags = None

    # Match protocol and decode info matching the user's existing style in live_capture.py
    if TCP in packet:
        protocol = "TCP"
        tcp_layer = packet[TCP]
        src_port = tcp_layer.sport
        dst_port = tcp_layer.dport
        tcp_flags = str(tcp_layer.flags)

        # Classify HTTP traffic (port 80 with payload) distinctly from generic TCP
        if (dst_port == 80 or src_port == 80) and Raw in packet:
            protocol = "HTTP"

        port = dst_port
        if port == 80 or src_port == 80:
            info = "HTTP Traffic"
        elif port == 443 or src_port == 443:
            info = "HTTPS Traffic"
        elif port == 21 or src_port == 21:
            info = "FTP Traffic"
        elif port == 22 or src_port == 22:
            info = "SSH Traffic"
        elif port == 23 or src_port == 23:
            info = "Telnet Traffic"
        elif port == 25 or src_port == 25:
            info = "SMTP Traffic"
        elif port == 110 or src_port == 110:
            info = "POP3 Traffic"
        elif port == 143 or src_port == 143:
            info = "IMAP Traffic"
        elif port == 445 or src_port == 445:
            info = "SMB Traffic"
        elif port == 3306 or src_port == 3306:
            info = "MySQL Traffic"
        elif port == 3389 or src_port == 3389:
            info = "RDP Traffic"
        elif Raw in packet:
            info = "TCP Payload"
        else:
            info = "TCP Packet"

    elif UDP in packet:
        protocol = "UDP"
        udp_layer = packet[UDP]
        src_port = udp_layer.sport
        dst_port = udp_layer.dport

        port = dst_port
        if port == 53 or src_port == 53:
            info = "DNS Query"
        elif port in [67, 68] or src_port in [67, 68]:
            info = "DHCP Traffic"
        elif port == 69 or src_port == 69:
            info = "TFTP Traffic"
        elif port == 123 or src_port == 123:
            info = "NTP Traffic"
        elif port == 161 or src_port == 161:
            info = "SNMP Traffic"
        elif Raw in packet:
            info = "UDP Payload"
        else:
            info = "UDP Packet"

    elif ICMP in packet:
        protocol = "ICMP"
        info = "ICMP Packet"
    else:
        protocol = "OTHER"
        info = "Unknown Protocol"

    # Generate hexdump
    packet_bytes = bytes(packet)
    hexdump_str = make_hexdump(packet_bytes)

    # Build layers string list
    layers = []
    temp_pkt = packet
    while temp_pkt:
        layers.append(temp_pkt.name)
        temp_pkt = temp_pkt.payload
        if not temp_pkt or isinstance(temp_pkt, NoPayload):
            break

    # Construct structured header fields mapping for the detail drawer visual tabs
    headers = {}
    
    if Ether in packet:
        ether_layer = packet[Ether]
        headers["Ethernet"] = {
            "Source MAC": str(src_mac),
            "Destination MAC": str(dst_mac),
            "Type": hex(ether_layer.type) if hasattr(ether_layer, "type") else None
        }

    # IP Header Details
    headers["IP"] = {
        "Version": int(ip_layer.version),
        "IHL": int(ip_layer.ihl) * 4 if hasattr(ip_layer, "ihl") and ip_layer.ihl else 20,
        "TOS": int(ip_layer.tos),
        "Total Length": int(ip_layer.len) if hasattr(ip_layer, "len") and ip_layer.len else length,
        "Identification": int(ip_layer.id),
        "Flags": str(ip_layer.flags),
        "TTL": int(ip_layer.ttl),
        "Protocol": int(ip_layer.proto),
        "Checksum": int(ip_layer.chksum) if hasattr(ip_layer, "chksum") and ip_layer.chksum else None,
        "Source IP": str(src_ip),
        "Destination IP": str(dst_ip)
    }

    # Transport Header Details
    if TCP in packet:
        tcp_layer = packet[TCP]
        headers["TCP"] = {
            "Source Port": int(tcp_layer.sport),
            "Destination Port": int(tcp_layer.dport),
            "Sequence Number": int(tcp_layer.seq),
            "Acknowledgment Number": int(tcp_layer.ack),
            "Offset": int(tcp_layer.dataofs) if hasattr(tcp_layer, "dataofs") else 0,
            "Flags": str(tcp_layer.flags),
            "Window Size": int(tcp_layer.window),
            "Checksum": int(tcp_layer.chksum) if hasattr(tcp_layer, "chksum") and tcp_layer.chksum else None,
            "Urgent Pointer": int(tcp_layer.urgptr)
        }
    elif UDP in packet:
        udp_layer = packet[UDP]
        headers["UDP"] = {
            "Source Port": int(udp_layer.sport),
            "Destination Port": int(udp_layer.dport),
            "Length": int(udp_layer.len),
            "Checksum": int(udp_layer.chksum) if hasattr(udp_layer, "chksum") and udp_layer.chksum else None
        }
    elif ICMP in packet:
        icmp_layer = packet[ICMP]
        headers["ICMP"] = {
            "Type": int(icmp_layer.type),
            "Code": int(icmp_layer.code),
            "Checksum": int(icmp_layer.chksum) if hasattr(icmp_layer, "chksum") and icmp_layer.chksum else None
        }

    # Extract raw payload as string
    payload_ascii = ""
    if Raw in packet:
        payload_ascii = bytes(packet[Raw].load).decode("utf-8", errors="ignore")

    return {
        "id": packet_id,
        "time": time_str,
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "payload_preview": info,
        "hexdump": hexdump_str,
        "layers": layers,
        "headers": headers,
        "payload_ascii": payload_ascii,
        "tcp_flags": tcp_flags,
        "src_mac": src_mac,
        "dst_mac": dst_mac
    }

def analyze_pcap_file(filepath: str, max_packets: int = 5000) -> dict:
    """
    Parses a PCAP/PCAPNG file, calculates full packet statistics, and compiles
    a structured list of up to `max_packets` items for UI rendering.
    """
    packets = rdpcap(filepath)
    
    total_packets = len(packets)
    protocol_count = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    top_ports = Counter()
    
    # Timeline counter: time strings aligned in seconds
    timeline_counter = Counter()
    
    parsed_packets = []
    packet_id = 1
    
    for packet in packets:
        if IP not in packet:
            continue
            
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        timestamp = float(packet.time)
        time_str = datetime.fromtimestamp(timestamp).strftime("%H:%M:%S")
        
        source_ips[src_ip] += 1
        destination_ips[dst_ip] += 1
        
        # Track packets in chronological buckets
        timeline_counter[time_str] += 1
        
        if TCP in packet:
            if (packet[TCP].dport == 80 or packet[TCP].sport == 80) and Raw in packet:
                protocol_count["HTTP"] += 1
            else:
                protocol_count["TCP"] += 1
            top_ports[packet[TCP].dport] += 1
        elif UDP in packet:
            protocol_count["UDP"] += 1
            top_ports[packet[UDP].dport] += 1
        elif ICMP in packet:
            protocol_count["ICMP"] += 1
        else:
            protocol_count["OTHER"] += 1
            
        # Parse packet headers details up to specified limit to avoid memory leaks
        if len(parsed_packets) < max_packets:
            parsed = parse_scapy_packet(packet, packet_id)
            if parsed:
                parsed_packets.append(parsed)
                packet_id += 1

    # Format Statistics
    protocol_stats = {
        "TCP": protocol_count["TCP"],
        "UDP": protocol_count["UDP"],
        "ICMP": protocol_count["ICMP"],
        "HTTP": protocol_count["HTTP"],
        "OTHER": protocol_count["OTHER"]
    }
    
    top_sources = [{"ip": ip, "count": count} for ip, count in source_ips.most_common(10)]
    top_destinations = [{"ip": ip, "count": count} for ip, count in destination_ips.most_common(10)]
    formatted_ports = [{"port": port, "count": count} for port, count in top_ports.most_common(10)]
    
    # Sort timeline entries chronologically
    sorted_timeline = []
    for t_str in sorted(timeline_counter.keys()):
        sorted_timeline.append({
            "time": t_str,
            "packets": timeline_counter[t_str]
        })
        
    return {
        "stats": {
            "total_packets": total_packets,
            "protocol_distribution": protocol_stats,
            "top_sources": top_sources,
            "top_destinations": top_destinations,
            "top_ports": formatted_ports,
            "timeline": sorted_timeline
        },
        "packets": parsed_packets
    }
