from pydantic import BaseModel
from typing import Optional, List, Dict, Any

class PacketDetail(BaseModel):
    id: int
    time: str
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    length: int
    payload_preview: str
    hexdump: str
    layers: List[str]
    headers: Dict[str, Any]
    payload_ascii: str
    tcp_flags: Optional[str] = None
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None

class ProtocolStats(BaseModel):
    TCP: int = 0
    UDP: int = 0
    ICMP: int = 0
    HTTP: int = 0
    OTHER: int = 0

class IPCount(BaseModel):
    ip: str
    count: int

class PortCount(BaseModel):
    port: int
    count: int

class TimelinePoint(BaseModel):
    time: str  # HH:MM:SS
    packets: int

class TrafficStats(BaseModel):
    total_packets: int
    protocol_distribution: ProtocolStats
    top_sources: List[IPCount]
    top_destinations: List[IPCount]
    top_ports: List[PortCount]
    timeline: List[TimelinePoint]
    avg_packet_size: float = 0.0
    bandwidth_bytes: int = 0
    dns_query_count: int = 0
    http_request_count: int = 0

class CaptureStatus(BaseModel):
    running: bool
    packet_count: int
    active_connections: int
    interface: Optional[str] = None

class InterfaceInfo(BaseModel):
    name: str
    description: str

class ThreatAlert(BaseModel):
    id: int
    time: str
    timestamp: float
    source: str
    destination: str
    severity: str
    title: str
    description: str

