from scapy.all import rdpcap, IP, TCP, UDP, ICMP
from collections import Counter

PCAP_FILE = "capture.pcapng"

packets = rdpcap(PCAP_FILE)

protocol_count = Counter()
source_ips = Counter()
destination_ips = Counter()
destination_ports = Counter()

for packet in packets:

    if IP not in packet:
        continue

    source_ips[packet[IP].src] += 1
    destination_ips[packet[IP].dst] += 1

    if TCP in packet:
        protocol_count["TCP"] += 1
        destination_ports[packet[TCP].dport] += 1

    elif UDP in packet:
        protocol_count["UDP"] += 1
        destination_ports[packet[UDP].dport] += 1

    elif ICMP in packet:
        protocol_count["ICMP"] += 1

    else:
        protocol_count["OTHER"] += 1

print("\n==================== PCAP ANALYSIS REPORT ====================\n")

print("Total Packets :", len(packets))

print("\nProtocol Statistics")
print("------------------------------")
for protocol, count in protocol_count.items():
    print(f"{protocol:<10}: {count}")

print("\nTop Source IP Addresses")
print("------------------------------")
for ip, count in source_ips.most_common(5):
    print(f"{ip:<18} {count}")

print("\nTop Destination IP Addresses")
print("------------------------------")
for ip, count in destination_ips.most_common(5):
    print(f"{ip:<18} {count}")

print("\nTop Destination Ports")
print("------------------------------")
for port, count in destination_ports.most_common(5):
    print(f"Port {port:<5} : {count}")

print("\n==================== END OF REPORT ====================")