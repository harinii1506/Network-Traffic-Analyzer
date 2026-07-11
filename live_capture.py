from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

# ---------------- Packet Counter ----------------
packet_count = 0

# ---------------- Header ----------------
print("=" * 140)
print(" " * 52 + "LIVE NETWORK TRAFFIC MONITOR")
print("=" * 140)

print(
    f"{'No':<6}"
    f"{'Time':<10}"
    f"{'Source IP':<18}"
    f"{'Destination IP':<18}"
    f"{'Protocol':<10}"
    f"{'Port':<8}"
    f"{'Payload / Information'}"
)

print("-" * 140)


# ---------------- Packet Processing ----------------
def packet_callback(packet):

    global packet_count

    # Ignore non-IP packets
    if IP not in packet:
        return

    # Count only displayed packets
    packet_count += 1

    current_time = datetime.now().strftime("%H:%M:%S")

    src = packet[IP].src
    dst = packet[IP].dst

    protocol = "OTHER"
    port = "-"
    info = "No Payload"

    # ---------------- TCP ----------------
    if TCP in packet:

        protocol = "TCP"
        port = packet[TCP].dport

        if port == 80:
            info = "HTTP Traffic"

        elif port == 443:
            info = "HTTPS Traffic"

        elif port == 21:
            info = "FTP Traffic"

        elif port == 22:
            info = "SSH Traffic"

        elif port == 23:
            info = "Telnet Traffic"

        elif port == 25:
            info = "SMTP Traffic"

        elif port == 110:
            info = "POP3 Traffic"

        elif port == 143:
            info = "IMAP Traffic"

        elif port == 445:
            info = "SMB Traffic"

        elif port == 3306:
            info = "MySQL Traffic"

        elif port == 3389:
            info = "RDP Traffic"

        elif Raw in packet:
            info = "TCP Payload"

        else:
            info = "TCP Packet"

    # ---------------- UDP ----------------
    elif UDP in packet:

        protocol = "UDP"
        port = packet[UDP].dport

        if port == 53:
            info = "DNS Query"

        elif port in [67, 68]:
            info = "DHCP Traffic"

        elif port == 69:
            info = "TFTP Traffic"

        elif port == 123:
            info = "NTP Traffic"

        elif port == 161:
            info = "SNMP Traffic"

        elif Raw in packet:
            info = "UDP Payload"

        else:
            info = "UDP Packet"

    # ---------------- ICMP ----------------
    elif ICMP in packet:

        protocol = "ICMP"
        info = "ICMP Packet"

    # ---------------- Other ----------------
    else:
        protocol = "OTHER"
        info = "Unknown Protocol"

    # ---------------- Display ----------------
    print(
        f"{packet_count:<6}"
        f"{current_time:<10}"
        f"{src:<18}"
        f"{dst:<18}"
        f"{protocol:<10}"
        f"{str(port):<8}"
        f"{info}"
    )


# ---------------- Start Capture ----------------
print("\nCapturing live packets... Press CTRL + C to stop.\n")

try:
    # Capture only IP packets
    sniff(filter="ip", prn=packet_callback, store=False)

except KeyboardInterrupt:

    print("\n")
    print("=" * 50)
    print("        PACKET CAPTURE STOPPED")
    print("=" * 50)
    print(f"Total Packets Captured : {packet_count}")
    print("=" * 50)