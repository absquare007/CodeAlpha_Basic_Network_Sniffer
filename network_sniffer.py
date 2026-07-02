from scapy.all import *

packet_count = 0

def process_packet(packet):
    global packet_count
    packet_count += 1

    if packet.haslayer(IP):

        src = packet[IP].src
        dst = packet[IP].dst

        if packet.haslayer(TCP):
            protocol = "TCP"
        elif packet.haslayer(UDP):
            protocol = "UDP"
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
        else:
            protocol = "Other"

        print("\n" + "="*60)
        print(f"Packet Number  : {packet_count}")
        print(f"Source IP      : {src}")
        print(f"Destination IP : {dst}")
        print(f"Protocol       : {protocol}")

        if Raw in packet:
            try:
                payload = packet[Raw].load[:50]
                print(f"Payload        : {payload}")
            except:
                pass

sniff(prn=process_packet, count=20)