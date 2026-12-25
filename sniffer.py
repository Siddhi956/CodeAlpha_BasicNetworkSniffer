
from scapy.all import sniff, IP, TCP, UDP, ICMP
import csv

print("====================================")
print("       BASIC NETWORK SNIFFER")
print("====================================")

tcp_count = 0
udp_count = 0
icmp_count = 0
other_count = 0

# Create CSV file
csv_file = open("packet_data.csv", "w", newline="")
writer = csv.writer(csv_file)

# Write column headings
writer.writerow([
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Packet Length"
])


def analyze_packet(packet):
    global tcp_count, udp_count, icmp_count, other_count

    if IP in packet:

        source = packet[IP].src
        destination = packet[IP].dst

        source_port = ""
        destination_port = ""

        if TCP in packet:
            protocol = "TCP"
            tcp_count += 1
            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport

        elif UDP in packet:
            protocol = "UDP"
            udp_count += 1
            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport

        elif ICMP in packet:
            protocol = "ICMP"
            icmp_count += 1

        else:
            protocol = "Other"
            other_count += 1

        packet_length = len(packet)

        print("\nSource IP       :", source)
        print("Destination IP  :", destination)
        print("Protocol        :", protocol)

        if source_port != "":
            print("Source Port     :", source_port)
            print("Destination Port:", destination_port)

        print("Packet Length   :", packet_length, "bytes")
        print("------------------------------------")

        # Save packet details to CSV
        writer.writerow([
            source,
            destination,
            protocol,
            source_port,
            destination_port,
            packet_length
        ])


print("Starting packet capture...")

try:
    sniff(prn=analyze_packet, count=10)

finally:
    csv_file.close()

print("\n====================================")
print("          PACKET SUMMARY")
print("====================================")
print("TCP Packets  :", tcp_count)
print("UDP Packets  :", udp_count)
print("ICMP Packets :", icmp_count)
print("Other Packets:", other_count)
print("Total IP Packets:", tcp_count + udp_count + icmp_count + other_count)
print("====================================")

print("Packet details saved in packet_data.csv")
print("Packet capture completed!")
