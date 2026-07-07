#!/usr/bin/env python3

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, get_if_list
from datetime import datetime
import argparse

# Simple counters for a summary at the end
stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0, "Total": 0}

def get_protocol_name(packet):
    if TCP in packet:
        return "TCP"
    elif UDP in packet:
        return "UDP"
    elif ICMP in packet:
        return "ICMP"
    else:
        return "Other"

def process_packet(packet):
    stats["Total"] += 1

    if IP not in packet:
        return  # Skip non-IP packets (e.g., ARP) for this basic version

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    proto = get_protocol_name(packet)
    stats[proto] += 1

    timestamp = datetime.now().strftime("%H:%M:%S")
    line = f"[{timestamp}] {src_ip} -> {dst_ip} | Protocol: {proto}"

    # Add port info for TCP/UDP
    if TCP in packet:
        line += f" | Src Port: {packet[TCP].sport} -> Dst Port: {packet[TCP].dport}"
        # Show TCP flags (SYN, ACK, FIN, etc.) - useful for spotting scans
        flags = packet[TCP].flags
        line += f" | Flags: {flags}"
    elif UDP in packet:
        line += f" | Src Port: {packet[UDP].sport} -> Dst Port: {packet[UDP].dport}"
    elif ICMP in packet:
        line += f" | Type: {packet[ICMP].type} Code: {packet[ICMP].code}"

    print(line)

    # Show a snippet of the payload if present (raw application data)
    if Raw in packet:
        payload = packet[Raw].load
        try:
            decoded = payload.decode('utf-8', errors='replace')
            snippet = decoded[:80].replace('\n', ' ').replace('\r', '')
            print(f"    Payload: {snippet}")
        except Exception:
            print(f"    Payload (hex): {payload[:40].hex()}")

def print_summary():
    print("\n" + "=" * 50)
    print("CAPTURE SUMMARY")
    print("=" * 50)
    for proto, count in stats.items():
        print(f"{proto}: {count}")
    print("=" * 50)

def main():
    parser = argparse.ArgumentParser(description="Basic Python Network Sniffer using Scapy")
    parser.add_argument("-i", "--interface", help="Network interface to sniff on (e.g., eth0)", default=None)
    parser.add_argument("-c", "--count", type=int, help="Number of packets to capture (0 = infinite)", default=0)
    parser.add_argument("-f", "--filter", help="BPF filter (e.g., 'tcp port 80')", default="")
    args = parser.parse_args()

    print("Available interfaces:", get_if_list())
    print(f"Starting capture on interface: {args.interface or 'default'}")
    print(f"Filter: {args.filter or 'None (capturing all traffic)'}")
    print("Press Ctrl+C to stop.\n")

    try:
        sniff(
            iface=args.interface,
            filter=args.filter if args.filter else None,
            prn=process_packet,
            count=args.count if args.count > 0 else 0,
            store=False
        )
    except KeyboardInterrupt:
        pass
    finally:
        print_summary()

if __name__ == "__main__":
    main()
