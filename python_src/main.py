#!/usr/bin/env python3
"""
main.py
-------
Equivalent of src/main.cpp (C++)

Simple single-threaded packet viewer.
Reads a .pcap file, parses each packet, and prints a human-readable summary.

Usage:
    python main.py <pcap_file> [max_packets]
"""

import sys
import datetime
from pathlib import Path

# Allow running from the python_src/ directory or from the repo root
sys.path.insert(0, str(Path(__file__).parent))

from pcap_reader import PcapReader
from packet_parser import PacketParser, Protocol, EtherType, TCPFlags


# ============================================================================
# printPacketSummary  – matches void printPacketSummary(const ParsedPacket&, int)
# ============================================================================
def print_packet_summary(pkt, packet_num: int) -> None:
    """Equivalent of printPacketSummary() in main.cpp"""
    # Format timestamp
    ts = datetime.datetime.fromtimestamp(pkt.timestamp_sec)
    ts_str = ts.strftime("%Y-%m-%d %H:%M:%S")

    print(f"\n========== Packet #{packet_num} ==========")
    print(f"Time: {ts_str}.{pkt.timestamp_usec:06d}")

    # Ethernet layer
    print("\n[Ethernet]")
    print(f"  Source MAC:      {pkt.src_mac}")
    print(f"  Destination MAC: {pkt.dest_mac}")
    ether_type_str = ""
    if pkt.ether_type == EtherType.IPv4:
        ether_type_str = " (IPv4)"
    elif pkt.ether_type == EtherType.IPv6:
        ether_type_str = " (IPv6)"
    elif pkt.ether_type == EtherType.ARP:
        ether_type_str = " (ARP)"
    print(f"  EtherType:       0x{pkt.ether_type:04x}{ether_type_str}")

    # IP layer
    if pkt.has_ip:
        print(f"\n[IPv{pkt.ip_version}]")
        print(f"  Source IP:      {pkt.src_ip}")
        print(f"  Destination IP: {pkt.dest_ip}")
        print(f"  Protocol:       {PacketParser.protocol_to_string(pkt.protocol)}")
        print(f"  TTL:            {pkt.ttl}")

    # TCP layer
    if pkt.has_tcp:
        print("\n[TCP]")
        print(f"  Source Port:      {pkt.src_port}")
        print(f"  Destination Port: {pkt.dest_port}")
        print(f"  Sequence Number:  {pkt.seq_number}")
        print(f"  Ack Number:       {pkt.ack_number}")
        print(f"  Flags:            {PacketParser.tcp_flags_to_string(pkt.tcp_flags)}")

    # UDP layer
    if pkt.has_udp:
        print("\n[UDP]")
        print(f"  Source Port:      {pkt.src_port}")
        print(f"  Destination Port: {pkt.dest_port}")

    # Payload
    if pkt.payload_length > 0:
        print("\n[Payload]")
        print(f"  Length: {pkt.payload_length} bytes")
        preview_len = min(pkt.payload_length, 32)
        preview = " ".join(f"{b:02x}" for b in pkt.payload_data[:preview_len])
        suffix  = " ..." if pkt.payload_length > 32 else ""
        print(f"  Preview: {preview}{suffix}")


# ============================================================================
# printUsage  – matches void printUsage(const char*)
# ============================================================================
def print_usage(program: str) -> None:
    """Equivalent of printUsage() in main.cpp"""
    print(f"Usage: {program} <pcap_file> [max_packets]")
    print()
    print("Arguments:")
    print("  pcap_file   - Path to a .pcap file captured by Wireshark")
    print("  max_packets - (Optional) Maximum number of packets to display")
    print()
    print("Example:")
    print(f"  {program} capture.pcap")
    print(f"  {program} capture.pcap 10")


# ============================================================================
# main  – matches int main(int argc, char* argv[])
# ============================================================================
def main() -> int:
    """Equivalent of main() in main.cpp"""
    print("====================================")
    print("     Packet Analyzer v1.0")
    print("====================================\n")

    if len(sys.argv) < 2:
        print_usage(sys.argv[0])
        return 1

    filename    = sys.argv[1]
    max_packets = -1   # -1 means no limit

    if len(sys.argv) >= 3:
        try:
            max_packets = int(sys.argv[2])
        except ValueError:
            print(f"Error: max_packets must be an integer", file=sys.stderr)
            return 1

    # Open the PCAP file
    reader = PcapReader()
    if not reader.open(filename):
        return 1

    print("\n--- Reading packets ---")

    packet_count = 0
    parse_errors  = 0

    for raw_packet in reader:
        packet_count += 1

        parsed = PacketParser.parse(raw_packet)
        if parsed is not None:
            print_packet_summary(parsed, packet_count)
        else:
            print(f"Warning: Failed to parse packet #{packet_count}", file=sys.stderr)
            parse_errors += 1

        # Check packet limit
        if max_packets > 0 and packet_count >= max_packets:
            print(f"\n(Stopped after {max_packets} packets)")
            break

    # Summary
    print("\n====================================")
    print("Summary:")
    print(f"  Total packets read:  {packet_count}")
    print(f"  Parse errors:        {parse_errors}")
    print("====================================")

    reader.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
