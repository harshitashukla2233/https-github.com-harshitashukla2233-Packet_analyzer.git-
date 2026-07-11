#!/usr/bin/env python3
"""
main_simple.py
--------------
Equivalent of src/main_simple.cpp (C++)

Simple single-threaded test:
  - Opens a PCAP file
  - Parses packets
  - Tries TLS SNI extraction on port-443 TCP packets
  - Prints per-packet one-liner with optional SNI

Usage:
    python main_simple.py <pcap_file>
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from pcap_reader import PcapReader
from packet_parser import PacketParser
from sni_extractor import SNIExtractor


def main() -> int:
    """Equivalent of main() in main_simple.cpp"""
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <pcap_file>", file=sys.stderr)
        return 1

    reader = PcapReader()
    if not reader.open(sys.argv[1]):
        return 1

    count     = 0
    tls_count = 0

    print("Processing packets...")

    for raw in reader:
        count += 1

        parsed = PacketParser.parse(raw)
        if parsed is None:
            continue
        if not parsed.has_ip:
            continue

        line = (f"Packet {count}: "
                f"{parsed.src_ip}:{parsed.src_port} -> "
                f"{parsed.dest_ip}:{parsed.dest_port}")

        # Try SNI extraction for HTTPS packets
        if parsed.has_tcp and parsed.dest_port == 443 and parsed.payload_length > 0:
            # Calculate payload offset (same logic as C++)
            payload_offset = 14   # Ethernet
            ip_ihl          = raw.data[14] & 0x0F
            payload_offset += ip_ihl * 4

            if payload_offset + 12 < len(raw.data):
                tcp_off        = (raw.data[payload_offset + 12] >> 4) & 0x0F
                payload_offset += tcp_off * 4

                if payload_offset < len(raw.data):
                    payload     = raw.data[payload_offset:]
                    payload_len = len(payload)
                    sni = SNIExtractor.extract(payload, payload_len)
                    if sni:
                        line += f" [SNI: {sni}]"
                        tls_count += 1

        print(line)

    print(f"\nTotal packets: {count}")
    print(f"SNI extracted: {tls_count}")

    reader.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
