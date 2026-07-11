#!/usr/bin/env python3
"""
main_working.py
---------------
Equivalent of src/main_working.cpp (C++)

Single-threaded DPI engine:
  - Reads input PCAP
  - Maintains a flow table (FiveTuple → Flow)
  - Extracts SNI / HTTP Host / DNS
  - Applies blocking rules
  - Writes forwarded packets to output PCAP
  - Prints detailed processing report

Usage:
    python main_working.py <input.pcap> <output.pcap> [options]

Options:
    --block-ip <ip>        Block traffic from source IP
    --block-app <app>      Block application (YouTube, Facebook, etc.)
    --block-domain <dom>   Block domain (substring match)
"""

import sys
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Set

sys.path.insert(0, str(Path(__file__).parent))

from pcap_reader import PcapReader, PcapPacketHeader
from packet_parser import PacketParser
from sni_extractor import SNIExtractor, HTTPHostExtractor
from dpi_types import AppType, FiveTuple, app_type_to_string, sni_to_app_type


# ============================================================================
# Flow  (equivalent of local struct Flow in main_working.cpp)
# ============================================================================
@dataclass
class Flow:
    tuple:    FiveTuple = field(default_factory=FiveTuple)
    app_type: AppType   = AppType.UNKNOWN
    sni:      str       = ""
    packets:  int       = 0
    bytes_:   int       = 0
    blocked:  bool      = False


# ============================================================================
# BlockingRules  (equivalent of local class BlockingRules in main_working.cpp)
# ============================================================================
def _parse_ip(ip: str) -> int:
    parts = ip.split(".")
    result = 0
    for i, p in enumerate(parts):
        try:
            result |= (int(p) & 0xFF) << (i * 8)
        except ValueError:
            pass
    return result


class BlockingRules:
    def __init__(self):
        self.blocked_ips:     Set[int]     = set()
        self.blocked_apps:    Set[AppType] = set()
        self.blocked_domains: list         = []

    def block_ip(self, ip: str) -> None:
        self.blocked_ips.add(_parse_ip(ip))
        print(f"[Rules] Blocked IP: {ip}")

    def block_app(self, app: str) -> None:
        for i in range(int(AppType.APP_COUNT)):
            if app_type_to_string(AppType(i)) == app:
                self.blocked_apps.add(AppType(i))
                print(f"[Rules] Blocked app: {app}")
                return
        print(f"[Rules] Unknown app: {app}", file=sys.stderr)

    def block_domain(self, domain: str) -> None:
        self.blocked_domains.append(domain)
        print(f"[Rules] Blocked domain: {domain}")

    def is_blocked(self, src_ip: int, app: AppType, sni: str) -> bool:
        if src_ip in self.blocked_ips:
            return True
        if app in self.blocked_apps:
            return True
        for dom in self.blocked_domains:
            if dom in sni:
                return True
        return False


# ============================================================================
# printUsage  – matches void printUsage(const char*) in main_working.cpp
# ============================================================================
def print_usage(prog: str) -> None:
    print("""
DPI Engine - Deep Packet Inspection System
==========================================

Usage: """ + prog + """ <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block traffic from source IP
  --block-app <app>      Block application (YouTube, Facebook, etc.)
  --block-domain <dom>   Block domain (substring match)

Example:
  """ + prog + " capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50")


# ============================================================================
# main  – matches int main() in main_working.cpp
# ============================================================================
def main() -> int:
    if len(sys.argv) < 3:
        print_usage(sys.argv[0])
        return 1

    input_file  = sys.argv[1]
    output_file = sys.argv[2]

    rules = BlockingRules()

    i = 3
    while i < len(sys.argv):
        arg = sys.argv[i]
        if arg == "--block-ip" and i + 1 < len(sys.argv):
            i += 1
            rules.block_ip(sys.argv[i])
        elif arg == "--block-app" and i + 1 < len(sys.argv):
            i += 1
            rules.block_app(sys.argv[i])
        elif arg == "--block-domain" and i + 1 < len(sys.argv):
            i += 1
            rules.block_domain(sys.argv[i])
        i += 1

    print()
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                    DPI ENGINE v1.0                            ║")
    print("╚══════════════════════════════════════════════════════════════╝\n")

    # Open input
    reader = PcapReader()
    if not reader.open(input_file):
        return 1

    # Open output
    try:
        out_f = open(output_file, "wb")
    except OSError as exc:
        print(f"Error: Cannot open output file: {exc}", file=sys.stderr)
        return 1

    # Write PCAP global header to output
    out_f.write(reader.global_header.to_bytes())

    # Flow table and statistics
    flows: Dict[FiveTuple, Flow] = {}
    total_packets = 0
    forwarded     = 0
    dropped       = 0
    app_stats:    Dict[AppType, int] = {}

    print("[DPI] Processing packets...")

    for raw in reader:
        total_packets += 1

        parsed = PacketParser.parse(raw)
        if parsed is None:
            continue
        if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
            continue

        # Build five-tuple
        def _parse_ip_str(s):
            parts = s.split(".")
            r = 0
            for j, p in enumerate(parts):
                try:
                    r |= (int(p) & 0xFF) << (j * 8)
                except ValueError:
                    pass
            return r

        tuple_ = FiveTuple(
            src_ip   = _parse_ip_str(parsed.src_ip),
            dst_ip   = _parse_ip_str(parsed.dest_ip),
            src_port = parsed.src_port,
            dst_port = parsed.dest_port,
            protocol = parsed.protocol,
        )

        # Get or create flow
        if tuple_ not in flows:
            flows[tuple_] = Flow(tuple=tuple_)
        flow = flows[tuple_]
        flow.packets += 1
        flow.bytes_  += len(raw.data)

        # SNI extraction for HTTPS
        if (flow.app_type in (AppType.UNKNOWN, AppType.HTTPS) and
                not flow.sni and parsed.has_tcp and parsed.dest_port == 443):
            payload_offset = 14
            ip_ihl          = raw.data[14] & 0x0F
            payload_offset += ip_ihl * 4
            if payload_offset + 12 < len(raw.data):
                tcp_off        = (raw.data[payload_offset + 12] >> 4) & 0x0F
                payload_offset += tcp_off * 4
                if payload_offset < len(raw.data):
                    payload = raw.data[payload_offset:]
                    if len(payload) > 5:
                        sni = SNIExtractor.extract(payload, len(payload))
                        if sni:
                            flow.sni      = sni
                            flow.app_type = sni_to_app_type(sni)

        # HTTP Host extraction
        if (flow.app_type in (AppType.UNKNOWN, AppType.HTTP) and
                not flow.sni and parsed.has_tcp and parsed.dest_port == 80):
            payload_offset = 14
            ip_ihl          = raw.data[14] & 0x0F
            payload_offset += ip_ihl * 4
            if payload_offset + 12 < len(raw.data):
                tcp_off        = (raw.data[payload_offset + 12] >> 4) & 0x0F
                payload_offset += tcp_off * 4
                if payload_offset < len(raw.data):
                    payload = raw.data[payload_offset:]
                    host = HTTPHostExtractor.extract(payload, len(payload))
                    if host:
                        flow.sni      = host
                        flow.app_type = sni_to_app_type(host)

        # DNS classification
        if flow.app_type == AppType.UNKNOWN and (
                parsed.dest_port == 53 or parsed.src_port == 53):
            flow.app_type = AppType.DNS

        # Port-based fallback
        if flow.app_type == AppType.UNKNOWN:
            if parsed.dest_port == 443:
                flow.app_type = AppType.HTTPS
            elif parsed.dest_port == 80:
                flow.app_type = AppType.HTTP

        # Check blocking rules
        if not flow.blocked:
            flow.blocked = rules.is_blocked(tuple_.src_ip, flow.app_type, flow.sni)
            if flow.blocked:
                sni_info = f": {flow.sni}" if flow.sni else ""
                print(f"[BLOCKED] {parsed.src_ip} -> {parsed.dest_ip} "
                      f"({app_type_to_string(flow.app_type)}{sni_info})")

        # Update app statistics
        app_stats[flow.app_type] = app_stats.get(flow.app_type, 0) + 1

        # Forward or drop
        if flow.blocked:
            dropped += 1
        else:
            forwarded += 1
            pkt_hdr = PcapPacketHeader(
                ts_sec   = raw.header.ts_sec,
                ts_usec  = raw.header.ts_usec,
                incl_len = len(raw.data),
                orig_len = len(raw.data),
            )
            out_f.write(pkt_hdr.to_bytes())
            out_f.write(raw.data)

    reader.close()
    out_f.close()

    # ---- Print report ----
    print()
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                      PROCESSING REPORT                       ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print(f"║ Total Packets:      {total_packets:>10}                             ║")
    print(f"║ Forwarded:          {forwarded:>10}                             ║")
    print(f"║ Dropped:            {dropped:>10}                             ║")
    print(f"║ Active Flows:       {len(flows):>10}                             ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print("║                    APPLICATION BREAKDOWN                     ║")
    print("╠══════════════════════════════════════════════════════════════╣")

    sorted_apps = sorted(app_stats.items(), key=lambda x: x[1], reverse=True)
    for app, count in sorted_apps:
        pct     = 100.0 * count / total_packets if total_packets > 0 else 0
        bar     = "#" * int(pct / 5)
        print(f"║ {app_type_to_string(app):<15}{count:>8} {pct:5.1f}% {bar:<20}  ║")

    print("╚══════════════════════════════════════════════════════════════╝")

    # List unique SNIs
    print("\n[Detected Applications/Domains]")
    unique_snis: Dict[str, AppType] = {}
    for flow in flows.values():
        if flow.sni:
            unique_snis[flow.sni] = flow.app_type
    for sni, app in unique_snis.items():
        print(f"  - {sni} -> {app_type_to_string(app)}")

    print(f"\nOutput written to: {output_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
