"""
packet_parser.py
----------------
Equivalent of packet_parser.h + packet_parser.cpp (C++)

Parses raw Ethernet / IPv4 / TCP / UDP packet bytes into a structured
ParsedPacket.

Constants:
  TCPFlags   – SYN, ACK, FIN, RST, PSH, URG bitmasks
  Protocol   – ICMP=1, TCP=6, UDP=17
  EtherType  – IPv4=0x0800, IPv6=0x86DD, ARP=0x0806

Classes / dataclasses:
  ParsedPacket  – Human-readable parsed result
  PacketParser  – Static-method parser (parse, helpers)
"""

import struct
import sys
from dataclasses import dataclass, field
from typing import Optional

from pcap_reader import RawPacket


# ============================================================================
# Constants  (equivalents of C++ inline namespaces)
# ============================================================================
class TCPFlags:
    """Equivalent of namespace TCPFlags in packet_parser.h"""
    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20


class Protocol:
    """Equivalent of namespace Protocol in packet_parser.h"""
    ICMP = 1
    TCP  = 6
    UDP  = 17


class EtherType:
    """Equivalent of namespace EtherType in packet_parser.h"""
    IPv4 = 0x0800
    IPv6 = 0x86DD
    ARP  = 0x0806


# ============================================================================
# ParsedPacket  (matches C++ struct ParsedPacket)
# ============================================================================
@dataclass
class ParsedPacket:
    """Human-readable parsed packet. Equivalent of C++ struct ParsedPacket."""
    # Timestamps
    timestamp_sec:  int = 0
    timestamp_usec: int = 0

    # Ethernet layer
    src_mac:    str = ""
    dest_mac:   str = ""
    ether_type: int = 0

    # IP layer
    has_ip:     bool = False
    ip_version: int  = 0
    src_ip:     str  = ""
    dest_ip:    str  = ""
    protocol:   int  = 0   # TCP=6, UDP=17, ICMP=1
    ttl:        int  = 0

    # Transport layer
    has_tcp:    bool = False
    has_udp:    bool = False
    src_port:   int  = 0
    dest_port:  int  = 0

    # TCP-specific
    tcp_flags:  int = 0
    seq_number: int = 0
    ack_number: int = 0

    # Payload
    payload_length: int   = 0
    payload_data:   bytes = b""   # slice into original data (not a raw pointer)


# ============================================================================
# PacketParser  (matches C++ class PacketParser)
# ============================================================================
class PacketParser:
    """
    Static-method parser for raw Ethernet packets.
    Equivalent of C++ class PacketParser in packet_parser.h / packet_parser.cpp.
    """

    # ------------------------------------------------------------------
    # parse()  – matches static bool PacketParser::parse(RawPacket, ParsedPacket)
    # ------------------------------------------------------------------
    @staticmethod
    def parse(raw: RawPacket) -> Optional[ParsedPacket]:
        """
        Parse a RawPacket and return a ParsedPacket, or None on failure.
        Python version returns Optional instead of using output-parameter + bool.
        """
        parsed = ParsedPacket()
        parsed.timestamp_sec  = raw.header.ts_sec
        parsed.timestamp_usec = raw.header.ts_usec

        data   = raw.data
        length = len(data)
        offset = 0

        # --- Ethernet ---
        ok, offset = PacketParser._parse_ethernet(data, length, parsed, offset)
        if not ok:
            return None

        # --- IPv4 ---
        if parsed.ether_type == EtherType.IPv4:
            ok, offset = PacketParser._parse_ipv4(data, length, parsed, offset)
            if not ok:
                return None

            # --- TCP ---
            if parsed.protocol == Protocol.TCP:
                ok, offset = PacketParser._parse_tcp(data, length, parsed, offset)
                if not ok:
                    return None
            # --- UDP ---
            elif parsed.protocol == Protocol.UDP:
                ok, offset = PacketParser._parse_udp(data, length, parsed, offset)
                if not ok:
                    return None

        # Payload
        if offset < length:
            parsed.payload_length = length - offset
            parsed.payload_data   = data[offset:]
        else:
            parsed.payload_length = 0
            parsed.payload_data   = b""

        return parsed

    # ------------------------------------------------------------------
    # parseEthernet  – private
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_ethernet(data: bytes, length: int,
                        parsed: ParsedPacket, offset: int):
        ETH_HEADER_LEN = 14
        if length < ETH_HEADER_LEN:
            return False, offset

        # Destination MAC (bytes 0-5)
        parsed.dest_mac = PacketParser.mac_to_string(data[0:6])

        # Source MAC (bytes 6-11)
        parsed.src_mac = PacketParser.mac_to_string(data[6:12])

        # EtherType (bytes 12-13, big-endian)
        parsed.ether_type = struct.unpack_from(">H", data, 12)[0]

        return True, ETH_HEADER_LEN

    # ------------------------------------------------------------------
    # parseIPv4  – private
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_ipv4(data: bytes, length: int,
                    parsed: ParsedPacket, offset: int):
        MIN_IP_HDR = 20
        if length < offset + MIN_IP_HDR:
            return False, offset

        version_ihl     = data[offset]
        parsed.ip_version = (version_ihl >> 4) & 0x0F
        ihl               = version_ihl & 0x0F   # in 32-bit words

        if parsed.ip_version != 4:
            return False, offset

        ip_header_len = ihl * 4
        if ip_header_len < MIN_IP_HDR or length < offset + ip_header_len:
            return False, offset

        parsed.ttl      = data[offset + 8]
        parsed.protocol = data[offset + 9]

        # Source IP (bytes offset+12 .. offset+15)
        src_raw  = struct.unpack_from("<I", data, offset + 12)[0]
        dest_raw = struct.unpack_from("<I", data, offset + 16)[0]

        parsed.src_ip  = PacketParser.ip_to_string(src_raw)
        parsed.dest_ip = PacketParser.ip_to_string(dest_raw)
        parsed.has_ip  = True

        return True, offset + ip_header_len

    # ------------------------------------------------------------------
    # parseTCP  – private
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_tcp(data: bytes, length: int,
                   parsed: ParsedPacket, offset: int):
        MIN_TCP_HDR = 20
        if length < offset + MIN_TCP_HDR:
            return False, offset

        parsed.src_port  = struct.unpack_from(">H", data, offset)[0]
        parsed.dest_port = struct.unpack_from(">H", data, offset + 2)[0]
        parsed.seq_number = struct.unpack_from(">I", data, offset + 4)[0]
        parsed.ack_number = struct.unpack_from(">I", data, offset + 8)[0]

        data_offset = (data[offset + 12] >> 4) & 0x0F
        tcp_header_len = data_offset * 4
        parsed.tcp_flags = data[offset + 13]

        if tcp_header_len < MIN_TCP_HDR or length < offset + tcp_header_len:
            return False, offset

        parsed.has_tcp = True
        return True, offset + tcp_header_len

    # ------------------------------------------------------------------
    # parseUDP  – private
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_udp(data: bytes, length: int,
                   parsed: ParsedPacket, offset: int):
        UDP_HDR = 8
        if length < offset + UDP_HDR:
            return False, offset

        parsed.src_port  = struct.unpack_from(">H", data, offset)[0]
        parsed.dest_port = struct.unpack_from(">H", data, offset + 2)[0]
        parsed.has_udp   = True
        return True, offset + UDP_HDR

    # ------------------------------------------------------------------
    # Helper: macToString  – static
    # ------------------------------------------------------------------
    @staticmethod
    def mac_to_string(mac_bytes: bytes) -> str:
        """Equivalent of PacketParser::macToString()"""
        return ":".join(f"{b:02x}" for b in mac_bytes[:6])

    # ------------------------------------------------------------------
    # Helper: ipToString  – static
    # ------------------------------------------------------------------
    @staticmethod
    def ip_to_string(ip: int) -> str:
        """
        Convert a little-endian uint32 IP to dotted-decimal string.
        Equivalent of PacketParser::ipToString().
        """
        return (f"{ip & 0xFF}.{(ip >> 8) & 0xFF}."
                f"{(ip >> 16) & 0xFF}.{(ip >> 24) & 0xFF}")

    # ------------------------------------------------------------------
    # Helper: protocolToString  – static
    # ------------------------------------------------------------------
    @staticmethod
    def protocol_to_string(protocol: int) -> str:
        """Equivalent of PacketParser::protocolToString()"""
        _map = {
            Protocol.ICMP: "ICMP",
            Protocol.TCP:  "TCP",
            Protocol.UDP:  "UDP",
        }
        return _map.get(protocol, f"Unknown({protocol})")

    # ------------------------------------------------------------------
    # Helper: tcpFlagsToString  – static
    # ------------------------------------------------------------------
    @staticmethod
    def tcp_flags_to_string(flags: int) -> str:
        """Equivalent of PacketParser::tcpFlagsToString()"""
        parts = []
        if flags & TCPFlags.SYN: parts.append("SYN")
        if flags & TCPFlags.ACK: parts.append("ACK")
        if flags & TCPFlags.FIN: parts.append("FIN")
        if flags & TCPFlags.RST: parts.append("RST")
        if flags & TCPFlags.PSH: parts.append("PSH")
        if flags & TCPFlags.URG: parts.append("URG")
        return " ".join(parts) if parts else "none"
