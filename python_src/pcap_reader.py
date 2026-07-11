"""
pcap_reader.py
--------------
Equivalent of pcap_reader.h + pcap_reader.cpp (C++)

Reads raw binary .pcap files without any external library (pure Python).

Exported classes / dataclasses:
  - PcapGlobalHeader  : 24-byte PCAP file header
  - PcapPacketHeader  : 16-byte per-packet header
  - RawPacket         : One captured packet (header + data bytes)
  - PcapReader        : File reader (open / readNextPacket / close)
"""

import struct
import sys
from dataclasses import dataclass, field
from typing import Optional


# PCAP magic numbers
PCAP_MAGIC_NATIVE  = 0xa1b2c3d4   # native byte-order
PCAP_MAGIC_SWAPPED = 0xd4c3b2a1   # swapped byte-order


# ============================================================================
# PcapGlobalHeader  (matches C++ struct PcapGlobalHeader)
# ============================================================================
@dataclass
class PcapGlobalHeader:
    """24-byte PCAP file global header."""
    magic_number:   int = 0   # uint32
    version_major:  int = 0   # uint16
    version_minor:  int = 0   # uint16
    thiszone:       int = 0   # int32  (GMT offset)
    sigfigs:        int = 0   # uint32
    snaplen:        int = 0   # uint32 (max captured length)
    network:        int = 0   # uint32 (data-link type; 1 = Ethernet)

    # Struct format (little-endian native read, swap later if needed)
    _STRUCT = struct.Struct("<IHHiIII")   # 24 bytes total

    @classmethod
    def from_bytes(cls, data: bytes) -> "PcapGlobalHeader":
        fields = cls._STRUCT.unpack(data[:24])
        return cls(*fields)

    def to_bytes(self) -> bytes:
        return self._STRUCT.pack(
            self.magic_number, self.version_major, self.version_minor,
            self.thiszone, self.sigfigs, self.snaplen, self.network
        )


# ============================================================================
# PcapPacketHeader  (matches C++ struct PcapPacketHeader)
# ============================================================================
@dataclass
class PcapPacketHeader:
    """16-byte per-packet header stored before each packet's data."""
    ts_sec:   int = 0   # uint32 – timestamp seconds
    ts_usec:  int = 0   # uint32 – timestamp microseconds
    incl_len: int = 0   # uint32 – bytes saved in file
    orig_len: int = 0   # uint32 – original packet length

    _STRUCT = struct.Struct("<IIII")   # 16 bytes

    @classmethod
    def from_bytes(cls, data: bytes, little_endian: bool = True) -> "PcapPacketHeader":
        fmt = "<IIII" if little_endian else ">IIII"
        fields = struct.unpack(fmt, data[:16])
        return cls(*fields)

    def to_bytes(self, little_endian: bool = True) -> bytes:
        fmt = "<IIII" if little_endian else ">IIII"
        return struct.pack(fmt, self.ts_sec, self.ts_usec,
                           self.incl_len, self.orig_len)


# ============================================================================
# RawPacket  (matches C++ struct RawPacket)
# ============================================================================
@dataclass
class RawPacket:
    """A single raw captured packet."""
    header: PcapPacketHeader = field(default_factory=PcapPacketHeader)
    data:   bytes            = b""


# ============================================================================
# PcapReader  (matches C++ class PcapReader)
# ============================================================================
class PcapReader:
    """
    Reads .pcap files packet by packet.
    Equivalent of C++ class PcapReader in pcap_reader.h / pcap_reader.cpp.
    """

    def __init__(self):
        self._file        = None
        self._global_hdr  = PcapGlobalHeader()
        self._swap        = False   # needs_byte_swap_

    # ------------------------------------------------------------------
    # open()  – matches bool PcapReader::open(const std::string& filename)
    # ------------------------------------------------------------------
    def open(self, filename: str) -> bool:
        self.close()

        try:
            self._file = open(filename, "rb")
        except OSError as exc:
            print(f"Error: Could not open file: {filename}", file=sys.stderr)
            return False

        # Read global header (24 bytes)
        raw_hdr = self._file.read(24)
        if len(raw_hdr) < 24:
            print("Error: Could not read PCAP global header", file=sys.stderr)
            self.close()
            return False

        magic = struct.unpack_from("<I", raw_hdr)[0]

        if magic == PCAP_MAGIC_NATIVE:
            self._swap = False
            self._global_hdr = PcapGlobalHeader.from_bytes(raw_hdr)
        elif magic == PCAP_MAGIC_SWAPPED:
            self._swap = True
            # Parse fields in big-endian
            fields = struct.unpack(">IHHiIII", raw_hdr)
            self._global_hdr = PcapGlobalHeader(*fields)
        else:
            print(f"Error: Invalid PCAP magic number: 0x{magic:08x}", file=sys.stderr)
            self.close()
            return False

        print(f"Opened PCAP file: {filename}")
        print(f"  Version: {self._global_hdr.version_major}.{self._global_hdr.version_minor}")
        print(f"  Snaplen: {self._global_hdr.snaplen} bytes")
        link_str = " (Ethernet)" if self._global_hdr.network == 1 else ""
        print(f"  Link type: {self._global_hdr.network}{link_str}")
        return True

    # ------------------------------------------------------------------
    # close()  – matches void PcapReader::close()
    # ------------------------------------------------------------------
    def close(self):
        if self._file is not None:
            self._file.close()
            self._file = None
        self._swap = False

    # ------------------------------------------------------------------
    # readNextPacket()  – matches bool PcapReader::readNextPacket(RawPacket&)
    # ------------------------------------------------------------------
    def read_next_packet(self) -> Optional[RawPacket]:
        """
        Returns the next RawPacket, or None on EOF / error.
        Replaces the C++ readNextPacket(RawPacket& packet) → bool pattern.
        """
        if self._file is None:
            return None

        # Read packet header (16 bytes)
        raw_hdr = self._file.read(16)
        if len(raw_hdr) < 16:
            return None   # EOF or error

        fmt = ">IIII" if self._swap else "<IIII"
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(fmt, raw_hdr)

        # Sanity-check length
        if incl_len > self._global_hdr.snaplen or incl_len > 65535:
            print(f"Error: Invalid packet length: {incl_len}", file=sys.stderr)
            return None

        # Read packet data
        data = self._file.read(incl_len)
        if len(data) < incl_len:
            print("Error: Could not read packet data", file=sys.stderr)
            return None

        hdr = PcapPacketHeader(ts_sec=ts_sec, ts_usec=ts_usec,
                               incl_len=incl_len, orig_len=orig_len)
        return RawPacket(header=hdr, data=data)

    # ------------------------------------------------------------------
    # Property accessors
    # ------------------------------------------------------------------
    @property
    def global_header(self) -> PcapGlobalHeader:
        """Equivalent of getGlobalHeader()"""
        return self._global_hdr

    @property
    def is_open(self) -> bool:
        return self._file is not None

    @property
    def needs_byte_swap(self) -> bool:
        return self._swap

    # Context-manager support (Pythonic, no C++ equivalent)
    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def __iter__(self):
        """Iterate over all packets (Pythonic convenience)."""
        while True:
            pkt = self.read_next_packet()
            if pkt is None:
                break
            yield pkt
