"""
types.py
--------
Equivalent of types.h + types.cpp (C++)

Defines all core data types:
  - FiveTuple        : Uniquely identifies a connection/flow
  - AppType          : Application classification enum
  - ConnectionState  : State machine for connections
  - PacketAction     : What to do with a packet
  - Connection       : Per-flow entry in the connection table
  - PacketJob        : Packet wrapper passed between threads
  - DPIStats         : Engine-wide statistics
"""

import struct
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional


# ============================================================================
# AppType Enum  (matches C++ enum class AppType)
# ============================================================================
class AppType(IntEnum):
    UNKNOWN    = 0
    HTTP       = 1
    HTTPS      = 2
    DNS        = 3
    TLS        = 4
    QUIC       = 5
    GOOGLE     = 6
    FACEBOOK   = 7
    YOUTUBE    = 8
    TWITTER    = 9
    INSTAGRAM  = 10
    NETFLIX    = 11
    AMAZON     = 12
    MICROSOFT  = 13
    APPLE      = 14
    WHATSAPP   = 15
    TELEGRAM   = 16
    TIKTOK     = 17
    SPOTIFY    = 18
    ZOOM       = 19
    DISCORD    = 20
    GITHUB     = 21
    CLOUDFLARE = 22
    APP_COUNT  = 23   # keep last


def app_type_to_string(app_type: AppType) -> str:
    """Equivalent of appTypeToString() in types.cpp"""
    _map = {
        AppType.UNKNOWN:    "Unknown",
        AppType.HTTP:       "HTTP",
        AppType.HTTPS:      "HTTPS",
        AppType.DNS:        "DNS",
        AppType.TLS:        "TLS",
        AppType.QUIC:       "QUIC",
        AppType.GOOGLE:     "Google",
        AppType.FACEBOOK:   "Facebook",
        AppType.YOUTUBE:    "YouTube",
        AppType.TWITTER:    "Twitter/X",
        AppType.INSTAGRAM:  "Instagram",
        AppType.NETFLIX:    "Netflix",
        AppType.AMAZON:     "Amazon",
        AppType.MICROSOFT:  "Microsoft",
        AppType.APPLE:      "Apple",
        AppType.WHATSAPP:   "WhatsApp",
        AppType.TELEGRAM:   "Telegram",
        AppType.TIKTOK:     "TikTok",
        AppType.SPOTIFY:    "Spotify",
        AppType.ZOOM:       "Zoom",
        AppType.DISCORD:    "Discord",
        AppType.GITHUB:     "GitHub",
        AppType.CLOUDFLARE: "Cloudflare",
    }
    return _map.get(app_type, "Unknown")


def sni_to_app_type(sni: str) -> AppType:
    """
    Map SNI / domain to an AppType.
    Equivalent of sniToAppType() in types.cpp.
    """
    if not sni:
        return AppType.UNKNOWN

    lower = sni.lower()

    # Google (check before YouTube to avoid short-circuit issues)
    if any(k in lower for k in ("google", "gstatic", "googleapis", "ggpht", "gvt1")):
        return AppType.GOOGLE

    # YouTube
    if any(k in lower for k in ("youtube", "ytimg", "youtu.be", "yt3.ggpht")):
        return AppType.YOUTUBE

    # Facebook / Meta
    if any(k in lower for k in ("facebook", "fbcdn", "fb.com", "fbsbx", "meta.com")):
        return AppType.FACEBOOK

    # Instagram (owned by Meta)
    if any(k in lower for k in ("instagram", "cdninstagram")):
        return AppType.INSTAGRAM

    # WhatsApp (owned by Meta)
    if any(k in lower for k in ("whatsapp", "wa.me")):
        return AppType.WHATSAPP

    # Twitter / X
    if any(k in lower for k in ("twitter", "twimg", "x.com", "t.co")):
        return AppType.TWITTER

    # Netflix
    if any(k in lower for k in ("netflix", "nflxvideo", "nflximg")):
        return AppType.NETFLIX

    # Amazon / AWS
    if any(k in lower for k in ("amazon", "amazonaws", "cloudfront", "aws")):
        return AppType.AMAZON

    # Microsoft
    if any(k in lower for k in ("microsoft", "msn.com", "office", "azure",
                                 "live.com", "outlook", "bing")):
        return AppType.MICROSOFT

    # Apple
    if any(k in lower for k in ("apple", "icloud", "mzstatic", "itunes")):
        return AppType.APPLE

    # Telegram
    if any(k in lower for k in ("telegram", "t.me")):
        return AppType.TELEGRAM

    # TikTok
    if any(k in lower for k in ("tiktok", "tiktokcdn", "musical.ly", "bytedance")):
        return AppType.TIKTOK

    # Spotify
    if any(k in lower for k in ("spotify", "scdn.co")):
        return AppType.SPOTIFY

    # Zoom
    if "zoom" in lower:
        return AppType.ZOOM

    # Discord
    if any(k in lower for k in ("discord", "discordapp")):
        return AppType.DISCORD

    # GitHub
    if any(k in lower for k in ("github", "githubusercontent")):
        return AppType.GITHUB

    # Cloudflare
    if any(k in lower for k in ("cloudflare", "cf-")):
        return AppType.CLOUDFLARE

    # SNI present but not recognised → still HTTPS
    return AppType.HTTPS


# ============================================================================
# ConnectionState Enum  (matches C++ enum class ConnectionState)
# ============================================================================
class ConnectionState(IntEnum):
    NEW         = 0
    ESTABLISHED = 1
    CLASSIFIED  = 2
    BLOCKED     = 3
    CLOSED      = 4


# ============================================================================
# PacketAction Enum  (matches C++ enum class PacketAction)
# ============================================================================
class PacketAction(IntEnum):
    FORWARD  = 0   # Send to internet
    DROP     = 1   # Block / drop
    INSPECT  = 2   # Needs further inspection
    LOG_ONLY = 3   # Forward but log


# ============================================================================
# FiveTuple  (matches C++ struct FiveTuple)
# ============================================================================
@dataclass
class FiveTuple:
    """Uniquely identifies a network flow."""
    src_ip:   int = 0   # uint32
    dst_ip:   int = 0   # uint32
    src_port: int = 0   # uint16
    dst_port: int = 0   # uint16
    protocol: int = 0   # uint8  (TCP=6, UDP=17)

    def __eq__(self, other) -> bool:
        if not isinstance(other, FiveTuple):
            return NotImplemented
        return (self.src_ip == other.src_ip and
                self.dst_ip == other.dst_ip and
                self.src_port == other.src_port and
                self.dst_port == other.dst_port and
                self.protocol == other.protocol)

    def __hash__(self) -> int:
        """Equivalent of FiveTupleHash in types.h"""
        h = 0
        GOLDEN = 0x9e3779b9
        MASK   = 0xFFFF_FFFF_FFFF_FFFF   # 64-bit mask

        def combine(h: int, v: int) -> int:
            return (h ^ (v + GOLDEN + (h << 6) + (h >> 2))) & MASK

        h = combine(h, self.src_ip  & 0xFFFF_FFFF)
        h = combine(h, self.dst_ip  & 0xFFFF_FFFF)
        h = combine(h, self.src_port & 0xFFFF)
        h = combine(h, self.dst_port & 0xFFFF)
        h = combine(h, self.protocol & 0xFF)
        return h

    def reverse(self) -> "FiveTuple":
        """Create reverse tuple for bidirectional flow matching."""
        return FiveTuple(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            protocol=self.protocol,
        )

    def to_string(self) -> str:
        """Equivalent of FiveTuple::toString() in types.cpp"""
        proto_str = "TCP" if self.protocol == 6 else ("UDP" if self.protocol == 17 else "?")
        return (f"{_uint32_to_ip(self.src_ip)}:{self.src_port} -> "
                f"{_uint32_to_ip(self.dst_ip)}:{self.dst_port} ({proto_str})")


def _uint32_to_ip(ip: int) -> str:
    """Convert uint32 IP (little-endian stored) to dotted-decimal string."""
    return (f"{ip & 0xFF}.{(ip >> 8) & 0xFF}."
            f"{(ip >> 16) & 0xFF}.{(ip >> 24) & 0xFF}")


# ============================================================================
# Connection  (matches C++ struct Connection)
# ============================================================================
@dataclass
class Connection:
    """Per-flow tracked entry."""
    tuple:        FiveTuple         = field(default_factory=FiveTuple)
    state:        ConnectionState   = ConnectionState.NEW
    app_type:     AppType           = AppType.UNKNOWN
    sni:          str               = ""

    packets_in:   int = 0
    packets_out:  int = 0
    bytes_in:     int = 0
    bytes_out:    int = 0

    first_seen:   float = field(default_factory=time.monotonic)
    last_seen:    float = field(default_factory=time.monotonic)

    action:       PacketAction = PacketAction.FORWARD

    # TCP state tracking
    syn_seen:     bool = False
    syn_ack_seen: bool = False
    fin_seen:     bool = False


# ============================================================================
# PacketJob  (matches C++ struct PacketJob)
# ============================================================================
@dataclass
class PacketJob:
    """Packet wrapper passed between pipeline stages."""
    packet_id:        int            = 0
    tuple:            FiveTuple      = field(default_factory=FiveTuple)
    data:             bytes          = b""
    eth_offset:       int            = 0
    ip_offset:        int            = 0
    transport_offset: int            = 0
    payload_offset:   int            = 0
    payload_length:   int            = 0
    tcp_flags:        int            = 0   # uint8

    # Timestamps
    ts_sec:           int            = 0
    ts_usec:          int            = 0

    @property
    def payload_data(self) -> bytes:
        """Equivalent of C++ payload_data pointer."""
        if self.payload_length == 0 or self.payload_offset >= len(self.data):
            return b""
        return self.data[self.payload_offset: self.payload_offset + self.payload_length]


# ============================================================================
# DPIStats  (matches C++ struct DPIStats)
# ============================================================================
import threading

class DPIStats:
    """Thread-safe statistics container. Equivalent of C++ DPIStats."""

    def __init__(self):
        self._lock = threading.Lock()
        self.total_packets    = 0
        self.total_bytes      = 0
        self.forwarded_packets = 0
        self.dropped_packets  = 0
        self.tcp_packets      = 0
        self.udp_packets      = 0
        self.other_packets    = 0
        self.active_connections = 0

    def increment(self, field: str, amount: int = 1):
        with self._lock:
            setattr(self, field, getattr(self, field) + amount)

    def load(self, field: str) -> int:
        with self._lock:
            return getattr(self, field)
