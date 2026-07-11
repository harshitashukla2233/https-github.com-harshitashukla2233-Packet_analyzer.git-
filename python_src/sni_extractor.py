"""
sni_extractor.py
----------------
Equivalent of sni_extractor.h + sni_extractor.cpp (C++)

Three protocol-level extractors:
  SNIExtractor       – TLS ClientHello SNI (Server Name Indication)
  HTTPHostExtractor  – HTTP Host: header
  DNSExtractor       – DNS query domain name
  QUICSNIExtractor   – Simplified QUIC Initial packet SNI search
"""

import struct
from typing import Optional


# ============================================================================
# TLS / SNI constants
# ============================================================================
_CONTENT_TYPE_HANDSHAKE   = 0x16
_HANDSHAKE_CLIENT_HELLO   = 0x01
_EXTENSION_SNI            = 0x0000
_SNI_TYPE_HOSTNAME        = 0x00


# ============================================================================
# SNIExtractor  (matches C++ class SNIExtractor)
# ============================================================================
class SNIExtractor:
    """
    Extract the SNI (Server Name Indication) from a TLS ClientHello.
    Equivalent of C++ class SNIExtractor in sni_extractor.h / sni_extractor.cpp.
    """

    @staticmethod
    def _read_uint16_be(data: bytes, offset: int) -> int:
        """Equivalent of readUint16BE()"""
        return struct.unpack_from(">H", data, offset)[0]

    @staticmethod
    def _read_uint24_be(data: bytes, offset: int) -> int:
        """Equivalent of readUint24BE()"""
        return (data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2]

    @classmethod
    def is_tls_client_hello(cls, payload: bytes, length: int) -> bool:
        """Equivalent of isTLSClientHello()"""
        if length < 9:
            return False
        if payload[0] != _CONTENT_TYPE_HANDSHAKE:
            return False
        version = cls._read_uint16_be(payload, 1)
        if version < 0x0300 or version > 0x0304:
            return False
        record_length = cls._read_uint16_be(payload, 3)
        if record_length > length - 5:
            return False
        if payload[5] != _HANDSHAKE_CLIENT_HELLO:
            return False
        return True

    @classmethod
    def extract(cls, payload: bytes, length: int) -> Optional[str]:
        """
        Extract SNI string from TLS ClientHello payload.
        Returns None if not found / not a ClientHello.
        Equivalent of std::optional<std::string> SNIExtractor::extract().
        """
        if not cls.is_tls_client_hello(payload, length):
            return None

        try:
            offset = 5   # Skip TLS record header

            # Handshake header: type(1) + length(3)
            handshake_length = cls._read_uint24_be(payload, offset + 1)
            offset += 4

            # Client Hello body
            # Client version (2 bytes)
            offset += 2
            # Random (32 bytes)
            offset += 32

            # Session ID
            if offset >= length:
                return None
            session_id_length = payload[offset]
            offset += 1 + session_id_length

            # Cipher suites
            if offset + 2 > length:
                return None
            cipher_suites_length = cls._read_uint16_be(payload, offset)
            offset += 2 + cipher_suites_length

            # Compression methods
            if offset >= length:
                return None
            compression_length = payload[offset]
            offset += 1 + compression_length

            # Extensions
            if offset + 2 > length:
                return None
            extensions_length = cls._read_uint16_be(payload, offset)
            offset += 2

            extensions_end = min(offset + extensions_length, length)

            # Parse extensions to find SNI (type 0x0000)
            while offset + 4 <= extensions_end:
                ext_type   = cls._read_uint16_be(payload, offset)
                ext_length = cls._read_uint16_be(payload, offset + 2)
                offset += 4

                if offset + ext_length > extensions_end:
                    break

                if ext_type == _EXTENSION_SNI:
                    # SNI list length (2) + SNI type (1) + SNI length (2) + value
                    if ext_length < 5:
                        break
                    sni_list_length = cls._read_uint16_be(payload, offset)
                    if sni_list_length < 3:
                        break
                    sni_type   = payload[offset + 2]
                    sni_length = cls._read_uint16_be(payload, offset + 3)

                    if sni_type != _SNI_TYPE_HOSTNAME:
                        break
                    if sni_length > ext_length - 5:
                        break

                    sni = payload[offset + 5: offset + 5 + sni_length].decode(
                        "ascii", errors="replace"
                    )
                    return sni

                offset += ext_length

        except (IndexError, struct.error):
            pass

        return None


# ============================================================================
# HTTPHostExtractor  (matches C++ class HTTPHostExtractor)
# ============================================================================
class HTTPHostExtractor:
    """
    Extract the HTTP Host header value from a raw HTTP request payload.
    Equivalent of C++ class HTTPHostExtractor in sni_extractor.cpp.
    """

    _HTTP_METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI")

    @classmethod
    def is_http_request(cls, payload: bytes, length: int) -> bool:
        """Equivalent of isHTTPRequest()"""
        if length < 4:
            return False
        return any(payload[:4] == m for m in cls._HTTP_METHODS)

    @classmethod
    def extract(cls, payload: bytes, length: int) -> Optional[str]:
        """
        Extract hostname from HTTP Host: header.
        Equivalent of std::optional<std::string> HTTPHostExtractor::extract().
        """
        if not cls.is_http_request(payload, length):
            return None

        try:
            # Search byte by byte for "Host:" (case-insensitive)
            for i in range(length - 6):
                if (payload[i] in (ord('H'), ord('h')) and
                        payload[i + 1] in (ord('o'), ord('O')) and
                        payload[i + 2] in (ord('s'), ord('S')) and
                        payload[i + 3] in (ord('t'), ord('T')) and
                        payload[i + 4] == ord(':')):

                    # Skip "Host:" and optional whitespace
                    start = i + 5
                    while start < length and payload[start] in (ord(' '), ord('\t')):
                        start += 1

                    # Find end of line
                    end = start
                    while end < length and payload[end] not in (ord('\r'), ord('\n')):
                        end += 1

                    if end > start:
                        host = payload[start:end].decode("ascii", errors="replace")
                        # Remove port if present
                        colon_pos = host.find(':')
                        if colon_pos != -1:
                            host = host[:colon_pos]
                        return host

        except (IndexError, UnicodeDecodeError):
            pass

        return None


# ============================================================================
# DNSExtractor  (matches C++ class DNSExtractor)
# ============================================================================
class DNSExtractor:
    """
    Extract the queried domain name from a DNS query payload.
    Equivalent of C++ class DNSExtractor in sni_extractor.cpp.
    """

    @staticmethod
    def is_dns_query(payload: bytes, length: int) -> bool:
        """Equivalent of isDNSQuery()"""
        if length < 12:
            return False
        # QR bit (bit 7 of byte 2) must be 0 for a query
        if payload[2] & 0x80:
            return False
        # QDCOUNT > 0
        qdcount = (payload[4] << 8) | payload[5]
        return qdcount > 0

    @classmethod
    def extract_query(cls, payload: bytes, length: int) -> Optional[str]:
        """
        Extract queried domain from DNS packet.
        Equivalent of std::optional<std::string> DNSExtractor::extractQuery().
        """
        if not cls.is_dns_query(payload, length):
            return None

        offset = 12   # DNS header is 12 bytes
        parts  = []

        try:
            while offset < length:
                label_len = payload[offset]

                if label_len == 0:
                    break   # End of domain name

                if label_len > 63:
                    break   # Compression pointer or invalid

                offset += 1
                if offset + label_len > length:
                    break

                parts.append(payload[offset: offset + label_len].decode(
                    "ascii", errors="replace"
                ))
                offset += label_len

        except IndexError:
            pass

        return ".".join(parts) if parts else None


# ============================================================================
# QUICSNIExtractor  (matches C++ class QUICSNIExtractor)
# ============================================================================
class QUICSNIExtractor:
    """
    Simplified QUIC Initial packet SNI extractor.
    Equivalent of C++ class QUICSNIExtractor in sni_extractor.cpp.
    """

    @staticmethod
    def is_quic_initial(payload: bytes, length: int) -> bool:
        """Equivalent of isQUICInitial()"""
        if length < 5:
            return False
        # Long header form: bit 7 must be set
        return (payload[0] & 0x80) != 0

    @classmethod
    def extract(cls, payload: bytes, length: int) -> Optional[str]:
        """
        Simplified QUIC SNI extraction by searching for TLS ClientHello inside
        CRYPTO frames.
        Equivalent of std::optional<std::string> QUICSNIExtractor::extract().
        """
        if not cls.is_quic_initial(payload, length):
            return None

        # Search for ClientHello handshake type (0x01) and try SNI extraction
        for i in range(length - 50):
            if payload[i] == 0x01:   # ClientHello handshake type
                start = max(0, i - 5)
                result = SNIExtractor.extract(payload[start:], length - start)
                if result:
                    return result

        return None
