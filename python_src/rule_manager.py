"""
rule_manager.py
---------------
Equivalent of rule_manager.h + rule_manager.cpp (C++)

Manages blocking rules for IP addresses, applications, domains, and ports.

Classes:
  RuleManager  – Thread-safe rule store and decision engine
"""

import threading
import sys
from dataclasses import dataclass
from typing import List, Optional, Set

from dpi_types import AppType, app_type_to_string


def _parse_ip(ip: str) -> int:
    """
    Parse dotted-decimal IPv4 string to little-endian uint32.
    Equivalent of RuleManager::parseIP().
    """
    parts = ip.strip().split(".")
    if len(parts) != 4:
        return 0
    result = 0
    shift  = 0
    for part in parts:
        try:
            octet = int(part)
        except ValueError:
            octet = 0
        result |= (octet & 0xFF) << shift
        shift  += 8
    return result


def _ip_to_string(ip: int) -> str:
    """
    Convert little-endian uint32 IP to dotted-decimal string.
    Equivalent of RuleManager::ipToString().
    """
    return (f"{ip & 0xFF}.{(ip >> 8) & 0xFF}."
            f"{(ip >> 16) & 0xFF}.{(ip >> 24) & 0xFF}")


# ============================================================================
# RuleManager  (matches C++ class RuleManager)
# ============================================================================
class RuleManager:
    """
    Thread-safe repository for all blocking rules.
    Equivalent of C++ class RuleManager in rule_manager.h / rule_manager.cpp.
    """

    @dataclass
    class BlockReason:
        """Why a packet was blocked."""
        class Type:
            IP     = "IP"
            PORT   = "PORT"
            APP    = "APP"
            DOMAIN = "DOMAIN"

        type:   str = ""
        detail: str = ""

    @dataclass
    class RuleStats:
        blocked_ips:     int = 0
        blocked_apps:    int = 0
        blocked_domains: int = 0
        blocked_ports:   int = 0

    # ------------------------------------------------------------------ init
    def __init__(self):
        # IP blocking (uint32 set)
        self._blocked_ips:     Set[int]     = set()
        self._ip_lock                        = threading.Lock()

        # App blocking
        self._blocked_apps:    Set[AppType] = set()
        self._app_lock                       = threading.Lock()

        # Domain blocking (exact and wildcard)
        self._blocked_domains: Set[str]     = set()
        self._domain_patterns: List[str]    = []
        self._domain_lock                    = threading.Lock()

        # Port blocking
        self._blocked_ports:   Set[int]     = set()
        self._port_lock                      = threading.Lock()

    # ======================================================================
    # IP Blocking  – matches blockIP / unblockIP / isIPBlocked / getBlockedIPs
    # ======================================================================
    def block_ip(self, ip) -> None:
        """Equivalent of RuleManager::blockIP(string/uint32)"""
        if isinstance(ip, str):
            addr = _parse_ip(ip)
        else:
            addr = int(ip)
        with self._ip_lock:
            self._blocked_ips.add(addr)
        print(f"[RuleManager] Blocked IP: {_ip_to_string(addr)}")

    def unblock_ip(self, ip) -> None:
        """Equivalent of RuleManager::unblockIP()"""
        if isinstance(ip, str):
            addr = _parse_ip(ip)
        else:
            addr = int(ip)
        with self._ip_lock:
            self._blocked_ips.discard(addr)
        print(f"[RuleManager] Unblocked IP: {_ip_to_string(addr)}")

    def is_ip_blocked(self, ip: int) -> bool:
        """Equivalent of RuleManager::isIPBlocked()"""
        with self._ip_lock:
            return ip in self._blocked_ips

    def get_blocked_ips(self) -> List[str]:
        """Equivalent of RuleManager::getBlockedIPs()"""
        with self._ip_lock:
            return [_ip_to_string(ip) for ip in self._blocked_ips]

    # ======================================================================
    # Application Blocking  – matches blockApp / unblockApp / isAppBlocked
    # ======================================================================
    def block_app(self, app: AppType) -> None:
        """Equivalent of RuleManager::blockApp(AppType)"""
        with self._app_lock:
            self._blocked_apps.add(app)
        print(f"[RuleManager] Blocked app: {app_type_to_string(app)}")

    def unblock_app(self, app: AppType) -> None:
        """Equivalent of RuleManager::unblockApp(AppType)"""
        with self._app_lock:
            self._blocked_apps.discard(app)
        print(f"[RuleManager] Unblocked app: {app_type_to_string(app)}")

    def is_app_blocked(self, app: AppType) -> bool:
        """Equivalent of RuleManager::isAppBlocked()"""
        with self._app_lock:
            return app in self._blocked_apps

    def get_blocked_apps(self) -> List[AppType]:
        """Equivalent of RuleManager::getBlockedApps()"""
        with self._app_lock:
            return list(self._blocked_apps)

    # ======================================================================
    # Domain Blocking  – matches blockDomain / unblockDomain / isDomainBlocked
    # ======================================================================
    def block_domain(self, domain: str) -> None:
        """Equivalent of RuleManager::blockDomain()"""
        with self._domain_lock:
            if '*' in domain:
                self._domain_patterns.append(domain)
            else:
                self._blocked_domains.add(domain)
        print(f"[RuleManager] Blocked domain: {domain}")

    def unblock_domain(self, domain: str) -> None:
        """Equivalent of RuleManager::unblockDomain()"""
        with self._domain_lock:
            if '*' in domain:
                try:
                    self._domain_patterns.remove(domain)
                except ValueError:
                    pass
            else:
                self._blocked_domains.discard(domain)
        print(f"[RuleManager] Unblocked domain: {domain}")

    @staticmethod
    def _domain_matches_pattern(domain: str, pattern: str) -> bool:
        """Equivalent of RuleManager::domainMatchesPattern()"""
        if len(pattern) >= 2 and pattern[0] == '*' and pattern[1] == '.':
            suffix = pattern[1:]      # e.g. ".example.com"
            if domain.endswith(suffix):
                return True
            # Also match the bare domain (example.com matches *.example.com)
            if domain == pattern[2:]:
                return True
        return False

    def is_domain_blocked(self, domain: str) -> bool:
        """Equivalent of RuleManager::isDomainBlocked()"""
        with self._domain_lock:
            if domain in self._blocked_domains:
                return True
            lower_domain = domain.lower()
            for pattern in self._domain_patterns:
                if self._domain_matches_pattern(lower_domain, pattern.lower()):
                    return True
        return False

    def get_blocked_domains(self) -> List[str]:
        """Equivalent of RuleManager::getBlockedDomains()"""
        with self._domain_lock:
            return list(self._blocked_domains) + list(self._domain_patterns)

    # ======================================================================
    # Port Blocking  – matches blockPort / unblockPort / isPortBlocked
    # ======================================================================
    def block_port(self, port: int) -> None:
        """Equivalent of RuleManager::blockPort()"""
        with self._port_lock:
            self._blocked_ports.add(port)
        print(f"[RuleManager] Blocked port: {port}")

    def unblock_port(self, port: int) -> None:
        """Equivalent of RuleManager::unblockPort()"""
        with self._port_lock:
            self._blocked_ports.discard(port)

    def is_port_blocked(self, port: int) -> bool:
        """Equivalent of RuleManager::isPortBlocked()"""
        with self._port_lock:
            return port in self._blocked_ports

    # ======================================================================
    # shouldBlock()  – combined check
    # ======================================================================
    def should_block(self, src_ip: int, dst_port: int,
                     app: AppType, domain: str) -> Optional["RuleManager.BlockReason"]:
        """
        Check all blocking rules and return the first match, or None.
        Equivalent of std::optional<BlockReason> RuleManager::shouldBlock().
        """
        if self.is_ip_blocked(src_ip):
            return RuleManager.BlockReason(
                type=RuleManager.BlockReason.Type.IP,
                detail=_ip_to_string(src_ip)
            )
        if self.is_port_blocked(dst_port):
            return RuleManager.BlockReason(
                type=RuleManager.BlockReason.Type.PORT,
                detail=str(dst_port)
            )
        if self.is_app_blocked(app):
            return RuleManager.BlockReason(
                type=RuleManager.BlockReason.Type.APP,
                detail=app_type_to_string(app)
            )
        if domain and self.is_domain_blocked(domain):
            return RuleManager.BlockReason(
                type=RuleManager.BlockReason.Type.DOMAIN,
                detail=domain
            )
        return None

    # ======================================================================
    # Persistence  – matches saveRules / loadRules
    # ======================================================================
    def save_rules(self, filename: str) -> bool:
        """Equivalent of RuleManager::saveRules()"""
        try:
            with open(filename, "w") as f:
                f.write("[BLOCKED_IPS]\n")
                for ip in self.get_blocked_ips():
                    f.write(ip + "\n")

                f.write("\n[BLOCKED_APPS]\n")
                for app in self.get_blocked_apps():
                    f.write(app_type_to_string(app) + "\n")

                f.write("\n[BLOCKED_DOMAINS]\n")
                for domain in self.get_blocked_domains():
                    f.write(domain + "\n")

                f.write("\n[BLOCKED_PORTS]\n")
                with self._port_lock:
                    for port in self._blocked_ports:
                        f.write(str(port) + "\n")

            print(f"[RuleManager] Rules saved to: {filename}")
            return True
        except OSError:
            return False

    def load_rules(self, filename: str) -> bool:
        """Equivalent of RuleManager::loadRules()"""
        try:
            with open(filename, "r") as f:
                current_section = ""
                for line in f:
                    line = line.rstrip("\n").rstrip("\r")
                    if not line:
                        continue
                    if line.startswith("["):
                        current_section = line
                        continue

                    if current_section == "[BLOCKED_IPS]":
                        self.block_ip(line)
                    elif current_section == "[BLOCKED_APPS]":
                        for i in range(int(AppType.APP_COUNT)):
                            if app_type_to_string(AppType(i)) == line:
                                self.block_app(AppType(i))
                                break
                    elif current_section == "[BLOCKED_DOMAINS]":
                        self.block_domain(line)
                    elif current_section == "[BLOCKED_PORTS]":
                        try:
                            self.block_port(int(line))
                        except ValueError:
                            pass

            print(f"[RuleManager] Rules loaded from: {filename}")
            return True
        except OSError:
            return False

    # ======================================================================
    # clearAll() / getStats()
    # ======================================================================
    def clear_all(self) -> None:
        """Equivalent of RuleManager::clearAll()"""
        with self._ip_lock:
            self._blocked_ips.clear()
        with self._app_lock:
            self._blocked_apps.clear()
        with self._domain_lock:
            self._blocked_domains.clear()
            self._domain_patterns.clear()
        with self._port_lock:
            self._blocked_ports.clear()
        print("[RuleManager] All rules cleared")

    def get_stats(self) -> "RuleManager.RuleStats":
        """Equivalent of RuleManager::getStats()"""
        with self._ip_lock:
            n_ips = len(self._blocked_ips)
        with self._app_lock:
            n_apps = len(self._blocked_apps)
        with self._domain_lock:
            n_domains = len(self._blocked_domains) + len(self._domain_patterns)
        with self._port_lock:
            n_ports = len(self._blocked_ports)
        return RuleManager.RuleStats(
            blocked_ips=n_ips,
            blocked_apps=n_apps,
            blocked_domains=n_domains,
            blocked_ports=n_ports,
        )
