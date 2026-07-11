"""
connection_tracker.py
---------------------
Equivalent of connection_tracker.h + connection_tracker.cpp (C++)

Classes:
  ConnectionTracker       – Per-FP flow table
  GlobalConnectionTable   – Aggregates stats across all FP trackers
"""

import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from dpi_types import (
    AppType, ConnectionState, PacketAction,
    FiveTuple, Connection, app_type_to_string
)


# ============================================================================
# ConnectionTracker  (matches C++ class ConnectionTracker)
# ============================================================================
class ConnectionTracker:
    """
    Per-FP connection / flow table.
    Equivalent of C++ class ConnectionTracker in connection_tracker.h/.cpp.
    """

    @dataclass
    class TrackerStats:
        active_connections:     int = 0
        total_connections_seen: int = 0
        classified_connections: int = 0
        blocked_connections:    int = 0

    def __init__(self, fp_id: int, max_connections: int = 100_000):
        self._fp_id          = fp_id
        self._max_connections = max_connections
        # Flow table: FiveTuple → Connection
        self._connections: Dict[FiveTuple, Connection] = {}
        # Stats
        self._total_seen       = 0
        self._classified_count = 0
        self._blocked_count    = 0

    # ------------------------------------------------------------------
    # getOrCreateConnection()
    # ------------------------------------------------------------------
    def get_or_create_connection(self, tuple_: FiveTuple) -> Connection:
        """Equivalent of ConnectionTracker::getOrCreateConnection()"""
        conn = self._connections.get(tuple_)
        if conn is not None:
            return conn

        # Evict if full
        if len(self._connections) >= self._max_connections:
            self._evict_oldest()

        now = time.monotonic()
        conn = Connection(
            tuple=tuple_,
            state=ConnectionState.NEW,
            first_seen=now,
            last_seen=now,
        )
        self._connections[tuple_] = conn
        self._total_seen += 1
        return conn

    # ------------------------------------------------------------------
    # getConnection()
    # ------------------------------------------------------------------
    def get_connection(self, tuple_: FiveTuple) -> Optional[Connection]:
        """Equivalent of ConnectionTracker::getConnection()"""
        conn = self._connections.get(tuple_)
        if conn is not None:
            return conn
        # Try reverse tuple for bidirectional matching
        return self._connections.get(tuple_.reverse())

    # ------------------------------------------------------------------
    # updateConnection()
    # ------------------------------------------------------------------
    def update_connection(self, conn: Connection,
                          packet_size: int, is_outbound: bool) -> None:
        """Equivalent of ConnectionTracker::updateConnection()"""
        if conn is None:
            return
        conn.last_seen = time.monotonic()
        if is_outbound:
            conn.packets_out += 1
            conn.bytes_out   += packet_size
        else:
            conn.packets_in  += 1
            conn.bytes_in    += packet_size

    # ------------------------------------------------------------------
    # classifyConnection()
    # ------------------------------------------------------------------
    def classify_connection(self, conn: Connection,
                            app: AppType, sni: str) -> None:
        """Equivalent of ConnectionTracker::classifyConnection()"""
        if conn is None:
            return
        if conn.state != ConnectionState.CLASSIFIED:
            conn.app_type = app
            conn.sni      = sni
            conn.state    = ConnectionState.CLASSIFIED
            self._classified_count += 1

    # ------------------------------------------------------------------
    # blockConnection()
    # ------------------------------------------------------------------
    def block_connection(self, conn: Connection) -> None:
        """Equivalent of ConnectionTracker::blockConnection()"""
        if conn is None:
            return
        conn.state  = ConnectionState.BLOCKED
        conn.action = PacketAction.DROP
        self._blocked_count += 1

    # ------------------------------------------------------------------
    # closeConnection()
    # ------------------------------------------------------------------
    def close_connection(self, tuple_: FiveTuple) -> None:
        """Equivalent of ConnectionTracker::closeConnection()"""
        conn = self._connections.get(tuple_)
        if conn is not None:
            conn.state = ConnectionState.CLOSED

    # ------------------------------------------------------------------
    # cleanupStale()
    # ------------------------------------------------------------------
    def cleanup_stale(self, timeout_seconds: float = 300.0) -> int:
        """
        Remove timed-out / closed connections.
        Equivalent of size_t ConnectionTracker::cleanupStale(chrono::seconds).
        Returns the number of connections removed.
        """
        now     = time.monotonic()
        removed = 0
        stale   = [
            key for key, conn in self._connections.items()
            if (now - conn.last_seen) > timeout_seconds
            or conn.state == ConnectionState.CLOSED
        ]
        for key in stale:
            del self._connections[key]
            removed += 1
        return removed

    # ------------------------------------------------------------------
    # getAllConnections()
    # ------------------------------------------------------------------
    def get_all_connections(self) -> List[Connection]:
        """Equivalent of ConnectionTracker::getAllConnections()"""
        return list(self._connections.values())

    # ------------------------------------------------------------------
    # getActiveCount()
    # ------------------------------------------------------------------
    def get_active_count(self) -> int:
        """Equivalent of ConnectionTracker::getActiveCount()"""
        return len(self._connections)

    # ------------------------------------------------------------------
    # getStats()
    # ------------------------------------------------------------------
    def get_stats(self) -> "ConnectionTracker.TrackerStats":
        """Equivalent of ConnectionTracker::getStats()"""
        return ConnectionTracker.TrackerStats(
            active_connections     = len(self._connections),
            total_connections_seen = self._total_seen,
            classified_connections = self._classified_count,
            blocked_connections    = self._blocked_count,
        )

    # ------------------------------------------------------------------
    # clear()
    # ------------------------------------------------------------------
    def clear(self) -> None:
        """Equivalent of ConnectionTracker::clear()"""
        self._connections.clear()

    # ------------------------------------------------------------------
    # forEach()
    # ------------------------------------------------------------------
    def for_each(self, callback: Callable[[Connection], None]) -> None:
        """Equivalent of ConnectionTracker::forEach()"""
        for conn in self._connections.values():
            callback(conn)

    # ------------------------------------------------------------------
    # evictOldest()  – private
    # ------------------------------------------------------------------
    def _evict_oldest(self) -> None:
        """Equivalent of ConnectionTracker::evictOldest()"""
        if not self._connections:
            return
        oldest_key = min(self._connections, key=lambda k: self._connections[k].last_seen)
        del self._connections[oldest_key]


# ============================================================================
# GlobalConnectionTable  (matches C++ class GlobalConnectionTable)
# ============================================================================
class GlobalConnectionTable:
    """
    Aggregates statistics from all per-FP ConnectionTrackers.
    Equivalent of C++ class GlobalConnectionTable in connection_tracker.h/.cpp.
    """

    @dataclass
    class GlobalStats:
        total_active_connections: int = 0
        total_connections_seen:   int = 0
        app_distribution: Dict[AppType, int] = field(default_factory=dict)
        top_domains: List[Tuple[str, int]]   = field(default_factory=list)

    def __init__(self, num_fps: int):
        self._trackers: List[Optional[ConnectionTracker]] = [None] * num_fps
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # registerTracker()
    # ------------------------------------------------------------------
    def register_tracker(self, fp_id: int, tracker: ConnectionTracker) -> None:
        """Equivalent of GlobalConnectionTable::registerTracker()"""
        with self._lock:
            if fp_id < len(self._trackers):
                self._trackers[fp_id] = tracker

    # ------------------------------------------------------------------
    # getGlobalStats()
    # ------------------------------------------------------------------
    def get_global_stats(self) -> "GlobalConnectionTable.GlobalStats":
        """Equivalent of GlobalConnectionTable::getGlobalStats()"""
        with self._lock:
            stats         = GlobalConnectionTable.GlobalStats()
            domain_counts: Dict[str, int] = {}

            for tracker in self._trackers:
                if tracker is None:
                    continue
                t_stats = tracker.get_stats()
                stats.total_active_connections += t_stats.active_connections
                stats.total_connections_seen   += t_stats.total_connections_seen

                def _collect(conn: Connection):
                    stats.app_distribution[conn.app_type] = (
                        stats.app_distribution.get(conn.app_type, 0) + 1
                    )
                    if conn.sni:
                        domain_counts[conn.sni] = domain_counts.get(conn.sni, 0) + 1

                tracker.for_each(_collect)

            # Top 20 domains
            sorted_domains = sorted(domain_counts.items(),
                                    key=lambda x: x[1], reverse=True)
            stats.top_domains = sorted_domains[:20]
            return stats

    # ------------------------------------------------------------------
    # generateReport()
    # ------------------------------------------------------------------
    def generate_report(self) -> str:
        """Equivalent of GlobalConnectionTable::generateReport()"""
        stats = self.get_global_stats()
        lines = []
        lines.append("\n╔══════════════════════════════════════════════════════════════╗")
        lines.append("║               CONNECTION STATISTICS REPORT                    ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append(f"║ Active Connections:     {stats.total_active_connections:>10}                          ║")
        lines.append(f"║ Total Connections Seen: {stats.total_connections_seen:>10}                          ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append("║                    APPLICATION BREAKDOWN                      ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")

        total = sum(stats.app_distribution.values())
        sorted_apps = sorted(stats.app_distribution.items(),
                             key=lambda x: x[1], reverse=True)
        for app, count in sorted_apps:
            pct = 100.0 * count / total if total > 0 else 0
            lines.append(
                f"║ {app_type_to_string(app):<20}{count:>10}"
                f" ({pct:5.1f}%)           ║"
            )

        if stats.top_domains:
            lines.append("╠══════════════════════════════════════════════════════════════╣")
            lines.append("║                      TOP DOMAINS                             ║")
            lines.append("╠══════════════════════════════════════════════════════════════╣")
            for domain, count in stats.top_domains:
                if len(domain) > 35:
                    domain = domain[:32] + "..."
                lines.append(f"║ {domain:<40}{count:>10}           ║")

        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines)
