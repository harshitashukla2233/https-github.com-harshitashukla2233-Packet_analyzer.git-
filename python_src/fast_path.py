"""
fast_path.py
------------
Equivalent of fast_path.h + fast_path.cpp (C++)

Classes:
  FastPathProcessor  – One FP worker thread
  FPManager          – Creates and manages multiple FP threads
"""

import threading
import sys
from dataclasses import dataclass
from typing import Callable, List, Optional

from dpi_types import (
    AppType, ConnectionState, PacketAction,
    FiveTuple, Connection, PacketJob, app_type_to_string, sni_to_app_type
)
from thread_safe_queue import ThreadSafeQueue
from connection_tracker import ConnectionTracker
from rule_manager import RuleManager
from sni_extractor import SNIExtractor, HTTPHostExtractor, DNSExtractor


# Callback type: (PacketJob, PacketAction) → None
PacketOutputCallback = Callable[[PacketJob, PacketAction], None]


# TCP flag constants (local, no import needed)
_SYN = 0x02
_ACK = 0x10
_FIN = 0x01
_RST = 0x04


# ============================================================================
# FastPathProcessor  (matches C++ class FastPathProcessor)
# ============================================================================
class FastPathProcessor:
    """
    One Fast Path (FP) worker thread.
    Receives packets from a LB, inspects payload, applies rules, and calls
    the output callback for forwarded packets.
    Equivalent of C++ class FastPathProcessor in fast_path.h / fast_path.cpp.
    """

    @dataclass
    class FPStats:
        packets_processed:  int = 0
        packets_forwarded:  int = 0
        packets_dropped:    int = 0
        connections_tracked: int = 0
        sni_extractions:    int = 0
        classification_hits: int = 0

    def __init__(self, fp_id: int,
                 rule_manager: Optional[RuleManager],
                 output_callback: PacketOutputCallback):
        self._fp_id           = fp_id
        self._input_queue     = ThreadSafeQueue(10_000)
        self._conn_tracker    = ConnectionTracker(fp_id)
        self._rule_manager    = rule_manager
        self._output_callback = output_callback

        # Statistics (protected by GIL for simple increments)
        self._packets_processed  = 0
        self._packets_forwarded  = 0
        self._packets_dropped    = 0
        self._sni_extractions    = 0
        self._classification_hits = 0

        self._running = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------
    # start()
    # ------------------------------------------------------------------
    def start(self) -> None:
        """Equivalent of FastPathProcessor::start()"""
        if self._running.is_set():
            return
        self._running.set()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name=f"FP{self._fp_id}")
        self._thread.start()
        print(f"[FP{self._fp_id}] Started")

    # ------------------------------------------------------------------
    # stop()
    # ------------------------------------------------------------------
    def stop(self) -> None:
        """Equivalent of FastPathProcessor::stop()"""
        if not self._running.is_set():
            return
        self._running.clear()
        self._input_queue.shutdown()
        if self._thread is not None:
            self._thread.join()
        print(f"[FP{self._fp_id}] Stopped (processed {self._packets_processed} packets)")

    # ------------------------------------------------------------------
    # getInputQueue()
    # ------------------------------------------------------------------
    @property
    def input_queue(self) -> ThreadSafeQueue:
        """Equivalent of FastPathProcessor::getInputQueue()"""
        return self._input_queue

    # ------------------------------------------------------------------
    # getConnectionTracker()
    # ------------------------------------------------------------------
    @property
    def connection_tracker(self) -> ConnectionTracker:
        """Equivalent of FastPathProcessor::getConnectionTracker()"""
        return self._conn_tracker

    def get_stats(self) -> "FastPathProcessor.FPStats":
        """Equivalent of FastPathProcessor::getStats()"""
        return FastPathProcessor.FPStats(
            packets_processed   = self._packets_processed,
            packets_forwarded   = self._packets_forwarded,
            packets_dropped     = self._packets_dropped,
            connections_tracked = self._conn_tracker.get_active_count(),
            sni_extractions     = self._sni_extractions,
            classification_hits = self._classification_hits,
        )

    @property
    def fp_id(self) -> int:
        return self._fp_id

    def is_running(self) -> bool:
        return self._running.is_set()

    # ------------------------------------------------------------------
    # _run()  – main processing loop
    # ------------------------------------------------------------------
    def _run(self) -> None:
        """Equivalent of FastPathProcessor::run()"""
        while self._running.is_set():
            job = self._input_queue.pop_with_timeout(100)
            if job is None:
                # Periodic cleanup of stale connections
                self._conn_tracker.cleanup_stale(300.0)
                continue

            self._packets_processed += 1
            action = self._process_packet(job)

            if self._output_callback:
                self._output_callback(job, action)

            if action == PacketAction.DROP:
                self._packets_dropped += 1
            else:
                self._packets_forwarded += 1

    # ------------------------------------------------------------------
    # _process_packet()
    # ------------------------------------------------------------------
    def _process_packet(self, job: PacketJob) -> PacketAction:
        """Equivalent of FastPathProcessor::processPacket()"""
        conn = self._conn_tracker.get_or_create_connection(job.tuple)
        if conn is None:
            return PacketAction.FORWARD

        # Update connection statistics
        is_outbound = True   # In this model all user packets are outbound
        self._conn_tracker.update_connection(conn, len(job.data), is_outbound)

        # Update TCP state
        if job.tuple.protocol == 6:
            self._update_tcp_state(conn, job.tcp_flags)

        # Drop immediately if already blocked
        if conn.state == ConnectionState.BLOCKED:
            return PacketAction.DROP

        # Inspect payload if not yet classified
        if conn.state != ConnectionState.CLASSIFIED and job.payload_length > 0:
            self._inspect_payload(job, conn)

        return self._check_rules(job, conn)

    # ------------------------------------------------------------------
    # _inspect_payload()
    # ------------------------------------------------------------------
    def _inspect_payload(self, job: PacketJob, conn: Connection) -> None:
        """Equivalent of FastPathProcessor::inspectPayload()"""
        if job.payload_length == 0 or job.payload_offset >= len(job.data):
            return

        if self._try_extract_sni(job, conn):
            return
        if self._try_extract_http_host(job, conn):
            return

        # DNS (port 53)
        if job.tuple.dst_port == 53 or job.tuple.src_port == 53:
            domain = DNSExtractor.extract_query(job.payload_data, job.payload_length)
            if domain:
                self._conn_tracker.classify_connection(conn, AppType.DNS, domain)
                return

        # Port-based fallback
        if job.tuple.dst_port == 80:
            self._conn_tracker.classify_connection(conn, AppType.HTTP, "")
        elif job.tuple.dst_port == 443:
            self._conn_tracker.classify_connection(conn, AppType.HTTPS, "")

    # ------------------------------------------------------------------
    # _try_extract_sni()
    # ------------------------------------------------------------------
    def _try_extract_sni(self, job: PacketJob, conn: Connection) -> bool:
        """Equivalent of FastPathProcessor::tryExtractSNI()"""
        if job.tuple.dst_port != 443 and job.payload_length < 50:
            return False
        if job.payload_offset >= len(job.data) or job.payload_length == 0:
            return False

        sni = SNIExtractor.extract(job.payload_data, job.payload_length)
        if sni:
            self._sni_extractions += 1
            app = sni_to_app_type(sni)
            self._conn_tracker.classify_connection(conn, app, sni)
            if app not in (AppType.UNKNOWN, AppType.HTTPS):
                self._classification_hits += 1
            return True
        return False

    # ------------------------------------------------------------------
    # _try_extract_http_host()
    # ------------------------------------------------------------------
    def _try_extract_http_host(self, job: PacketJob, conn: Connection) -> bool:
        """Equivalent of FastPathProcessor::tryExtractHTTPHost()"""
        if job.tuple.dst_port != 80:
            return False
        if job.payload_offset >= len(job.data) or job.payload_length == 0:
            return False

        host = HTTPHostExtractor.extract(job.payload_data, job.payload_length)
        if host:
            app = sni_to_app_type(host)
            self._conn_tracker.classify_connection(conn, app, host)
            if app not in (AppType.UNKNOWN, AppType.HTTP):
                self._classification_hits += 1
            return True
        return False

    # ------------------------------------------------------------------
    # _check_rules()
    # ------------------------------------------------------------------
    def _check_rules(self, job: PacketJob, conn: Connection) -> PacketAction:
        """Equivalent of FastPathProcessor::checkRules()"""
        if self._rule_manager is None:
            return PacketAction.FORWARD

        block_reason = self._rule_manager.should_block(
            job.tuple.src_ip,
            job.tuple.dst_port,
            conn.app_type,
            conn.sni,
        )

        if block_reason:
            type_str = block_reason.type
            msg = (f"[FP{self._fp_id}] BLOCKED packet: "
                   f"{type_str} {block_reason.detail}")
            print(msg)
            self._conn_tracker.block_connection(conn)
            return PacketAction.DROP

        return PacketAction.FORWARD

    # ------------------------------------------------------------------
    # _update_tcp_state()
    # ------------------------------------------------------------------
    def _update_tcp_state(self, conn: Connection, tcp_flags: int) -> None:
        """Equivalent of FastPathProcessor::updateTCPState()"""
        if tcp_flags & _SYN:
            if tcp_flags & _ACK:
                conn.syn_ack_seen = True
            else:
                conn.syn_seen = True

        if conn.syn_seen and conn.syn_ack_seen and (tcp_flags & _ACK):
            if conn.state == ConnectionState.NEW:
                conn.state = ConnectionState.ESTABLISHED

        if tcp_flags & _FIN:
            conn.fin_seen = True

        if tcp_flags & _RST:
            conn.state = ConnectionState.CLOSED

        if conn.fin_seen and (tcp_flags & _ACK):
            conn.state = ConnectionState.CLOSED


# ============================================================================
# FPManager  (matches C++ class FPManager)
# ============================================================================
class FPManager:
    """
    Creates and manages multiple FastPathProcessor threads.
    Equivalent of C++ class FPManager in fast_path.h / fast_path.cpp.
    """

    @dataclass
    class AggregatedStats:
        total_processed:   int = 0
        total_forwarded:   int = 0
        total_dropped:     int = 0
        total_connections: int = 0

    def __init__(self, num_fps: int,
                 rule_manager: Optional[RuleManager],
                 output_callback: PacketOutputCallback):
        self._fps: List[FastPathProcessor] = [
            FastPathProcessor(i, rule_manager, output_callback)
            for i in range(num_fps)
        ]
        print(f"[FPManager] Created {num_fps} fast path processors")

    def start_all(self) -> None:
        """Equivalent of FPManager::startAll()"""
        for fp in self._fps:
            fp.start()

    def stop_all(self) -> None:
        """Equivalent of FPManager::stopAll()"""
        for fp in self._fps:
            fp.stop()

    def get_fp(self, idx: int) -> FastPathProcessor:
        """Equivalent of FPManager::getFP()"""
        return self._fps[idx]

    def get_fp_queue(self, idx: int) -> ThreadSafeQueue:
        """Equivalent of FPManager::getFPQueue()"""
        return self._fps[idx].input_queue

    def get_queue_ptrs(self) -> List[ThreadSafeQueue]:
        """Equivalent of FPManager::getQueuePtrs() – returns queue references"""
        return [fp.input_queue for fp in self._fps]

    def get_aggregated_stats(self) -> "FPManager.AggregatedStats":
        """Equivalent of FPManager::getAggregatedStats()"""
        agg = FPManager.AggregatedStats()
        for fp in self._fps:
            s = fp.get_stats()
            agg.total_processed   += s.packets_processed
            agg.total_forwarded   += s.packets_forwarded
            agg.total_dropped     += s.packets_dropped
            agg.total_connections += s.connections_tracked
        return agg

    def generate_classification_report(self) -> str:
        """Equivalent of FPManager::generateClassificationReport()"""
        from collections import defaultdict
        app_counts:    dict = defaultdict(int)
        domain_counts: dict = defaultdict(int)
        total_classified = 0
        total_unknown    = 0

        for fp in self._fps:
            def _collect(conn: Connection):
                nonlocal total_classified, total_unknown
                app_counts[conn.app_type] += 1
                if conn.app_type == AppType.UNKNOWN:
                    total_unknown += 1
                else:
                    total_classified += 1
                if conn.sni:
                    domain_counts[conn.sni] += 1

            fp.connection_tracker.for_each(_collect)

        total = total_classified + total_unknown
        classified_pct = 100.0 * total_classified / total if total > 0 else 0
        unknown_pct    = 100.0 * total_unknown    / total if total > 0 else 0

        lines = []
        lines.append("\n╔══════════════════════════════════════════════════════════════╗")
        lines.append("║                 APPLICATION CLASSIFICATION REPORT             ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append(f"║ Total Connections:    {total:>10}                           ║")
        lines.append(f"║ Classified:           {total_classified:>10} ({classified_pct:.1f}%)                  ║")
        lines.append(f"║ Unidentified:         {total_unknown:>10} ({unknown_pct:.1f}%)                  ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append("║                    APPLICATION DISTRIBUTION                   ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")

        sorted_apps = sorted(app_counts.items(), key=lambda x: x[1], reverse=True)
        for app, count in sorted_apps:
            pct = 100.0 * count / total if total > 0 else 0
            bar = "#" * int(pct / 5)
            lines.append(
                f"║ {app_type_to_string(app):<15}{count:>8} {pct:5.1f}% "
                f"{bar:<20}   ║"
            )

        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines)
