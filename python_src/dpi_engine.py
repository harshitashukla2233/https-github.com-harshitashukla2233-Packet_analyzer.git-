"""
dpi_engine.py
-------------
Equivalent of dpi_engine.h + dpi_engine.cpp (C++)

Main orchestrator of the DPI pipeline:
  Reader thread → LB threads → FP threads → Output thread

Class:
  DPIEngine  – Configure, start, process PCAP, report, stop
"""

import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import List, Optional

from dpi_types import (
    AppType, PacketAction, PacketJob, DPIStats,
    FiveTuple, app_type_to_string
)
from pcap_reader import PcapReader, RawPacket, PcapGlobalHeader, PcapPacketHeader
from packet_parser import PacketParser, Protocol
from rule_manager import RuleManager
from connection_tracker import ConnectionTracker, GlobalConnectionTable
from fast_path import FPManager, FastPathProcessor
from load_balancer import LBManager, LoadBalancer
from thread_safe_queue import ThreadSafeQueue


def _parse_ip_str(ip: str) -> int:
    """Convert dotted-decimal IPv4 to little-endian uint32."""
    parts = ip.strip().split(".")
    if len(parts) != 4:
        return 0
    result = 0
    for i, part in enumerate(parts):
        try:
            result |= (int(part) & 0xFF) << (i * 8)
        except ValueError:
            pass
    return result


# ============================================================================
# DPIEngine  (matches C++ class DPIEngine)
# ============================================================================
class DPIEngine:
    """
    Main DPI Engine orchestrator.
    Equivalent of C++ class DPIEngine in dpi_engine.h / dpi_engine.cpp.

    Architecture (identical to C++ version):
      PcapReader  →  LB threads  →  FP threads  →  Output thread  →  PCAP output
    """

    @dataclass
    class Config:
        num_load_balancers: int  = 2
        fps_per_lb:         int  = 2
        queue_size:         int  = 10_000
        rules_file:         str  = ""
        verbose:            bool = False

    # ------------------------------------------------------------------
    def __init__(self, config: "DPIEngine.Config"):
        self._config = config

        print()
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║                    DPI ENGINE v1.0                            ║")
        print("║               Deep Packet Inspection System                   ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print("║ Configuration:                                                ║")
        print(f"║   Load Balancers:    {config.num_load_balancers:>3}                                       ║")
        print(f"║   FPs per LB:        {config.fps_per_lb:>3}                                       ║")
        total_fps = config.num_load_balancers * config.fps_per_lb
        print(f"║   Total FP threads:  {total_fps:>3}                                       ║")
        print("╚══════════════════════════════════════════════════════════════╝")

        # Components (created during initialize())
        self._rule_manager:     Optional[RuleManager]          = None
        self._global_conn_table: Optional[GlobalConnectionTable] = None
        self._fp_manager:       Optional[FPManager]            = None
        self._lb_manager:       Optional[LBManager]            = None

        # Output
        self._output_queue:  ThreadSafeQueue = ThreadSafeQueue(10_000)
        self._output_thread: Optional[threading.Thread] = None
        self._output_file    = None
        self._output_mutex   = threading.Lock()

        # Stats
        self._stats = DPIStats()

        # Control
        self._running            = threading.Event()
        self._processing_complete = threading.Event()
        self._reader_thread: Optional[threading.Thread] = None

    def __del__(self):
        self.stop()

    # ------------------------------------------------------------------
    # initialize()
    # ------------------------------------------------------------------
    def initialize(self) -> bool:
        """Equivalent of DPIEngine::initialize()"""
        self._rule_manager = RuleManager()

        if self._config.rules_file:
            self._rule_manager.load_rules(self._config.rules_file)

        # Output callback
        def output_cb(job: PacketJob, action: PacketAction):
            self._handle_output(job, action)

        total_fps = self._config.num_load_balancers * self._config.fps_per_lb
        self._fp_manager = FPManager(total_fps, self._rule_manager, output_cb)
        self._lb_manager = LBManager(
            self._config.num_load_balancers,
            self._config.fps_per_lb,
            self._fp_manager.get_queue_ptrs(),
        )

        self._global_conn_table = GlobalConnectionTable(total_fps)
        for i in range(total_fps):
            self._global_conn_table.register_tracker(
                i, self._fp_manager.get_fp(i).connection_tracker
            )

        print("[DPIEngine] Initialized successfully")
        return True

    # ------------------------------------------------------------------
    # start()
    # ------------------------------------------------------------------
    def start(self) -> None:
        """Equivalent of DPIEngine::start()"""
        if self._running.is_set():
            return
        self._running.set()
        self._processing_complete.clear()

        # Output thread
        self._output_thread = threading.Thread(
            target=self._output_thread_func, daemon=True, name="OutputWriter"
        )
        self._output_thread.start()

        self._fp_manager.start_all()
        self._lb_manager.start_all()
        print("[DPIEngine] All threads started")

    # ------------------------------------------------------------------
    # stop()
    # ------------------------------------------------------------------
    def stop(self) -> None:
        """Equivalent of DPIEngine::stop()"""
        if not self._running.is_set():
            return
        self._running.clear()

        if self._lb_manager:
            self._lb_manager.stop_all()
        if self._fp_manager:
            self._fp_manager.stop_all()

        self._output_queue.shutdown()
        if self._output_thread and self._output_thread.is_alive():
            self._output_thread.join()

        print("[DPIEngine] All threads stopped")

    # ------------------------------------------------------------------
    # wait_for_completion()
    # ------------------------------------------------------------------
    def wait_for_completion(self) -> None:
        """Equivalent of DPIEngine::waitForCompletion()"""
        if self._reader_thread and self._reader_thread.is_alive():
            self._reader_thread.join()
        time.sleep(0.5)
        self._processing_complete.set()

    # ------------------------------------------------------------------
    # process_file()
    # ------------------------------------------------------------------
    def process_file(self, input_file: str, output_file: str) -> bool:
        """
        Main entry point: read input PCAP, DPI-filter, write output PCAP.
        Equivalent of DPIEngine::processFile().
        """
        print(f"\n[DPIEngine] Processing: {input_file}")
        print(f"[DPIEngine] Output to:  {output_file}\n")

        if self._rule_manager is None:
            if not self.initialize():
                return False

        # Open output file
        try:
            self._output_file = open(output_file, "wb")
        except OSError:
            print("[DPIEngine] Error: Cannot open output file\n", file=sys.stderr)
            return False

        self.start()

        # Start reader thread
        self._reader_thread = threading.Thread(
            target=self._reader_thread_func,
            args=(input_file,),
            daemon=True,
            name="Reader",
        )
        self._reader_thread.start()

        self.wait_for_completion()
        time.sleep(0.2)
        self.stop()

        if self._output_file:
            self._output_file.close()
            self._output_file = None

        # Print final reports
        print(self.generate_report())
        if self._fp_manager:
            print(self._fp_manager.generate_classification_report())

        return True

    # ------------------------------------------------------------------
    # _reader_thread_func()
    # ------------------------------------------------------------------
    def _reader_thread_func(self, input_file: str) -> None:
        """Equivalent of DPIEngine::readerThreadFunc()"""
        reader = PcapReader()
        if not reader.open(input_file):
            print("[Reader] Error: Cannot open input file\n", file=sys.stderr)
            return

        self._write_output_header(reader.global_header)

        packet_id = 0
        print("[Reader] Starting packet processing...")

        for raw in reader:
            parsed = PacketParser.parse(raw)
            if parsed is None:
                continue
            if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
                continue

            job = self._create_packet_job(raw, parsed, packet_id)
            packet_id += 1

            # Update stats
            self._stats.increment("total_packets")
            self._stats.increment("total_bytes", len(raw.data))
            if parsed.has_tcp:
                self._stats.increment("tcp_packets")
            elif parsed.has_udp:
                self._stats.increment("udp_packets")

            # Dispatch to LB
            lb = self._lb_manager.get_lb_for_packet(job.tuple)
            lb.input_queue.push(job)

        print(f"[Reader] Finished reading {packet_id} packets")
        reader.close()

    # ------------------------------------------------------------------
    # _create_packet_job()
    # ------------------------------------------------------------------
    def _create_packet_job(self, raw: RawPacket,
                           parsed,
                           packet_id: int) -> PacketJob:
        """Equivalent of DPIEngine::createPacketJob()"""
        job           = PacketJob()
        job.packet_id = packet_id
        job.ts_sec    = raw.header.ts_sec
        job.ts_usec   = raw.header.ts_usec

        job.tuple.src_ip   = _parse_ip_str(parsed.src_ip)
        job.tuple.dst_ip   = _parse_ip_str(parsed.dest_ip)
        job.tuple.src_port = parsed.src_port
        job.tuple.dst_port = parsed.dest_port
        job.tuple.protocol = parsed.protocol

        job.tcp_flags = parsed.tcp_flags
        job.data      = raw.data

        # Calculate offsets
        job.eth_offset = 0
        job.ip_offset  = 14   # Ethernet header is 14 bytes

        if len(job.data) > 14:
            ip_ihl        = job.data[14] & 0x0F
            ip_header_len = ip_ihl * 4
            job.transport_offset = 14 + ip_header_len

            if parsed.has_tcp and len(job.data) > job.transport_offset:
                tcp_data_off   = (job.data[job.transport_offset + 12] >> 4) & 0x0F
                tcp_header_len = tcp_data_off * 4
                job.payload_offset = job.transport_offset + tcp_header_len
            elif parsed.has_udp:
                job.payload_offset = job.transport_offset + 8

            if job.payload_offset < len(job.data):
                job.payload_length = len(job.data) - job.payload_offset
            else:
                job.payload_length = 0

        return job

    # ------------------------------------------------------------------
    # _output_thread_func()
    # ------------------------------------------------------------------
    def _output_thread_func(self) -> None:
        """Equivalent of DPIEngine::outputThreadFunc()"""
        while self._running.is_set() or not self._output_queue.empty():
            job = self._output_queue.pop_with_timeout(100)
            if job is not None:
                self._write_output_packet(job)

    # ------------------------------------------------------------------
    # _handle_output()
    # ------------------------------------------------------------------
    def _handle_output(self, job: PacketJob, action: PacketAction) -> None:
        """Equivalent of DPIEngine::handleOutput()"""
        if action == PacketAction.DROP:
            self._stats.increment("dropped_packets")
            return
        self._stats.increment("forwarded_packets")
        self._output_queue.push(job)

    # ------------------------------------------------------------------
    # _write_output_header()
    # ------------------------------------------------------------------
    def _write_output_header(self, header: PcapGlobalHeader) -> bool:
        """Equivalent of DPIEngine::writeOutputHeader()"""
        with self._output_mutex:
            if self._output_file is None:
                return False
            self._output_file.write(header.to_bytes())
            return True

    # ------------------------------------------------------------------
    # _write_output_packet()
    # ------------------------------------------------------------------
    def _write_output_packet(self, job: PacketJob) -> None:
        """Equivalent of DPIEngine::writeOutputPacket()"""
        with self._output_mutex:
            if self._output_file is None:
                return
            pkt_hdr = PcapPacketHeader(
                ts_sec  = job.ts_sec,
                ts_usec = job.ts_usec,
                incl_len = len(job.data),
                orig_len = len(job.data),
            )
            self._output_file.write(pkt_hdr.to_bytes())
            self._output_file.write(job.data)

    # ------------------------------------------------------------------
    # Rule Management API
    # ------------------------------------------------------------------
    def block_ip(self, ip: str) -> None:
        if self._rule_manager:
            self._rule_manager.block_ip(ip)

    def unblock_ip(self, ip: str) -> None:
        if self._rule_manager:
            self._rule_manager.unblock_ip(ip)

    def block_app(self, app) -> None:
        if self._rule_manager:
            if isinstance(app, str):
                for i in range(int(AppType.APP_COUNT)):
                    if app_type_to_string(AppType(i)) == app:
                        self._rule_manager.block_app(AppType(i))
                        return
                print(f"[DPIEngine] Unknown app: {app}", file=sys.stderr)
            else:
                self._rule_manager.block_app(app)

    def unblock_app(self, app) -> None:
        if self._rule_manager:
            if isinstance(app, str):
                for i in range(int(AppType.APP_COUNT)):
                    if app_type_to_string(AppType(i)) == app:
                        self._rule_manager.unblock_app(AppType(i))
                        return
            else:
                self._rule_manager.unblock_app(app)

    def block_domain(self, domain: str) -> None:
        if self._rule_manager:
            self._rule_manager.block_domain(domain)

    def unblock_domain(self, domain: str) -> None:
        if self._rule_manager:
            self._rule_manager.unblock_domain(domain)

    def load_rules(self, filename: str) -> bool:
        if self._rule_manager:
            return self._rule_manager.load_rules(filename)
        return False

    def save_rules(self, filename: str) -> bool:
        if self._rule_manager:
            return self._rule_manager.save_rules(filename)
        return False

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------
    def generate_report(self) -> str:
        """Equivalent of DPIEngine::generateReport()"""
        lines = []
        lines.append("\n╔══════════════════════════════════════════════════════════════╗")
        lines.append("║                    DPI ENGINE STATISTICS                      ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append("║ PACKET STATISTICS                                             ║")
        lines.append(f"║   Total Packets:      {self._stats.load('total_packets'):>12}                        ║")
        lines.append(f"║   Total Bytes:        {self._stats.load('total_bytes'):>12}                        ║")
        lines.append(f"║   TCP Packets:        {self._stats.load('tcp_packets'):>12}                        ║")
        lines.append(f"║   UDP Packets:        {self._stats.load('udp_packets'):>12}                        ║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append("║ FILTERING STATISTICS                                          ║")
        lines.append(f"║   Forwarded:          {self._stats.load('forwarded_packets'):>12}                        ║")
        lines.append(f"║   Dropped/Blocked:    {self._stats.load('dropped_packets'):>12}                        ║")

        total = self._stats.load("total_packets")
        if total > 0:
            drop_rate = 100.0 * self._stats.load("dropped_packets") / total
            lines.append(f"║   Drop Rate:          {drop_rate:>11.2f}%                        ║")

        if self._lb_manager:
            lb_stats = self._lb_manager.get_aggregated_stats()
            lines.append("╠══════════════════════════════════════════════════════════════╣")
            lines.append("║ LOAD BALANCER STATISTICS                                      ║")
            lines.append(f"║   LB Received:        {lb_stats.total_received:>12}                        ║")
            lines.append(f"║   LB Dispatched:      {lb_stats.total_dispatched:>12}                        ║")

        if self._fp_manager:
            fp_stats = self._fp_manager.get_aggregated_stats()
            lines.append("╠══════════════════════════════════════════════════════════════╣")
            lines.append("║ FAST PATH STATISTICS                                          ║")
            lines.append(f"║   FP Processed:       {fp_stats.total_processed:>12}                        ║")
            lines.append(f"║   FP Forwarded:       {fp_stats.total_forwarded:>12}                        ║")
            lines.append(f"║   FP Dropped:         {fp_stats.total_dropped:>12}                        ║")
            lines.append(f"║   Active Connections: {fp_stats.total_connections:>12}                        ║")

        if self._rule_manager:
            rule_stats = self._rule_manager.get_stats()
            lines.append("╠══════════════════════════════════════════════════════════════╣")
            lines.append("║ BLOCKING RULES                                                ║")
            lines.append(f"║   Blocked IPs:        {rule_stats.blocked_ips:>12}                        ║")
            lines.append(f"║   Blocked Apps:       {rule_stats.blocked_apps:>12}                        ║")
            lines.append(f"║   Blocked Domains:    {rule_stats.blocked_domains:>12}                        ║")
            lines.append(f"║   Blocked Ports:      {rule_stats.blocked_ports:>12}                        ║")

        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines)

    def generate_classification_report(self) -> str:
        """Equivalent of DPIEngine::generateClassificationReport()"""
        if self._fp_manager:
            return self._fp_manager.generate_classification_report()
        return ""

    def get_stats(self) -> DPIStats:
        """Equivalent of DPIEngine::getStats()"""
        return self._stats

    def print_status(self) -> None:
        """Equivalent of DPIEngine::printStatus()"""
        total = self._stats.load("total_packets")
        fwd   = self._stats.load("forwarded_packets")
        drop  = self._stats.load("dropped_packets")
        print(f"\n--- Live Status ---")
        print(f"Packets: {total} | Forwarded: {fwd} | Dropped: {drop}")
        if self._fp_manager:
            fp_stats = self._fp_manager.get_aggregated_stats()
            print(f"Connections: {fp_stats.total_connections}")

    @property
    def rule_manager(self) -> Optional[RuleManager]:
        return self._rule_manager

    @property
    def config(self) -> "DPIEngine.Config":
        return self._config

    def is_running(self) -> bool:
        return self._running.is_set()
