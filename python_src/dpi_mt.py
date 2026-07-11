#!/usr/bin/env python3
"""
dpi_mt.py
---------
Equivalent of src/dpi_mt.cpp (C++)

Multi-threaded DPI Engine – Self-contained version.
All classes are defined locally in this one file (mirrors the single-file C++ source).

Architecture: Reader → LB threads → FP threads → Output thread

Usage:
    python dpi_mt.py <input.pcap> <output.pcap> [options]

Options:
    --block-ip <ip>        Block source IP
    --block-app <app>      Block application (YouTube, Facebook, etc.)
    --block-domain <dom>   Block domain (substring match)
    --lbs <n>              Number of load balancer threads (default: 2)
    --fps <n>              FP threads per LB (default: 2)
"""

import sys
import queue
import threading
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

sys.path.insert(0, str(Path(__file__).parent))

from pcap_reader import PcapReader, PcapPacketHeader
from packet_parser import PacketParser
from sni_extractor import SNIExtractor, HTTPHostExtractor
from dpi_types import AppType, FiveTuple, app_type_to_string, sni_to_app_type


# =============================================================================
# TSQueue  – equivalent of template<typename T> class TSQueue in dpi_mt.cpp
# =============================================================================
class TSQueue:
    """Bounded thread-safe FIFO queue."""

    def __init__(self, max_size: int = 10_000):
        self._q        = queue.Queue(maxsize=max_size)
        self._shutdown = threading.Event()

    def push(self, item) -> None:
        while not self._shutdown.is_set():
            try:
                self._q.put(item, timeout=0.1)
                return
            except queue.Full:
                continue

    def pop(self, timeout_ms: int = 100):
        if self._shutdown.is_set() and self._q.empty():
            return None
        try:
            return self._q.get(timeout=timeout_ms / 1000.0)
        except queue.Empty:
            return None

    def shutdown(self) -> None:
        self._shutdown.set()

    def size(self) -> int:
        return self._q.qsize()

    def is_shutdown(self) -> bool:
        return self._shutdown.is_set()


# =============================================================================
# Packet  – equivalent of struct Packet in dpi_mt.cpp
# =============================================================================
@dataclass
class Packet:
    id:             int       = 0
    ts_sec:         int       = 0
    ts_usec:        int       = 0
    tuple:          FiveTuple = field(default_factory=FiveTuple)
    data:           bytes     = b""
    tcp_flags:      int       = 0
    payload_offset: int       = 0
    payload_length: int       = 0


# =============================================================================
# FlowEntry  – equivalent of struct FlowEntry in dpi_mt.cpp
# =============================================================================
@dataclass
class FlowEntry:
    tuple:      FiveTuple = field(default_factory=FiveTuple)
    app_type:   AppType   = AppType.UNKNOWN
    sni:        str       = ""
    packets:    int       = 0
    bytes_:     int       = 0
    blocked:    bool      = False
    classified: bool      = False


# =============================================================================
# Rules  – equivalent of class Rules in dpi_mt.cpp
# =============================================================================
def _parse_ip(ip: str) -> int:
    parts = ip.split(".")
    result = 0
    for i, p in enumerate(parts):
        try:
            result |= (int(p) & 0xFF) << (i * 8)
        except ValueError:
            pass
    return result


class Rules:
    def __init__(self):
        self._lock          = threading.Lock()
        self._blocked_ips:    Set[int]     = set()
        self._blocked_apps:   Set[AppType] = set()
        self._blocked_domains: List[str]   = []

    def block_ip(self, ip: str) -> None:
        with self._lock:
            self._blocked_ips.add(_parse_ip(ip))
        print(f"[Rules] Blocked IP: {ip}")

    def block_app(self, app: str) -> None:
        with self._lock:
            for i in range(int(AppType.APP_COUNT)):
                if app_type_to_string(AppType(i)) == app:
                    self._blocked_apps.add(AppType(i))
                    print(f"[Rules] Blocked app: {app}")
                    return
        print(f"[Rules] Unknown app: {app}", file=sys.stderr)

    def block_domain(self, domain: str) -> None:
        with self._lock:
            self._blocked_domains.append(domain)
        print(f"[Rules] Blocked domain: {domain}")

    def is_blocked(self, src_ip: int, app: AppType, sni: str) -> bool:
        with self._lock:
            if src_ip in self._blocked_ips:
                return True
            if app in self._blocked_apps:
                return True
            for dom in self._blocked_domains:
                if dom in sni:
                    return True
        return False


# =============================================================================
# Stats  – equivalent of struct Stats in dpi_mt.cpp
# =============================================================================
class Stats:
    def __init__(self):
        self._lock         = threading.Lock()
        self.total_packets = 0
        self.total_bytes   = 0
        self.forwarded     = 0
        self.dropped       = 0
        self.tcp_packets   = 0
        self.udp_packets   = 0
        self.app_counts:    Dict[AppType, int] = {}
        self.detected_snis: Dict[str, AppType] = {}

    def record_app(self, app: AppType, sni: str) -> None:
        with self._lock:
            self.app_counts[app] = self.app_counts.get(app, 0) + 1
            if sni:
                self.detected_snis[sni] = app


# =============================================================================
# FastPath  – equivalent of class FastPath in dpi_mt.cpp
# =============================================================================
class FastPath:
    def __init__(self, id_: int, rules: Rules, stats: Stats, output_queue: TSQueue):
        self._id           = id_
        self._rules        = rules
        self._stats        = stats
        self._output_queue = output_queue
        self._input_queue  = TSQueue(10_000)
        self._flows: Dict[FiveTuple, FlowEntry] = {}

        self._running   = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._processed = 0

    def start(self) -> None:
        self._running.set()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name=f"FP{self._id}")
        self._thread.start()

    def stop(self) -> None:
        self._running.clear()
        self._input_queue.shutdown()
        if self._thread:
            self._thread.join()

    @property
    def queue(self) -> TSQueue:
        return self._input_queue

    def processed(self) -> int:
        return self._processed

    def _run(self) -> None:
        while self._running.is_set():
            pkt = self._input_queue.pop(100)
            if pkt is None:
                continue

            self._processed += 1

            # Get or create flow
            if pkt.tuple not in self._flows:
                self._flows[pkt.tuple] = FlowEntry(tuple=pkt.tuple)
            flow = self._flows[pkt.tuple]
            flow.packets += 1
            flow.bytes_  += len(pkt.data)

            # Classify
            if not flow.classified:
                self._classify_flow(pkt, flow)

            # Check blocking
            if not flow.blocked:
                flow.blocked = self._rules.is_blocked(
                    pkt.tuple.src_ip, flow.app_type, flow.sni
                )

            # Record stats
            self._stats.record_app(flow.app_type, flow.sni)

            # Forward or drop
            if flow.blocked:
                self._stats.dropped += 1
            else:
                self._stats.forwarded += 1
                self._output_queue.push(pkt)

    def _classify_flow(self, pkt: Packet, flow: FlowEntry) -> None:
        # TLS SNI
        if pkt.tuple.dst_port == 443 and pkt.payload_length > 5:
            payload = pkt.data[pkt.payload_offset:
                                pkt.payload_offset + pkt.payload_length]
            sni = SNIExtractor.extract(payload, len(payload))
            if sni:
                flow.sni        = sni
                flow.app_type   = sni_to_app_type(sni)
                flow.classified = True
                return

        # HTTP Host
        if pkt.tuple.dst_port == 80 and pkt.payload_length > 10:
            payload = pkt.data[pkt.payload_offset:
                                pkt.payload_offset + pkt.payload_length]
            host = HTTPHostExtractor.extract(payload, len(payload))
            if host:
                flow.sni        = host
                flow.app_type   = sni_to_app_type(host)
                flow.classified = True
                return

        # DNS
        if pkt.tuple.dst_port == 53 or pkt.tuple.src_port == 53:
            flow.app_type   = AppType.DNS
            flow.classified = True
            return

        # Port-based fallback (don't mark classified – SNI might come later)
        if pkt.tuple.dst_port == 443:
            flow.app_type = AppType.HTTPS
        elif pkt.tuple.dst_port == 80:
            flow.app_type = AppType.HTTP


# =============================================================================
# LoadBalancer  – equivalent of class LoadBalancer in dpi_mt.cpp
# =============================================================================
class LoadBalancer:
    def __init__(self, id_: int, fps: List[FastPath]):
        self._id       = id_
        self._fps      = fps
        self._num_fps  = len(fps)
        self._input_queue = TSQueue(10_000)
        self._running  = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._dispatched = 0

    def start(self) -> None:
        self._running.set()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name=f"LB{self._id}")
        self._thread.start()

    def stop(self) -> None:
        self._running.clear()
        self._input_queue.shutdown()
        if self._thread:
            self._thread.join()

    @property
    def queue(self) -> TSQueue:
        return self._input_queue

    def dispatched(self) -> int:
        return self._dispatched

    def _run(self) -> None:
        while self._running.is_set():
            pkt = self._input_queue.pop(100)
            if pkt is None:
                continue
            fp_idx = hash(pkt.tuple) % self._num_fps
            self._fps[fp_idx].queue.push(pkt)
            self._dispatched += 1


# =============================================================================
# DPIEngine  – equivalent of class DPIEngine in dpi_mt.cpp
# =============================================================================
class DPIEngine:
    @dataclass
    class Config:
        num_lbs:    int = 2
        fps_per_lb: int = 2

    def __init__(self, cfg: "DPIEngine.Config"):
        self._config    = cfg
        total_fps = cfg.num_lbs * cfg.fps_per_lb

        print()
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║              DPI ENGINE v2.0 (Multi-threaded)                 ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║ Load Balancers: {cfg.num_lbs:>2}    FPs per LB: {cfg.fps_per_lb:>2}"
              f"    Total FPs: {total_fps:>2}     ║")
        print("╚══════════════════════════════════════════════════════════════╝\n")

        self._rules        = Rules()
        self._stats        = Stats()
        self._output_queue = TSQueue(10_000)

        # Create FP threads
        self._fps: List[FastPath] = [
            FastPath(i, self._rules, self._stats, self._output_queue)
            for i in range(total_fps)
        ]

        # Create LB threads (each manages a subset of FPs)
        self._lbs: List[LoadBalancer] = []
        for lb in range(cfg.num_lbs):
            start    = lb * cfg.fps_per_lb
            lb_fps   = self._fps[start: start + cfg.fps_per_lb]
            self._lbs.append(LoadBalancer(lb, lb_fps))

    def block_ip(self, ip: str) -> None:
        self._rules.block_ip(ip)

    def block_app(self, app: str) -> None:
        self._rules.block_app(app)

    def block_domain(self, dom: str) -> None:
        self._rules.block_domain(dom)

    def process(self, input_file: str, output_file: str) -> bool:
        reader = PcapReader()
        if not reader.open(input_file):
            return False

        try:
            out_f = open(output_file, "wb")
        except OSError as exc:
            print(f"Cannot open output file: {exc}", file=sys.stderr)
            return False

        # Write PCAP header
        out_f.write(reader.global_header.to_bytes())

        # Start all threads
        for fp in self._fps:
            fp.start()
        for lb in self._lbs:
            lb.start()

        # Output writer thread
        output_running = threading.Event()
        output_running.set()

        def _output_writer():
            while output_running.is_set() or self._output_queue.size() > 0:
                pkt = self._output_queue.pop(50)
                if pkt is None:
                    continue
                phdr = PcapPacketHeader(
                    ts_sec   = pkt.ts_sec,
                    ts_usec  = pkt.ts_usec,
                    incl_len = len(pkt.data),
                    orig_len = len(pkt.data),
                )
                out_f.write(phdr.to_bytes())
                out_f.write(pkt.data)

        output_thread = threading.Thread(target=_output_writer, daemon=True,
                                         name="OutputWriter")
        output_thread.start()

        # Read and dispatch
        print("[Reader] Processing packets...")

        def _parse_ip_str(s: str) -> int:
            parts = s.split(".")
            r = 0
            for i, p in enumerate(parts):
                try:
                    r |= (int(p) & 0xFF) << (i * 8)
                except ValueError:
                    pass
            return r

        pkt_id = 0
        for raw in reader:
            parsed = PacketParser.parse(raw)
            if parsed is None:
                continue
            if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
                continue

            pkt            = Packet()
            pkt.id         = pkt_id
            pkt.ts_sec     = raw.header.ts_sec
            pkt.ts_usec    = raw.header.ts_usec
            pkt.tcp_flags  = parsed.tcp_flags
            pkt.data       = raw.data

            pkt.tuple.src_ip   = _parse_ip_str(parsed.src_ip)
            pkt.tuple.dst_ip   = _parse_ip_str(parsed.dest_ip)
            pkt.tuple.src_port = parsed.src_port
            pkt.tuple.dst_port = parsed.dest_port
            pkt.tuple.protocol = parsed.protocol

            # Payload offset
            pkt.payload_offset = 14
            if len(pkt.data) > 14:
                ip_ihl = pkt.data[14] & 0x0F
                pkt.payload_offset += ip_ihl * 4
                if parsed.has_tcp and pkt.payload_offset + 12 < len(pkt.data):
                    tcp_off = (pkt.data[pkt.payload_offset + 12] >> 4) & 0x0F
                    pkt.payload_offset += tcp_off * 4
                elif parsed.has_udp:
                    pkt.payload_offset += 8
                if pkt.payload_offset < len(pkt.data):
                    pkt.payload_length = len(pkt.data) - pkt.payload_offset

            self._stats.total_packets += 1
            self._stats.total_bytes   += len(pkt.data)
            if parsed.has_tcp:
                self._stats.tcp_packets += 1
            elif parsed.has_udp:
                self._stats.udp_packets += 1

            # Dispatch to LB
            lb_idx = hash(pkt.tuple) % len(self._lbs)
            self._lbs[lb_idx].queue.push(pkt)
            pkt_id += 1

        print(f"[Reader] Done reading {pkt_id} packets")
        reader.close()

        # Drain queues
        import time
        time.sleep(0.5)

        for lb in self._lbs:
            lb.stop()
        for fp in self._fps:
            fp.stop()

        output_running.clear()
        self._output_queue.shutdown()
        output_thread.join()
        out_f.close()

        self._print_report()
        return True

    def _print_report(self) -> None:
        s = self._stats
        print()
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║                      PROCESSING REPORT                        ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║ Total Packets:      {s.total_packets:>12}                           ║")
        print(f"║ Total Bytes:        {s.total_bytes:>12}                           ║")
        print(f"║ TCP Packets:        {s.tcp_packets:>12}                           ║")
        print(f"║ UDP Packets:        {s.udp_packets:>12}                           ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║ Forwarded:          {s.forwarded:>12}                           ║")
        print(f"║ Dropped:            {s.dropped:>12}                           ║")

        # Thread stats
        print("╠══════════════════════════════════════════════════════════════╣")
        print("║ THREAD STATISTICS                                             ║")
        for lb in self._lbs:
            print(f"║   LB{lb._id} dispatched:   {lb.dispatched():>12}                           ║")
        for fp in self._fps:
            print(f"║   FP{fp._id} processed:    {fp.processed():>12}                           ║")

        # App distribution
        print("╠══════════════════════════════════════════════════════════════╣")
        print("║                   APPLICATION BREAKDOWN                       ║")
        print("╠══════════════════════════════════════════════════════════════╣")

        with s._lock:
            sorted_apps = sorted(s.app_counts.items(), key=lambda x: x[1], reverse=True)
            total = s.total_packets
            for app, count in sorted_apps:
                pct = 100.0 * count / total if total > 0 else 0
                bar = "#" * int(pct / 5)
                print(f"║ {app_type_to_string(app):<15}{count:>8} {pct:5.1f}% {bar:<20}  ║")

            print("╚══════════════════════════════════════════════════════════════╝")

            if s.detected_snis:
                print("\n[Detected Domains/SNIs]")
                for sni, app in s.detected_snis.items():
                    print(f"  - {sni} -> {app_type_to_string(app)}")


# =============================================================================
# printUsage / main
# =============================================================================
def print_usage_mt(prog: str) -> None:
    print(f"""
DPI Engine v2.0 - Multi-threaded Deep Packet Inspection
========================================================

Usage: {prog} <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block source IP
  --block-app <app>      Block application (YouTube, Facebook, etc.)
  --block-domain <dom>   Block domain (substring match)
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)

Example:
  {prog} capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
""")


def main() -> int:
    if len(sys.argv) < 3:
        print_usage_mt(sys.argv[0])
        return 1

    input_file  = sys.argv[1]
    output_file = sys.argv[2]

    cfg            = DPIEngine.Config()
    block_ips:    list = []
    block_apps:   list = []
    block_domains: list = []

    i = 3
    while i < len(sys.argv):
        arg = sys.argv[i]
        if arg == "--block-ip" and i + 1 < len(sys.argv):
            i += 1
            block_ips.append(sys.argv[i])
        elif arg == "--block-app" and i + 1 < len(sys.argv):
            i += 1
            block_apps.append(sys.argv[i])
        elif arg == "--block-domain" and i + 1 < len(sys.argv):
            i += 1
            block_domains.append(sys.argv[i])
        elif arg == "--lbs" and i + 1 < len(sys.argv):
            i += 1
            cfg.num_lbs = int(sys.argv[i])
        elif arg == "--fps" and i + 1 < len(sys.argv):
            i += 1
            cfg.fps_per_lb = int(sys.argv[i])
        i += 1

    engine = DPIEngine(cfg)

    for ip  in block_ips:
        engine.block_ip(ip)
    for app in block_apps:
        engine.block_app(app)
    for dom in block_domains:
        engine.block_domain(dom)

    if not engine.process(input_file, output_file):
        return 1

    print(f"\nOutput written to: {output_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
