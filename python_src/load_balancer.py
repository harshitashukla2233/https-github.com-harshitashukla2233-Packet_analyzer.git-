"""
load_balancer.py
----------------
Equivalent of load_balancer.h + load_balancer.cpp (C++)

Classes:
  LoadBalancer  – One LB worker thread (hash-based FP selection)
  LBManager     – Creates and manages multiple LB threads
"""

import threading
from dataclasses import dataclass, field
from typing import List

from dpi_types import FiveTuple, PacketJob
from thread_safe_queue import ThreadSafeQueue


# ============================================================================
# LoadBalancer  (matches C++ class LoadBalancer)
# ============================================================================
class LoadBalancer:
    """
    One Load Balancer thread.
    Receives packets from the reader, hashes the 5-tuple, and forwards to
    the appropriate FP queue.
    Equivalent of C++ class LoadBalancer in load_balancer.h / load_balancer.cpp.
    """

    @dataclass
    class LBStats:
        packets_received:  int            = 0
        packets_dispatched: int           = 0
        per_fp_packets:    List[int]      = field(default_factory=list)

    def __init__(self, lb_id: int,
                 fp_queues: List[ThreadSafeQueue],
                 fp_start_id: int = 0):
        self._lb_id        = lb_id
        self._fp_start_id  = fp_start_id
        self._num_fps      = len(fp_queues)
        self._input_queue  = ThreadSafeQueue(10_000)
        self._fp_queues    = fp_queues

        # Statistics
        self._packets_received   = 0
        self._packets_dispatched = 0
        self._per_fp_counts      = [0] * self._num_fps

        self._running = threading.Event()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------
    # start()
    # ------------------------------------------------------------------
    def start(self) -> None:
        """Equivalent of LoadBalancer::start()"""
        if self._running.is_set():
            return
        self._running.set()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name=f"LB{self._lb_id}")
        self._thread.start()
        fp_end = self._fp_start_id + self._num_fps - 1
        print(f"[LB{self._lb_id}] Started (serving FP{self._fp_start_id}-FP{fp_end})")

    # ------------------------------------------------------------------
    # stop()
    # ------------------------------------------------------------------
    def stop(self) -> None:
        """Equivalent of LoadBalancer::stop()"""
        if not self._running.is_set():
            return
        self._running.clear()
        self._input_queue.shutdown()
        if self._thread is not None:
            self._thread.join()
        print(f"[LB{self._lb_id}] Stopped")

    # ------------------------------------------------------------------
    # input_queue property
    # ------------------------------------------------------------------
    @property
    def input_queue(self) -> ThreadSafeQueue:
        """Equivalent of LoadBalancer::getInputQueue()"""
        return self._input_queue

    def get_stats(self) -> "LoadBalancer.LBStats":
        """Equivalent of LoadBalancer::getStats()"""
        return LoadBalancer.LBStats(
            packets_received   = self._packets_received,
            packets_dispatched = self._packets_dispatched,
            per_fp_packets     = list(self._per_fp_counts),
        )

    @property
    def lb_id(self) -> int:
        return self._lb_id

    def is_running(self) -> bool:
        return self._running.is_set()

    # ------------------------------------------------------------------
    # _run()  – main loop
    # ------------------------------------------------------------------
    def _run(self) -> None:
        """Equivalent of LoadBalancer::run()"""
        while self._running.is_set():
            job = self._input_queue.pop_with_timeout(100)
            if job is None:
                continue

            self._packets_received += 1

            fp_index = self._select_fp(job.tuple)
            self._fp_queues[fp_index].push(job)

            self._packets_dispatched += 1
            self._per_fp_counts[fp_index] += 1

    # ------------------------------------------------------------------
    # _select_fp()
    # ------------------------------------------------------------------
    def _select_fp(self, tuple_: FiveTuple) -> int:
        """
        Hash five-tuple and map to one of this LB's FP slots.
        Equivalent of LoadBalancer::selectFP().
        """
        return hash(tuple_) % self._num_fps


# ============================================================================
# LBManager  (matches C++ class LBManager)
# ============================================================================
class LBManager:
    """
    Creates and manages multiple LoadBalancer threads.
    Equivalent of C++ class LBManager in load_balancer.h / load_balancer.cpp.
    """

    @dataclass
    class AggregatedStats:
        total_received:  int = 0
        total_dispatched: int = 0

    def __init__(self, num_lbs: int, fps_per_lb: int,
                 fp_queues: List[ThreadSafeQueue]):
        self._fps_per_lb = fps_per_lb
        self._lbs: List[LoadBalancer] = []

        for lb_id in range(num_lbs):
            fp_start = lb_id * fps_per_lb
            lb_fp_queues = fp_queues[fp_start: fp_start + fps_per_lb]
            self._lbs.append(LoadBalancer(lb_id, lb_fp_queues, fp_start))

        print(f"[LBManager] Created {num_lbs} load balancers, {fps_per_lb} FPs each")

    def start_all(self) -> None:
        """Equivalent of LBManager::startAll()"""
        for lb in self._lbs:
            lb.start()

    def stop_all(self) -> None:
        """Equivalent of LBManager::stopAll()"""
        for lb in self._lbs:
            lb.stop()

    def get_lb_for_packet(self, tuple_: FiveTuple) -> LoadBalancer:
        """Equivalent of LBManager::getLBForPacket()"""
        lb_index = hash(tuple_) % len(self._lbs)
        return self._lbs[lb_index]

    def get_lb(self, idx: int) -> LoadBalancer:
        """Equivalent of LBManager::getLB()"""
        return self._lbs[idx]

    def get_num_lbs(self) -> int:
        return len(self._lbs)

    def get_aggregated_stats(self) -> "LBManager.AggregatedStats":
        """Equivalent of LBManager::getAggregatedStats()"""
        agg = LBManager.AggregatedStats()
        for lb in self._lbs:
            s = lb.get_stats()
            agg.total_received   += s.packets_received
            agg.total_dispatched += s.packets_dispatched
        return agg
