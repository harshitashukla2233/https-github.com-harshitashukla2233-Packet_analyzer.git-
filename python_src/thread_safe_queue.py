"""
thread_safe_queue.py
--------------------
Equivalent of thread_safe_queue.h (C++ template class ThreadSafeQueue<T>)

A bounded, thread-safe FIFO queue with optional shutdown signalling.
"""

import queue
import threading
from typing import Generic, Optional, TypeVar

T = TypeVar("T")


class ThreadSafeQueue(Generic[T]):
    """
    Bounded thread-safe queue.
    Equivalent of C++ template class ThreadSafeQueue<T> in thread_safe_queue.h.

    Python's queue.Queue is already thread-safe, so we wrap it to provide
    the same API as the C++ version:
      push()            – blocking enqueue (blocks if full)
      pop_with_timeout()– dequeue with timeout, returns None on timeout/shutdown
      shutdown()        – signal all waiters to stop
      empty()           – check if queue is empty
      size()            – approximate current size
    """

    def __init__(self, max_size: int = 10_000):
        self._queue     = queue.Queue(maxsize=max_size)
        self._shutdown  = threading.Event()

    # ------------------------------------------------------------------
    # push()  – matches void ThreadSafeQueue::push(T item)
    # ------------------------------------------------------------------
    def push(self, item: T) -> None:
        """
        Enqueue item. Blocks if the queue is full (until space is available
        or the queue is shut down).
        """
        while not self._shutdown.is_set():
            try:
                self._queue.put(item, timeout=0.1)
                return
            except queue.Full:
                continue

    # ------------------------------------------------------------------
    # pop_with_timeout()  – matches popWithTimeout()
    # ------------------------------------------------------------------
    def pop_with_timeout(self, timeout_ms: float = 100) -> Optional[T]:
        """
        Dequeue with a timeout.  Returns None on timeout or shutdown.
        Equivalent of std::optional<T> ThreadSafeQueue::popWithTimeout(chrono::ms).
        """
        if self._shutdown.is_set() and self._queue.empty():
            return None
        try:
            return self._queue.get(timeout=timeout_ms / 1000.0)
        except queue.Empty:
            return None

    # ------------------------------------------------------------------
    # shutdown()  – matches void ThreadSafeQueue::shutdown()
    # ------------------------------------------------------------------
    def shutdown(self) -> None:
        """Signal all waiters that the queue is shutting down."""
        self._shutdown.set()

    # ------------------------------------------------------------------
    # empty() / size()
    # ------------------------------------------------------------------
    def empty(self) -> bool:
        """Equivalent of ThreadSafeQueue::empty()"""
        return self._queue.empty()

    def size(self) -> int:
        """Approximate current queue depth."""
        return self._queue.qsize()

    def is_shutdown(self) -> bool:
        return self._shutdown.is_set()
