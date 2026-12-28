import atexit
import logging
import os
import queue
import threading
import time
from contextlib import closing

from app.models import execute_write, get_db_connection


LOGGER = logging.getLogger(__name__)
_WRITERS = {}
_WRITERS_LOCK = threading.Lock()
_BARRIER_TAG = "__security_log_barrier__"


class SecurityLogWriter:
    """Bounded, per-process batch writer for security events."""

    def __init__(self, db_path, capacity=10000, batch_size=100):
        self.db_path = db_path
        self.batch_size = batch_size
        self._queue = queue.Queue(maxsize=capacity)
        self._thread = None
        self._pid = None
        self._worker_lock = threading.Lock()

    def enqueue(self, event):
        self._ensure_worker()
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            LOGGER.warning("Security log queue full; writing one event inline")
            self._write_batch([event])

    def flush(self, timeout=5):
        self._ensure_worker()
        completed = threading.Event()
        try:
            self._queue.put((_BARRIER_TAG, completed), timeout=timeout)
        except queue.Full:
            return False
        return completed.wait(timeout)

    def _ensure_worker(self):
        process_id = os.getpid()
        with self._worker_lock:
            if self._thread is not None and self._pid == process_id:
                return
            if self._pid is not None and self._pid != process_id:
                self._queue = queue.Queue(maxsize=self._queue.maxsize)
            self._pid = process_id
            self._thread = threading.Thread(
                target=self._run,
                name="security-log-writer",
                daemon=True,
            )
            self._thread.start()

    def _run(self):
        while True:
            item = self._queue.get()
            if self._is_barrier(item):
                item[1].set()
                self._queue.task_done()
                continue

            batch = [item]
            barrier = None
            deadline = time.monotonic() + 0.05
            while len(batch) < self.batch_size:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    item = self._queue.get(timeout=remaining)
                except queue.Empty:
                    break
                if self._is_barrier(item):
                    barrier = item
                    break
                batch.append(item)

            self._write_batch(batch)
            for _ in batch:
                self._queue.task_done()
            if barrier:
                barrier[1].set()
                self._queue.task_done()

    @staticmethod
    def _is_barrier(item):
        return isinstance(item, tuple) and len(item) == 2 and item[0] == _BARRIER_TAG

    def _write_batch(self, events):
        if not events:
            return
        insert_sql = """
            INSERT INTO security_logs (
                source_ip, user_agent, payload, matched_pattern, event_type,
                request_path, request_method
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """
        values = [
            (
                event["source_ip"],
                event["user_agent"],
                event["payload"],
                event["matched_pattern"],
                event["event_type"],
                event["request_path"],
                event["request_method"],
            )
            for event in events
        ]

        error = None
        for attempt in range(3):
            try:
                with closing(get_db_connection(self.db_path)) as connection:
                    connection.executemany(insert_sql, values)
                    connection.commit()
                return
            except Exception as exc:  # Keep the worker alive if SQLite is temporarily busy.
                error = exc
                time.sleep(0.05 * (attempt + 1))

        LOGGER.error("Failed to batch security events: %s", error)
        for row in values:
            try:
                execute_write(insert_sql, row, self.db_path)
            except Exception as fallback_error:
                LOGGER.error("Failed to persist a security event: %s", fallback_error)


def get_security_log_writer(db_path):
    key = str(db_path)
    with _WRITERS_LOCK:
        writer = _WRITERS.get(key)
        if writer is None:
            writer = SecurityLogWriter(db_path)
            _WRITERS[key] = writer
        return writer


def flush_security_log_writers():
    for writer in tuple(_WRITERS.values()):
        writer.flush(timeout=2)


atexit.register(flush_security_log_writers)
