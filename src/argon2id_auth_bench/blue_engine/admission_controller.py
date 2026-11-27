"""
Real-Time Memory-Budget Admission Controller & Per-Client Token Bucket Guard.

Prevents Out-Of-Memory (OOM) exhaustion and tail-latency collapse when an
authentication endpoint serving memory-hard Argon2id hashes receives concurrent
verification floods.
"""

from __future__ import annotations

import threading
import time
from typing import Dict

from argon2id_auth_bench.blue_engine.baseline_kdfs import MultiKdfVerifier
from argon2id_auth_bench.models import (
    AdmissionDecision,
    AdmissionStatus,
    AuthGatewayStats,
)


class MemoryBudgetAdmissionController:
    """
    Bounds total concurrent Argon2id heap allocation to `max_memory_budget_kib`
    while enforcing per-client token-bucket rate limits.
    """

    def __init__(
        self,
        max_memory_budget_kib: int = 262144,
        per_client_burst: int = 5,
        per_client_refill_per_sec: float = 2.0,
        acquire_timeout_s: float = 0.05,
    ):
        if max_memory_budget_kib < 8192:
            raise ValueError("max_memory_budget_kib must be >= 8192 KiB")
        self.max_memory_budget_kib = max_memory_budget_kib
        self.per_client_burst = float(per_client_burst)
        self.per_client_refill_per_sec = per_client_refill_per_sec
        self.acquire_timeout_s = acquire_timeout_s

        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._active_memory_kib = 0
        self._buckets: Dict[str, tuple[float, float]] = {}
        self.stats = AuthGatewayStats()

    def _allow_client(self, client_id: str, now: float) -> bool:
        tokens, last_ts = self._buckets.get(client_id, (self.per_client_burst, now))
        elapsed = max(0.0, now - last_ts)
        tokens = min(self.per_client_burst, tokens + elapsed * self.per_client_refill_per_sec)
        if tokens < 1.0:
            self._buckets[client_id] = (tokens, now)
            return False
        self._buckets[client_id] = (tokens - 1.0, now)
        return True

    def verify_with_admission(
        self,
        client_id: str,
        password: str | bytes,
        encoded_hash: str,
    ) -> AdmissionDecision:
        """
        Subject a KDF verification request ($argon2id$, $scrypt$, or $pbkdf2-sha256$)
        to per-client rate limiting and global memory-budget admission before
        allocating KDF arenas.
        """
        _, req_mem_kib = MultiKdfVerifier.extract_memory_kib(encoded_hash)
        t_enter = time.perf_counter()

        with self._cond:
            self.stats.total_requests += 1
            if not self._allow_client(client_id, time.monotonic()):
                self.stats.rate_limited_requests += 1
                decision = AdmissionDecision(
                    status=AdmissionStatus.RATE_LIMITED,
                    client_id=client_id,
                    wait_ms=0.0,
                    active_memory_kib=self._active_memory_kib,
                    verified=False,
                )
                self.stats.decisions.append(decision)
                return decision

            deadline = time.monotonic() + self.acquire_timeout_s
            while self._active_memory_kib + req_mem_kib > self.max_memory_budget_kib:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.stats.shed_memory_requests += 1
                    decision = AdmissionDecision(
                        status=AdmissionStatus.SHED_MEMORY_BUDGET,
                        client_id=client_id,
                        wait_ms=(time.perf_counter() - t_enter) * 1000.0,
                        active_memory_kib=self._active_memory_kib,
                        verified=False,
                    )
                    self.stats.decisions.append(decision)
                    return decision
                self._cond.wait(timeout=remaining)

            self._active_memory_kib += req_mem_kib
            if self._active_memory_kib > self.stats.peak_active_memory_kib:
                self.stats.peak_active_memory_kib = self._active_memory_kib
            self.stats.admitted_requests += 1
            active_snapshot = self._active_memory_kib

        wait_ms = (time.perf_counter() - t_enter) * 1000.0
        try:
            verified, telemetry = MultiKdfVerifier.verify_any(password, encoded_hash)
        finally:
            with self._cond:
                self._active_memory_kib -= req_mem_kib
                self._cond.notify_all()

        total_ms = (time.perf_counter() - t_enter) * 1000.0
        with self._lock:
            self.stats.latencies_ms.append(total_ms)
            decision = AdmissionDecision(
                status=AdmissionStatus.ADMITTED,
                client_id=client_id,
                wait_ms=wait_ms,
                active_memory_kib=active_snapshot,
                verified=verified,
            )
            self.stats.decisions.append(decision)
        return decision
