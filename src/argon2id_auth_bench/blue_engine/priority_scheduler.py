"""
Multi-Tenant Priority Memory-Budget Admission Controller.

Extends global KDF heap bounding with priority queuing (CRITICAL > STANDARD > BULK),
anti-starvation aging, per-tenant concurrent memory quotas, and per-client token
buckets so noisy-neighbor or bulk flood traffic cannot starve high-priority
interactive or administrative authentications.
"""

from __future__ import annotations

import heapq
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from argon2id_auth_bench.blue_engine.baseline_kdfs import MultiKdfVerifier
from argon2id_auth_bench.models import (
    AdmissionDecision,
    AdmissionStatus,
    AuthGatewayStats,
    TenantTier,
    TierStats,
)


@dataclass(order=True)
class _QueuedWaiter:
    priority_score: float
    seq: int
    event: threading.Event = field(compare=False)
    tier: TenantTier = field(compare=False)
    tenant_id: str = field(compare=False)
    req_mem_kib: int = field(compare=False)
    enqueued_at: float = field(compare=False)
    cancelled: bool = field(default=False, compare=False)


class MultiTenantPriorityController:
    """
    Priority-aware KDF admission controller with:
    1. Per-client token-bucket rate limiting (flood isolation).
    2. Per-tenant concurrent memory cap (`max_tenant_share` of `max_memory_budget_kib`).
    3. Strict tier priority queue (`CRITICAL` < `STANDARD` < `BULK`) with
       time-based aging (`aging_rate_per_sec`) to prevent starvation.
    """

    def __init__(
        self,
        max_memory_budget_kib: int = 262144,
        per_client_burst: int = 5,
        per_client_refill_per_sec: float = 2.0,
        acquire_timeout_s: float = 0.25,
        max_tenant_share: float = 0.75,
        aging_rate_per_sec: float = 10.0,
    ):
        if max_memory_budget_kib < 8192:
            raise ValueError("max_memory_budget_kib must be >= 8192 KiB")
        if not (0.1 <= max_tenant_share <= 1.0):
            raise ValueError("max_tenant_share must be in [0.1, 1.0]")

        self.max_memory_budget_kib = max_memory_budget_kib
        self.per_client_burst = float(per_client_burst)
        self.per_client_refill_per_sec = per_client_refill_per_sec
        self.acquire_timeout_s = acquire_timeout_s
        self.max_tenant_share = max_tenant_share
        self.aging_rate_per_sec = aging_rate_per_sec

        self._lock = threading.Lock()
        self._active_memory_kib = 0
        self._tenant_active_kib: Dict[str, int] = {}
        self._buckets: Dict[str, tuple[float, float]] = {}
        self._wait_heap: List[_QueuedWaiter] = []
        self._seq_counter = 0

        self.stats = AuthGatewayStats()
        self.tier_stats: Dict[TenantTier, TierStats] = {
            tier: TierStats(tier=tier) for tier in TenantTier
        }

    def _allow_client(self, client_key: str, now: float) -> bool:
        tokens, last_ts = self._buckets.get(client_key, (self.per_client_burst, now))
        elapsed = max(0.0, now - last_ts)
        tokens = min(self.per_client_burst, tokens + elapsed * self.per_client_refill_per_sec)
        if tokens < 1.0:
            self._buckets[client_key] = (tokens, now)
            return False
        self._buckets[client_key] = (tokens - 1.0, now)
        return True

    def _can_admit_locked(self, tenant_id: str, req_mem_kib: int) -> bool:
        if self._active_memory_kib + req_mem_kib > self.max_memory_budget_kib:
            return False
        tenant_cap = max(req_mem_kib, int(self.max_memory_budget_kib * self.max_tenant_share))
        if self._tenant_active_kib.get(tenant_id, 0) + req_mem_kib > tenant_cap:
            return False
        return True

    def _effective_priority(self, tier: TenantTier, enqueued_at: float, now: float) -> float:
        # Lower score = higher priority. Tier 0=0, Tier 1=100, Tier 2=200.
        # Aging subtracts `aging_rate_per_sec * waited_s` so older requests rise.
        waited_s = max(0.0, now - enqueued_at)
        return float(tier.value) * 100.0 - waited_s * self.aging_rate_per_sec

    def _wake_eligible_waiters_locked(self) -> None:
        now = time.monotonic()
        # Re-score active waiters with aging and wake the highest-priority eligible waiter(s)
        active_waiters: List[_QueuedWaiter] = []
        while self._wait_heap:
            w = heapq.heappop(self._wait_heap)
            if not w.cancelled:
                w.priority_score = self._effective_priority(w.tier, w.enqueued_at, now)
                active_waiters.append(w)

        heapq.heapify(active_waiters)
        deferred: List[_QueuedWaiter] = []

        while active_waiters:
            top = heapq.heappop(active_waiters)
            if self._can_admit_locked(top.tenant_id, top.req_mem_kib):
                # Reserve memory immediately before waking so a lower-priority
                # arrival cannot race ahead of the woken waiter.
                self._active_memory_kib += top.req_mem_kib
                self._tenant_active_kib[top.tenant_id] = (
                    self._tenant_active_kib.get(top.tenant_id, 0) + top.req_mem_kib
                )
                if self._active_memory_kib > self.stats.peak_active_memory_kib:
                    self.stats.peak_active_memory_kib = self._active_memory_kib
                top.event.set()
            else:
                deferred.append(top)

        for d in deferred:
            heapq.heappush(self._wait_heap, d)

    def verify_with_priority(
        self,
        tenant_id: str,
        client_id: str,
        password: str | bytes,
        encoded_hash: str,
        tier: TenantTier = TenantTier.STANDARD,
    ) -> AdmissionDecision:
        """
        Verify a PHC-encoded password under multi-tenant priority admission control.
        """
        _, req_mem_kib = MultiKdfVerifier.extract_memory_kib(encoded_hash)
        t_enter = time.perf_counter()
        client_key = f"{tenant_id}:{client_id}"
        waiter: Optional[_QueuedWaiter] = None
        admitted_immediately = False

        with self._lock:
            self.stats.total_requests += 1
            t_stat = self.tier_stats[tier]
            t_stat.total_requests += 1

            # CRITICAL tier bypasses per-client token-bucket throttling if desired,
            # or still enforces bucket; here we give CRITICAL 2x burst headroom via
            # separate bucket key or standard check. Enforcing bucket on all keeps
            # single-client compromised-key floods bounded.
            if not self._allow_client(client_key, time.monotonic()):
                self.stats.rate_limited_requests += 1
                t_stat.rate_limited_requests += 1
                decision = AdmissionDecision(
                    status=AdmissionStatus.RATE_LIMITED,
                    client_id=client_key,
                    wait_ms=0.0,
                    active_memory_kib=self._active_memory_kib,
                    verified=False,
                )
                self.stats.decisions.append(decision)
                return decision

            if not self._wait_heap and self._can_admit_locked(tenant_id, req_mem_kib):
                self._active_memory_kib += req_mem_kib
                self._tenant_active_kib[tenant_id] = (
                    self._tenant_active_kib.get(tenant_id, 0) + req_mem_kib
                )
                if self._active_memory_kib > self.stats.peak_active_memory_kib:
                    self.stats.peak_active_memory_kib = self._active_memory_kib
                self.stats.admitted_requests += 1
                t_stat.admitted_requests += 1
                active_snapshot = self._active_memory_kib
                admitted_immediately = True
            else:
                now = time.monotonic()
                self._seq_counter += 1
                waiter = _QueuedWaiter(
                    priority_score=self._effective_priority(tier, now, now),
                    seq=self._seq_counter,
                    event=threading.Event(),
                    tier=tier,
                    tenant_id=tenant_id,
                    req_mem_kib=req_mem_kib,
                    enqueued_at=now,
                )
                heapq.heappush(self._wait_heap, waiter)

        if not admitted_immediately and waiter is not None:
            woke = waiter.event.wait(timeout=self.acquire_timeout_s)
            with self._lock:
                t_stat = self.tier_stats[tier]
                if not woke and not waiter.event.is_set():
                    waiter.cancelled = True
                    self.stats.shed_memory_requests += 1
                    t_stat.shed_memory_requests += 1
                    wait_ms = (time.perf_counter() - t_enter) * 1000.0
                    t_stat.wait_times_ms.append(wait_ms)
                    decision = AdmissionDecision(
                        status=AdmissionStatus.SHED_MEMORY_BUDGET,
                        client_id=client_key,
                        wait_ms=wait_ms,
                        active_memory_kib=self._active_memory_kib,
                        verified=False,
                    )
                    self.stats.decisions.append(decision)
                    return decision
                self.stats.admitted_requests += 1
                t_stat.admitted_requests += 1
                active_snapshot = self._active_memory_kib

        wait_ms = (time.perf_counter() - t_enter) * 1000.0
        try:
            verified, _ = MultiKdfVerifier.verify_any(password, encoded_hash)
        finally:
            with self._lock:
                self._active_memory_kib -= req_mem_kib
                remaining_tenant = self._tenant_active_kib.get(tenant_id, 0) - req_mem_kib
                if remaining_tenant <= 0:
                    self._tenant_active_kib.pop(tenant_id, None)
                else:
                    self._tenant_active_kib[tenant_id] = remaining_tenant
                self._wake_eligible_waiters_locked()

        total_ms = (time.perf_counter() - t_enter) * 1000.0
        with self._lock:
            self.stats.latencies_ms.append(total_ms)
            t_stat = self.tier_stats[tier]
            t_stat.latencies_ms.append(total_ms)
            t_stat.wait_times_ms.append(wait_ms)
            decision = AdmissionDecision(
                status=AdmissionStatus.ADMITTED,
                client_id=client_key,
                wait_ms=wait_ms,
                active_memory_kib=active_snapshot,
                verified=verified,
            )
            self.stats.decisions.append(decision)
        return decision
