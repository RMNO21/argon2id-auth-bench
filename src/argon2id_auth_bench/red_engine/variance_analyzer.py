"""
Empirical Variance, Quantile Distribution & Concurrency-Scaling Analyzer.

Computes nonparametric quantiles (P25, P50, P75, P95, P99, IQR), coefficient
of variation (CV), tail-amplification ratio (P99/P50), and Student-t 95%
confidence intervals over KDF execution samples and multi-thread contention runs.
"""

from __future__ import annotations

import concurrent.futures
import math
import time
from typing import Dict, List, Sequence

from argon2id_auth_bench.blue_engine.admission_controller import (
    MemoryBudgetAdmissionController,
)
from argon2id_auth_bench.blue_engine.baseline_kdfs import MultiKdfVerifier
from argon2id_auth_bench.blue_engine.priority_scheduler import (
    MultiTenantPriorityController,
)
from argon2id_auth_bench.models import (
    AdmissionStatus,
    ConcurrencyScalingPoint,
    TenantTier,
    VarianceSummary,
)
from argon2id_auth_bench.red_engine.multi_tenant_burst import TenantAuthRequest

# Two-sided Student-t 95% critical values (alpha = 0.05) for df = 1..30
_T_CRIT_95: Dict[int, float] = {
    1: 12.7062,
    2: 4.3027,
    3: 3.1824,
    4: 2.7764,
    5: 2.5706,
    6: 2.4469,
    7: 2.3646,
    8: 2.3060,
    9: 2.2622,
    10: 2.2281,
    11: 2.2010,
    12: 2.1788,
    13: 2.1604,
    14: 2.1448,
    15: 2.1314,
    16: 2.1199,
    17: 2.1098,
    18: 2.1009,
    19: 2.0930,
    20: 2.0860,
    21: 2.0796,
    22: 2.0739,
    23: 2.0687,
    24: 2.0639,
    25: 2.0595,
    26: 2.0555,
    27: 2.0518,
    28: 2.0484,
    29: 2.0452,
    30: 2.0423,
}


def _linear_quantile(sorted_vals: Sequence[float], q: float) -> float:
    """Compute linear-interpolated quantile for q in [0.0, 1.0]."""
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = q * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def _student_t_95(df: int) -> float:
    if df <= 0:
        return 0.0
    if df in _T_CRIT_95:
        return _T_CRIT_95[df]
    # Asymptotic normal quantile + first-order df correction for df > 30
    z = 1.95996398454
    return z + (z ** 3 + z) / (4.0 * df)


class VarianceAnalyzer:
    """
    Statistical analyzer for KDF latency distributions and multi-thread
    admission-control scaling sweeps.
    """

    @staticmethod
    def summarize_latencies(samples_ms: Sequence[float]) -> VarianceSummary:
        """Compute dispersion, quantile, and 95% CI metrics from latency samples."""
        if not samples_ms:
            raise ValueError("samples_ms must be non-empty")

        ordered = sorted(float(x) for x in samples_ms)
        n = len(ordered)
        mean_ms = sum(ordered) / n

        if n > 1:
            var = sum((x - mean_ms) ** 2 for x in ordered) / (n - 1)
            stdev_ms = math.sqrt(var)
            se = stdev_ms / math.sqrt(n)
            margin = _student_t_95(n - 1) * se
        else:
            stdev_ms = 0.0
            margin = 0.0

        p25 = _linear_quantile(ordered, 0.25)
        median = _linear_quantile(ordered, 0.50)
        p75 = _linear_quantile(ordered, 0.75)
        p95 = _linear_quantile(ordered, 0.95)
        p99 = _linear_quantile(ordered, 0.99)
        cv = (stdev_ms / mean_ms) if mean_ms > 0.0 else 0.0
        tail_amp = (p99 / median) if median > 0.0 else 1.0

        return VarianceSummary(
            sample_count=n,
            mean_ms=mean_ms,
            stdev_ms=stdev_ms,
            cv=cv,
            min_ms=ordered[0],
            p25_ms=p25,
            median_ms=median,
            p75_ms=p75,
            iqr_ms=p75 - p25,
            p95_ms=p95,
            p99_ms=p99,
            max_ms=ordered[-1],
            ci95_low_ms=max(0.0, mean_ms - margin),
            ci95_high_ms=mean_ms + margin,
            tail_amplification_ratio=tail_amp,
        )

    @classmethod
    def run_concurrency_scaling(
        cls,
        workload: Sequence[TenantAuthRequest],
        worker_counts: Sequence[int] = (2, 4, 8, 16),
        budget_kib: int = 65536,
        per_client_burst: int = 3,
        per_client_refill_per_sec: float = 1.0,
        acquire_timeout_s: float = 0.20,
        max_tenant_share: float = 0.65,
        aging_rate_per_sec: float = 25.0,
    ) -> List[ConcurrencyScalingPoint]:
        """
        Sweep worker thread counts across unprotected, FIFO admission, and
        multi-tenant priority admission schedulers on the same workload.
        """
        if not workload:
            raise ValueError("workload must be non-empty")

        crit_total = sum(1 for r in workload if r.tier == TenantTier.CRITICAL)
        req_mem_kib = max(MultiKdfVerifier.extract_memory_kib(r.encoded_hash)[1] for r in workload)
        points: List[ConcurrencyScalingPoint] = []

        for workers in worker_counts:
            if workers < 1:
                raise ValueError(f"worker count must be >= 1, got {workers}")

            # 1. Unprotected thread pool
            t0 = time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                unprot_res = list(
                    pool.map(
                        lambda r: (r.tier, MultiKdfVerifier.verify_any(r.password, r.encoded_hash)),
                        workload,
                    )
                )
            unprot_wall_ms = (time.perf_counter() - t0) * 1000.0
            unprot_lats = [tel.latency_ms for _, (_, tel) in unprot_res]
            unprot_crit = sum(
                1 for tier, (ok, _) in unprot_res if tier == TenantTier.CRITICAL and ok
            )
            unprot_peak_mib = (min(workers, len(workload)) * req_mem_kib) / 1024.0
            points.append(
                ConcurrencyScalingPoint(
                    worker_threads=workers,
                    scheduler_mode="unprotected",
                    wall_time_ms=unprot_wall_ms,
                    throughput_rps=len(workload) / max(unprot_wall_ms / 1000.0, 1e-6),
                    peak_arena_mib=unprot_peak_mib,
                    admitted_requests=len(workload),
                    critical_verified=unprot_crit,
                    critical_total=crit_total,
                    latency_summary=cls.summarize_latencies(unprot_lats),
                )
            )

            # 2. FIFO MemoryBudgetAdmissionController
            fifo = MemoryBudgetAdmissionController(
                max_memory_budget_kib=budget_kib,
                per_client_burst=per_client_burst,
                per_client_refill_per_sec=per_client_refill_per_sec,
                acquire_timeout_s=acquire_timeout_s,
            )

            def _exec_fifo(req: TenantAuthRequest):
                dec = fifo.verify_with_admission(
                    client_id=f"{req.tenant_id}:{req.client_id}",
                    password=req.password,
                    encoded_hash=req.encoded_hash,
                )
                return req.tier, dec

            t1 = time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                fifo_res = list(pool.map(_exec_fifo, workload))
            fifo_wall_ms = (time.perf_counter() - t1) * 1000.0
            fifo_crit = sum(
                1
                for tier, dec in fifo_res
                if tier == TenantTier.CRITICAL and dec.status == AdmissionStatus.ADMITTED and dec.verified
            )
            fifo_lats = fifo.stats.latencies_ms or [0.0]
            points.append(
                ConcurrencyScalingPoint(
                    worker_threads=workers,
                    scheduler_mode="fifo_guard",
                    wall_time_ms=fifo_wall_ms,
                    throughput_rps=len(workload) / max(fifo_wall_ms / 1000.0, 1e-6),
                    peak_arena_mib=fifo.stats.peak_active_memory_kib / 1024.0,
                    admitted_requests=fifo.stats.admitted_requests,
                    critical_verified=fifo_crit,
                    critical_total=crit_total,
                    latency_summary=cls.summarize_latencies(fifo_lats),
                )
            )

            # 3. MultiTenantPriorityController
            prio = MultiTenantPriorityController(
                max_memory_budget_kib=budget_kib,
                per_client_burst=per_client_burst,
                per_client_refill_per_sec=per_client_refill_per_sec,
                acquire_timeout_s=acquire_timeout_s,
                max_tenant_share=max_tenant_share,
                aging_rate_per_sec=aging_rate_per_sec,
            )

            def _exec_prio(req: TenantAuthRequest):
                dec = prio.verify_with_priority(
                    tenant_id=req.tenant_id,
                    client_id=req.client_id,
                    password=req.password,
                    encoded_hash=req.encoded_hash,
                    tier=req.tier,
                )
                return req.tier, dec

            t2 = time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                prio_res = list(pool.map(_exec_prio, workload))
            prio_wall_ms = (time.perf_counter() - t2) * 1000.0
            prio_crit = sum(
                1
                for tier, dec in prio_res
                if tier == TenantTier.CRITICAL and dec.status == AdmissionStatus.ADMITTED and dec.verified
            )
            prio_lats = prio.stats.latencies_ms or [0.0]
            points.append(
                ConcurrencyScalingPoint(
                    worker_threads=workers,
                    scheduler_mode="priority_guard",
                    wall_time_ms=prio_wall_ms,
                    throughput_rps=len(workload) / max(prio_wall_ms / 1000.0, 1e-6),
                    peak_arena_mib=prio.stats.peak_active_memory_kib / 1024.0,
                    admitted_requests=prio.stats.admitted_requests,
                    critical_verified=prio_crit,
                    critical_total=crit_total,
                    latency_summary=cls.summarize_latencies(prio_lats),
                )
            )

        return points
