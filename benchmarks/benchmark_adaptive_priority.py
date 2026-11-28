#!/usr/bin/env python3
"""
Stage 3 Benchmark: Adaptive RFC 9106 Calibration & Multi-Tenant Priority Queuing
Under Concurrent Burst Traffic.
"""

from __future__ import annotations

import concurrent.futures
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from argon2id_auth_bench.blue_engine import (
    AdaptiveArgon2Calibrator,
    Argon2idKdfEngine,
    HardwareBudgetTarget,
    MemoryBudgetAdmissionController,
    MultiTenantPriorityController,
    read_available_memory_kib,
)
from argon2id_auth_bench.models import (
    AdmissionStatus,
    OWASP_MIN_INTERACTIVE,
    TenantTier,
)
from argon2id_auth_bench.red_engine import build_multi_tenant_burst_workload


def _pct(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    return sorted_vals[min(len(sorted_vals) - 1, int(len(sorted_vals) * p))]


def benchmark_adaptive_calibration() -> None:
    print("-" * 86)
    print(" 1. Adaptive RFC 9106 Calibration on Host OpenSSL C Backend")
    print("-" * 86)
    avail_kib = read_available_memory_kib()
    print(f"  Host MemAvailable: {avail_kib / 1024.0:.1f} MiB")

    for target_ms, max_m_kib in [(45.0, 32768), (100.0, 65536), (180.0, 98304)]:
        target = HardwareBudgetTarget(
            target_latency_ms=target_ms,
            max_memory_kib=max_m_kib,
            min_memory_kib=19456,
            min_iterations=2,
            lanes=1,
            kdf_ram_fraction=0.10,
        )
        res = AdaptiveArgon2Calibrator.calibrate(target=target, trials_per_candidate=2)
        print(
            f"  SLA<={target_ms:5.1f} ms (max {max_m_kib // 1024:3d} MiB) -> "
            f"{res.selected_profile.name:<28} | med={res.measured_latency_ms:6.2f} ms | "
            f"MxT={res.area_time_cost_mib_s:6.4f} MiB·s | budget={res.recommended_budget_kib // 1024} MiB "
            f"({res.candidates_evaluated} probed)"
        )


def benchmark_fifo_vs_priority_burst(workers: int = 16) -> None:
    print("-" * 86)
    print(f" 2. Multi-Tenant Burst Contention: FIFO Guard vs Priority Guard ({workers} threads)")
    print("-" * 86)

    crit_hash, _ = Argon2idKdfEngine(OWASP_MIN_INTERACTIVE).hash_password("CritAuth#2026")
    std_hash, _ = Argon2idKdfEngine(OWASP_MIN_INTERACTIVE).hash_password("StdAuth#2026")
    bulk_hash, _ = Argon2idKdfEngine(OWASP_MIN_INTERACTIVE).hash_password("BulkAuth#2026")

    workload = build_multi_tenant_burst_workload(
        critical_password="CritAuth#2026",
        critical_hash=crit_hash,
        standard_password="StdAuth#2026",
        standard_hash=std_hash,
        bulk_hash=bulk_hash,
        critical_count=8,
        standard_count=16,
        bulk_flood_count=48,
    )

    budget_kib = 65536  # 64 MiB -> at most 3 concurrent 19 MiB Argon2id instances

    # Mode A: FIFO MemoryBudgetAdmissionController
    fifo = MemoryBudgetAdmissionController(
        max_memory_budget_kib=budget_kib,
        per_client_burst=3,
        per_client_refill_per_sec=1.0,
        acquire_timeout_s=0.15,
    )
    fifo_tier_lats: dict[TenantTier, list[float]] = {t: [] for t in TenantTier}
    fifo_tier_verified: dict[TenantTier, int] = {t: 0 for t in TenantTier}

    def _run_fifo(req):
        t0 = time.perf_counter()
        dec = fifo.verify_with_admission(
            client_id=f"{req.tenant_id}:{req.client_id}",
            password=req.password,
            encoded_hash=req.encoded_hash,
        )
        return req.tier, dec, (time.perf_counter() - t0) * 1000.0

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for tier, dec, lat in pool.map(_run_fifo, workload):
            if dec.status == AdmissionStatus.ADMITTED:
                fifo_tier_lats[tier].append(lat)
            if dec.verified:
                fifo_tier_verified[tier] += 1
    fifo_wall_ms = (time.perf_counter() - t_start) * 1000.0

    # Mode B: MultiTenantPriorityController
    prio = MultiTenantPriorityController(
        max_memory_budget_kib=budget_kib,
        per_client_burst=3,
        per_client_refill_per_sec=1.0,
        acquire_timeout_s=0.25,
        max_tenant_share=0.65,
        aging_rate_per_sec=25.0,
    )

    def _run_prio(req):
        return prio.verify_with_priority(
            tenant_id=req.tenant_id,
            client_id=req.client_id,
            password=req.password,
            encoded_hash=req.encoded_hash,
            tier=req.tier,
        )

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        prio_decs = list(pool.map(_run_prio, workload))
    prio_wall_ms = (time.perf_counter() - t_start) * 1000.0

    print(
        f"  FIFO Guard     : wall={fifo_wall_ms:7.1f} ms | peak={fifo.stats.peak_active_memory_kib / 1024.0:5.1f} MiB | "
        f"admitted={fifo.stats.admitted_requests}/{fifo.stats.total_requests} | "
        f"shed={fifo.stats.shed_memory_requests} | rate_lim={fifo.stats.rate_limited_requests}"
    )
    for tier in (TenantTier.CRITICAL, TenantTier.STANDARD, TenantTier.BULK):
        lats = sorted(fifo_tier_lats[tier])
        mean_l = statistics.mean(lats) if lats else 0.0
        p99_l = _pct(lats, 0.99)
        print(
            f"    FIFO {tier.name:<8}: admitted={len(lats):2d} | verified={fifo_tier_verified[tier]:2d} | "
            f"mean={mean_l:6.2f} ms | P99={p99_l:6.2f} ms"
        )

    print(
        f"  Priority Guard : wall={prio_wall_ms:7.1f} ms | peak={prio.stats.peak_active_memory_kib / 1024.0:5.1f} MiB | "
        f"admitted={prio.stats.admitted_requests}/{prio.stats.total_requests} | "
        f"shed={prio.stats.shed_memory_requests} | rate_lim={prio.stats.rate_limited_requests}"
    )
    prio_crit_ver = sum(
        1 for req, dec in zip(workload, prio_decs) if req.tier == TenantTier.CRITICAL and dec.verified
    )
    prio_std_ver = sum(
        1 for req, dec in zip(workload, prio_decs) if req.tier == TenantTier.STANDARD and dec.verified
    )
    ver_map = {TenantTier.CRITICAL: prio_crit_ver, TenantTier.STANDARD: prio_std_ver, TenantTier.BULK: 0}
    for tier in (TenantTier.CRITICAL, TenantTier.STANDARD, TenantTier.BULK):
        ts = prio.tier_stats[tier]
        lats = sorted(ts.latencies_ms)
        mean_l = statistics.mean(lats) if lats else 0.0
        p99_l = _pct(lats, 0.99)
        mean_w = statistics.mean(ts.wait_times_ms) if ts.wait_times_ms else 0.0
        print(
            f"    Prio {tier.name:<8}: admitted={ts.admitted_requests:2d} | verified={ver_map[tier]:2d} | "
            f"shed={ts.shed_memory_requests:2d} | rate_lim={ts.rate_limited_requests:2d} | "
            f"mean={mean_l:6.2f} ms | P99={p99_l:6.2f} ms | wait={mean_w:5.2f} ms"
        )


def main() -> None:
    print("=" * 86)
    print(" Argon2id-AuthBench Stage 3: Adaptive Calibration & Multi-Tenant Priority Queuing")
    print("=" * 86)
    benchmark_adaptive_calibration()
    benchmark_fifo_vs_priority_burst()


if __name__ == "__main__":
    main()
