#!/usr/bin/env python3
"""
Empirical RFC 9106 Argon2id Parameter & Concurrent Admission Control Benchmark.

Measures on-host execution latency, throughput, TMTO area-time cost, and peak
concurrent memory allocation across standard Argon2id profiles, as well as
concurrent authentication burst handling with vs without `MemoryBudgetAdmissionController`.
"""

from __future__ import annotations

import concurrent.futures
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from argon2id_auth_bench.blue_engine import (
    Argon2idKdfEngine,
    MemoryBudgetAdmissionController,
)
from argon2id_auth_bench.models import (
    AdmissionStatus,
    Argon2Profile,
    IOT_GATEWAY_CONSTRAINED,
    OWASP_MIN_INTERACTIVE,
    RFC9106_SECOND_RECOMMENDED,
)
from argon2id_auth_bench.red_engine import AsymmetryAnalyzer, AuthFloodSimulator


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    return sorted_vals[min(len(sorted_vals) - 1, int(len(sorted_vals) * pct))]


def benchmark_profiles(iterations: int = 12) -> None:
    profiles = [
        IOT_GATEWAY_CONSTRAINED,
        OWASP_MIN_INTERACTIVE,
        Argon2Profile("custom_32mib_t2_p2", memory_cost_kib=32768, iterations=2, lanes=2),
        RFC9106_SECOND_RECOMMENDED,
        Argon2Profile("high_sec_128mib_t3_p4", memory_cost_kib=131072, iterations=3, lanes=4),
    ]
    print("-" * 78)
    print(f" 1. Single-Thread Argon2id Profile Latency & Asymmetry ({iterations} runs each)")
    print("-" * 78)
    for prof in profiles:
        engine = Argon2idKdfEngine(prof)
        encoded, _ = engine.hash_password("BenchmarkPassword!2026")
        latencies_ms: list[float] = []
        for _ in range(iterations):
            ok, tel = Argon2idKdfEngine.verify_password("BenchmarkPassword!2026", encoded)
            assert ok
            latencies_ms.append(tel.latency_ms)
        ordered = sorted(latencies_ms)
        mean_ms = statistics.mean(ordered)
        stdev_ms = statistics.stdev(ordered) if len(ordered) > 1 else 0.0
        p99_ms = _percentile(ordered, 0.99)
        asym = AsymmetryAnalyzer.evaluate_profile(prof, mean_ms)
        print(
            f"  {prof.name:<28} | m={prof.memory_mib:5.1f} MiB t={prof.iterations} p={prof.lanes} | "
            f"mean={mean_ms:6.2f} ms (±{stdev_ms:4.2f}) P99={p99_ms:6.2f} ms | "
            f"MxT={asym.area_time_cost_mib_s:5.3f} MiB·s | 100req={asym.concurrent_ram_per_100_req_mib:6.0f} MiB"
        )


def benchmark_concurrent_admission(workers: int = 16) -> None:
    prof = OWASP_MIN_INTERACTIVE  # 19 MiB per call
    engine = Argon2idKdfEngine(prof)
    encoded, _ = engine.hash_password("ConcurrentValidPass#99")
    workload = AuthFloodSimulator.build_mixed_workload(
        valid_password="ConcurrentValidPass#99",
        encoded_hash=encoded,
        benign_count=12,
        flood_count=48,
    )

    print("-" * 78)
    print(f" 2. Concurrent Mixed Workload ({len(workload)} reqs, {workers} threads, 19 MiB/req)")
    print("-" * 78)

    # Unprotected baseline: all 60 requests execute simultaneously across thread pool
    t0 = time.perf_counter()
    unprotected_latencies: list[float] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(
            pool.map(lambda r: Argon2idKdfEngine.verify_password(r.password, r.encoded_hash), workload)
        )
    unprotected_wall_ms = (time.perf_counter() - t0) * 1000.0
    unprotected_latencies = sorted(tel.latency_ms for _, tel in results)
    theoretical_peak_mib = min(workers, len(workload)) * prof.memory_mib

    print(
        f"  Unprotected Pool  | wall={unprotected_wall_ms:7.1f} ms | "
        f"mean={statistics.mean(unprotected_latencies):6.2f} ms | "
        f"P99={_percentile(unprotected_latencies, 0.99):6.2f} ms | "
        f"peak_arena={theoretical_peak_mib:5.1f} MiB | shed=0"
    )

    # Protected: MemoryBudgetAdmissionController caps active KDF arenas to 78 MiB (<= 4 concurrent)
    controller = MemoryBudgetAdmissionController(
        max_memory_budget_kib=80000,
        per_client_burst=3,
        per_client_refill_per_sec=1.0,
        acquire_timeout_s=0.10,
    )
    t1 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        decisions = list(
            pool.map(
                lambda r: controller.verify_with_admission(r.client_id, r.password, r.encoded_hash),
                workload,
            )
        )
    protected_wall_ms = (time.perf_counter() - t1) * 1000.0
    admitted_lats = sorted(controller.stats.latencies_ms)
    benign_ok = sum(1 for d in decisions if d.status == AdmissionStatus.ADMITTED and d.verified)

    print(
        f"  Admission Guard   | wall={protected_wall_ms:7.1f} ms | "
        f"mean={statistics.mean(admitted_lats):6.2f} ms | "
        f"P99={_percentile(admitted_lats, 0.99):6.2f} ms | "
        f"peak_arena={controller.stats.peak_active_memory_kib / 1024.0:5.1f} MiB | "
        f"rate_lim={controller.stats.rate_limited_requests} | shed={controller.stats.shed_memory_requests} | "
        f"benign_ok={benign_ok}/12"
    )


if __name__ == "__main__":
    print("=" * 78)
    print(" Argon2id-AuthBench: RFC 9106 Empirical KDF & Concurrency Benchmark")
    print("=" * 78)
    benchmark_profiles()
    benchmark_concurrent_admission()
    print("=" * 78)
