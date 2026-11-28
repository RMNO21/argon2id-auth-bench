"""
Unit tests for Empirical Variance, Quantile Distribution, and Concurrency-Scaling Analysis.
"""

from __future__ import annotations

import math
import pytest

from argon2id_auth_bench.blue_engine import Argon2idKdfEngine
from argon2id_auth_bench.models import IOT_GATEWAY_CONSTRAINED
from argon2id_auth_bench.red_engine import (
    VarianceAnalyzer,
    build_multi_tenant_burst_workload,
)


def test_variance_summary_quantiles_ci_and_edge_cases() -> None:
    with pytest.raises(ValueError):
        VarianceAnalyzer.summarize_latencies([])

    single = VarianceAnalyzer.summarize_latencies([25.0])
    assert single.sample_count == 1
    assert single.mean_ms == 25.0
    assert single.stdev_ms == 0.0
    assert single.iqr_ms == 0.0
    assert single.ci95_low_ms == 25.0
    assert single.ci95_high_ms == 25.0
    assert single.tail_amplification_ratio == 1.0

    # 9-element symmetric/skewed sample: [10, 20, 30, 40, 50, 60, 70, 80, 170]
    samples = [80.0, 10.0, 170.0, 30.0, 50.0, 20.0, 60.0, 40.0, 70.0]
    rep = VarianceAnalyzer.summarize_latencies(samples)
    assert rep.sample_count == 9
    assert math.isclose(rep.mean_ms, 530.0 / 9.0, rel_tol=1e-6)
    assert rep.median_ms == 50.0
    assert rep.p25_ms == 30.0
    assert rep.p75_ms == 70.0
    assert rep.iqr_ms == 40.0
    assert rep.min_ms == 10.0
    assert rep.max_ms == 170.0
    assert rep.ci95_low_ms < rep.mean_ms < rep.ci95_high_ms
    assert rep.tail_amplification_ratio > 2.0
    assert rep.cv > 0.5


def test_concurrency_scaling_bounds_arena_across_worker_counts() -> None:
    crit_hash, _ = Argon2idKdfEngine(IOT_GATEWAY_CONSTRAINED).hash_password("CritScale#2026")
    std_hash, _ = Argon2idKdfEngine(IOT_GATEWAY_CONSTRAINED).hash_password("StdScale#2026")
    bulk_hash, _ = Argon2idKdfEngine(IOT_GATEWAY_CONSTRAINED).hash_password("BulkScale#2026")

    workload = build_multi_tenant_burst_workload(
        critical_password="CritScale#2026",
        critical_hash=crit_hash,
        standard_password="StdScale#2026",
        standard_hash=std_hash,
        bulk_hash=bulk_hash,
        critical_count=4,
        standard_count=6,
        bulk_flood_count=18,
    )

    budget_kib = 49152  # 48 MiB -> max 3 concurrent 16 MiB Argon2id derivations
    points = VarianceAnalyzer.run_concurrency_scaling(
        workload=workload,
        worker_counts=(2, 8),
        budget_kib=budget_kib,
        per_client_burst=2,
        per_client_refill_per_sec=1.0,
        acquire_timeout_s=0.30,
        max_tenant_share=0.70,
        aging_rate_per_sec=25.0,
    )

    assert len(points) == 6
    by_key = {(p.worker_threads, p.scheduler_mode): p for p in points}

    for workers in (2, 8):
        fifo_pt = by_key[(workers, "fifo_guard")]
        prio_pt = by_key[(workers, "priority_guard")]
        assert fifo_pt.peak_arena_mib <= budget_kib / 1024.0
        assert prio_pt.peak_arena_mib <= budget_kib / 1024.0
        assert prio_pt.critical_verified == 4
        assert prio_pt.latency_summary.sample_count > 0
        assert prio_pt.throughput_rps > 0.0
