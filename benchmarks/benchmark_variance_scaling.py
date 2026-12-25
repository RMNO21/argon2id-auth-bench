#!/usr/bin/env python3
"""
Stage 4 Benchmark: Empirical Latency Variance (CI/IQR/CV), Thread-Scaling
Contention Sweep, and Priority Aging Sensitivity Analysis.
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import datetime
import json
import os
import platform
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from argon2id_auth_bench.blue_engine import (
    Argon2idKdfEngine,
    MultiKdfVerifier,
    MultiTenantPriorityController,
    Pbkdf2Sha256Engine,
    ScryptKdfEngine,
)
from argon2id_auth_bench.models import (
    Argon2Profile,
    IOT_GATEWAY_CONSTRAINED,
    OWASP_MIN_INTERACTIVE,
    PBKDF2_LEGACY_210K,
    PBKDF2_OWASP_600K,
    RFC9106_SECOND_RECOMMENDED,
    SCRYPT_OWASP_32MIB,
    SCRYPT_OWASP_64MIB,
    SCRYPT_RFC7914_16MIB,
    TenantTier,
)
from argon2id_auth_bench.red_engine import (
    VarianceAnalyzer,
    build_multi_tenant_burst_workload,
)


def benchmark_single_thread_variance(trials: int = 20) -> list[dict]:
    print("-" * 102)
    print(f" 1. Single-Thread KDF Latency Distribution & 95% CI ({trials} trials per profile)")
    print("-" * 102)

    cases = [
        ("pbkdf2_sha256_210k", Pbkdf2Sha256Engine(PBKDF2_LEGACY_210K)),
        ("pbkdf2_sha256_600k", Pbkdf2Sha256Engine(PBKDF2_OWASP_600K)),
        ("scrypt_16mib_n16384", ScryptKdfEngine(SCRYPT_RFC7914_16MIB)),
        ("scrypt_32mib_n32768", ScryptKdfEngine(SCRYPT_OWASP_32MIB)),
        ("scrypt_64mib_n65536", ScryptKdfEngine(SCRYPT_OWASP_64MIB)),
        ("argon2id_16mib_t2_p1", Argon2idKdfEngine(IOT_GATEWAY_CONSTRAINED)),
        ("argon2id_19mib_t2_p1", Argon2idKdfEngine(OWASP_MIN_INTERACTIVE)),
        ("argon2id_32mib_t2_p2", Argon2idKdfEngine(Argon2Profile("custom_32mib_t2_p2", 32768, 2, 2))),
        ("argon2id_64mib_t3_p4", Argon2idKdfEngine(RFC9106_SECOND_RECOMMENDED)),
    ]

    results: list[dict] = []
    for label, engine in cases:
        encoded, _ = engine.hash_password("VarianceAudit!2026")
        samples: list[float] = []
        for _ in range(trials):
            ok, tel = MultiKdfVerifier.verify_any("VarianceAudit!2026", encoded)
            assert ok
            samples.append(tel.latency_ms)
        s = VarianceAnalyzer.summarize_latencies(samples)
        row = {"label": label, **dataclasses.asdict(s)}
        results.append(row)
        print(
            f"  {label:<22} | mean={s.mean_ms:6.2f} [{s.ci95_low_ms:6.2f},{s.ci95_high_ms:6.2f}] | "
            f"med={s.median_ms:6.2f} | IQR={s.iqr_ms:5.2f} | P95={s.p95_ms:6.2f} | "
            f"P99={s.p99_ms:6.2f} | CV={s.cv:5.3f} | P99/P50={s.tail_amplification_ratio:4.2f}x"
        )
    return results


def benchmark_concurrency_scaling() -> list[dict]:
    print("-" * 102)
    print(" 2. Thread-Scaling Contention Sweep (64 reqs: 8 CRIT + 16 STD + 40 BULK, Budget=64 MiB)")
    print("-" * 102)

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
        bulk_flood_count=40,
    )

    points = VarianceAnalyzer.run_concurrency_scaling(
        workload=workload,
        worker_counts=(2, 4, 8, 16),
        budget_kib=65536,
        per_client_burst=3,
        per_client_refill_per_sec=1.0,
        acquire_timeout_s=0.25,
        max_tenant_share=0.65,
        aging_rate_per_sec=25.0,
    )

    for p in points:
        s = p.latency_summary
        print(
            f"  w={p.worker_threads:2d} | {p.scheduler_mode:<14} | wall={p.wall_time_ms:7.1f} ms | "
            f"rps={p.throughput_rps:5.2f} | peak={p.peak_arena_mib:5.1f} MiB | "
            f"adm={p.admitted_requests:2d}/64 | crit={p.critical_verified}/{p.critical_total} | "
            f"med={s.median_ms:6.2f} | P99={s.p99_ms:6.2f} | CV={s.cv:4.2f}"
        )
    return [dataclasses.asdict(p) for p in points]


def benchmark_aging_sensitivity(workers: int = 16) -> list[dict]:
    print("-" * 102)
    print(" 3. Priority Aging-Rate Sensitivity (16 threads, Budget=64 MiB, 8 CRIT + 16 STD + 40 BULK)")
    print("-" * 102)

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
        bulk_flood_count=40,
    )

    results: list[dict] = []
    for aging in (0.0, 10.0, 25.0, 50.0):
        ctrl = MultiTenantPriorityController(
            max_memory_budget_kib=65536,
            per_client_burst=3,
            per_client_refill_per_sec=1.0,
            acquire_timeout_s=0.25,
            max_tenant_share=0.65,
            aging_rate_per_sec=aging,
        )

        def _run(req):
            return req.tier, ctrl.verify_with_priority(
                tenant_id=req.tenant_id,
                client_id=req.client_id,
                password=req.password,
                encoded_hash=req.encoded_hash,
                tier=req.tier,
            )

        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            res = list(pool.map(_run, workload))
        wall_ms = (time.perf_counter() - t0) * 1000.0

        crit_ok = sum(1 for tier, d in res if tier == TenantTier.CRITICAL and d.verified)
        std_ok = sum(1 for tier, d in res if tier == TenantTier.STANDARD and d.verified)
        crit_sum = VarianceAnalyzer.summarize_latencies(ctrl.tier_stats[TenantTier.CRITICAL].latencies_ms or [0.0])
        std_sum = VarianceAnalyzer.summarize_latencies(ctrl.tier_stats[TenantTier.STANDARD].latencies_ms or [0.0])
        bulk_adm = ctrl.tier_stats[TenantTier.BULK].admitted_requests
        bulk_shed = ctrl.tier_stats[TenantTier.BULK].shed_memory_requests

        results.append({
            "aging_rate_per_sec": aging,
            "wall_time_ms": wall_ms,
            "critical_verified": crit_ok,
            "critical_total": 8,
            "critical_summary": dataclasses.asdict(crit_sum),
            "standard_verified": std_ok,
            "standard_total": 16,
            "standard_summary": dataclasses.asdict(std_sum),
            "bulk_admitted": bulk_adm,
            "bulk_shed_memory": bulk_shed,
        })
        print(
            f"  aging={aging:4.1f}/s | wall={wall_ms:7.1f} ms | CRIT={crit_ok}/8 (med={crit_sum.median_ms:5.1f} P99={crit_sum.p99_ms:5.1f}) | "
            f"STD={std_ok}/16 (med={std_sum.median_ms:5.1f} P99={std_sum.p99_ms:5.1f}) | BULK adm={bulk_adm:2d} shed={bulk_shed:2d}"
        )
    return results


def main() -> None:
    print("=" * 102)
    print(" Argon2id-AuthBench Stage 4: Empirical Variance, Scaling & Aging Sensitivity")
    print("=" * 102)
    t0 = time.perf_counter()
    variance = benchmark_single_thread_variance(trials=20)
    scaling = benchmark_concurrency_scaling()
    aging = benchmark_aging_sensitivity()
    wall_s = round(time.perf_counter() - t0, 3)

    out_path = Path(__file__).resolve().parent.parent / "data" / "stage4_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "metadata": {
            "project": "argon2id-auth-bench",
            "script": "benchmarks/benchmark_variance_scaling.py",
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "total_wall_s": wall_s,
        },
        "single_thread_variance": variance,
        "concurrency_scaling": scaling,
        "aging_sensitivity": aging,
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Saved raw telemetry to {out_path}")
    print("=" * 102)


if __name__ == "__main__":
    main()
