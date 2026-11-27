#!/usr/bin/env python3
"""
Comparative Baseline KDF Benchmark: PBKDF2-HMAC-SHA256 (RFC 8018),
Scrypt (RFC 7914), and Argon2id (RFC 9106).

Measures on-host OpenSSL C execution latency, throughput, area-time cost (M * T),
analytical TMTO resistance curves, and heterogeneous 16-thread flood mitigation.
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
    MultiKdfVerifier,
    Pbkdf2Sha256Engine,
    ScryptKdfEngine,
)
from argon2id_auth_bench.models import (
    AdmissionStatus,
    Argon2Profile,
    IOT_GATEWAY_CONSTRAINED,
    KdfAlgorithm,
    OWASP_MIN_INTERACTIVE,
    PBKDF2_LEGACY_210K,
    PBKDF2_OWASP_600K,
    RFC9106_SECOND_RECOMMENDED,
    SCRYPT_OWASP_32MIB,
    SCRYPT_OWASP_64MIB,
    SCRYPT_RFC7914_16MIB,
)
from argon2id_auth_bench.red_engine import (
    ComparativeKdfAnalyzer,
    build_heterogeneous_workload,
)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    return sorted_vals[min(len(sorted_vals) - 1, int(len(sorted_vals) * pct))]


def benchmark_single_thread_comparison(iterations: int = 8) -> None:
    print("-" * 86)
    print(f" 1. Comparative Single-Thread KDF Sweep ({iterations} runs per profile, OpenSSL C)")
    print("-" * 86)

    cases = [
        (KdfAlgorithm.PBKDF2_SHA256, PBKDF2_LEGACY_210K, Pbkdf2Sha256Engine(PBKDF2_LEGACY_210K), 1),
        (KdfAlgorithm.PBKDF2_SHA256, PBKDF2_OWASP_600K, Pbkdf2Sha256Engine(PBKDF2_OWASP_600K), 1),
        (KdfAlgorithm.SCRYPT, SCRYPT_RFC7914_16MIB, ScryptKdfEngine(SCRYPT_RFC7914_16MIB), 1),
        (KdfAlgorithm.SCRYPT, SCRYPT_OWASP_32MIB, ScryptKdfEngine(SCRYPT_OWASP_32MIB), 1),
        (KdfAlgorithm.SCRYPT, SCRYPT_OWASP_64MIB, ScryptKdfEngine(SCRYPT_OWASP_64MIB), 1),
        (KdfAlgorithm.ARGON2ID, IOT_GATEWAY_CONSTRAINED, Argon2idKdfEngine(IOT_GATEWAY_CONSTRAINED), IOT_GATEWAY_CONSTRAINED.iterations),
        (KdfAlgorithm.ARGON2ID, OWASP_MIN_INTERACTIVE, Argon2idKdfEngine(OWASP_MIN_INTERACTIVE), OWASP_MIN_INTERACTIVE.iterations),
        (KdfAlgorithm.ARGON2ID, Argon2Profile("custom_32mib_t2_p2", 32768, 2, 2), Argon2idKdfEngine(Argon2Profile("custom_32mib_t2_p2", 32768, 2, 2)), 2),
        (KdfAlgorithm.ARGON2ID, RFC9106_SECOND_RECOMMENDED, Argon2idKdfEngine(RFC9106_SECOND_RECOMMENDED), RFC9106_SECOND_RECOMMENDED.iterations),
    ]

    reports = []
    for algo, prof, engine, tmto_iters in cases:
        encoded, _ = engine.hash_password("ComparativeBench!2026")
        lats: list[float] = []
        for _ in range(iterations):
            ok, tel = MultiKdfVerifier.verify_any("ComparativeBench!2026", encoded)
            assert ok
            lats.append(tel.latency_ms)
        rep = ComparativeKdfAnalyzer.evaluate(
            algorithm=algo,
            profile_name=prof.name,
            memory_mib=prof.memory_mib,
            latencies_ms=lats,
            iterations=tmto_iters,
        )
        reports.append(rep)
        print(
            f"  {rep.profile_name:<28} | mem={rep.memory_mib:6.3f} MiB | "
            f"mean={rep.mean_latency_ms:6.2f} ms (±{rep.stdev_ms:4.2f}) P99={rep.p99_latency_ms:6.2f} ms | "
            f"rps={rep.throughput_hps:6.2f} | MxT={rep.area_time_cost_mib_s:6.4f} MiB·s"
        )

    print("-" * 86)
    print(" 2. Analytical TMTO Area-Time Cost (MiB·s) Under Attacker Memory Fraction alpha")
    print("-" * 86)
    for rep in reports:
        if rep.profile_name in {
            "pbkdf2_sha256_600k",
            "scrypt_16mib_n16384_r8_p1",
            "scrypt_64mib_n65536_r8_p1",
            "iot_gateway_16mib_t2_p1",
            "rfc9106_second_64mib_t3_p4",
        }:
            pts = " | ".join(
                f"a={p.memory_fraction:<5}: {p.effective_area_time_mib_s:6.3f} MiB·s ({p.attacker_time_multiplier:4.1f}x)"
                for p in rep.tmto_curve
            )
            print(f"  {rep.profile_name:<28} -> {pts}")


def benchmark_heterogeneous_burst(workers: int = 16) -> None:
    argon_hash, _ = Argon2idKdfEngine(OWASP_MIN_INTERACTIVE).hash_password("BenignArgon#2026")
    scrypt_hash, _ = ScryptKdfEngine(SCRYPT_OWASP_32MIB).hash_password("BenignScrypt#2026")
    pbkdf2_hash, _ = Pbkdf2Sha256Engine(PBKDF2_OWASP_600K).hash_password("BenignPbkdf2#2026")

    workload = build_heterogeneous_workload(
        benign_pairs=[
            ("BenignArgon#2026", argon_hash),
            ("BenignScrypt#2026", scrypt_hash),
            ("BenignPbkdf2#2026", pbkdf2_hash),
        ],
        flood_hash=scrypt_hash,  # Attacker targets 32 MiB Scrypt endpoints
        benign_repeats=4,        # 12 benign requests across 3 algorithms
        flood_count=48,          # 48 burst flood requests
    )

    print("-" * 86)
    print(f" 3. Heterogeneous 16-Thread Workload ({len(workload)} reqs: Argon2id 19M + Scrypt 32M + PBKDF2 600k)")
    print("-" * 86)

    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(
            pool.map(lambda r: MultiKdfVerifier.verify_any(r.password, r.encoded_hash), workload)
        )
    unprot_wall_ms = (time.perf_counter() - t0) * 1000.0
    unprot_lats = sorted(tel.latency_ms for _, tel in results)
    # 16 concurrent threads running Scrypt 32 MiB requests consume up to 16 * 32 MiB
    unprot_peak_mib = workers * SCRYPT_OWASP_32MIB.memory_mib

    print(
        f"  Unprotected Pool  | wall={unprot_wall_ms:7.1f} ms | "
        f"mean={statistics.mean(unprot_lats):6.2f} ms | "
        f"P99={_percentile(unprot_lats, 0.99):6.2f} ms | "
        f"worst_arena={unprot_peak_mib:5.1f} MiB | shed=0"
    )

    controller = MemoryBudgetAdmissionController(
        max_memory_budget_kib=98304,  # 96 MiB ceiling (<= 3 concurrent 32 MiB Scrypt calls)
        per_client_burst=3,
        per_client_refill_per_sec=1.0,
        acquire_timeout_s=0.15,
    )
    t1 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        decisions = list(
            pool.map(
                lambda r: controller.verify_with_admission(r.client_id, r.password, r.encoded_hash),
                workload,
            )
        )
    prot_wall_ms = (time.perf_counter() - t1) * 1000.0
    prot_lats = sorted(controller.stats.latencies_ms)
    benign_ok = sum(1 for d in decisions if d.status == AdmissionStatus.ADMITTED and d.verified)

    print(
        f"  Admission Guard   | wall={prot_wall_ms:7.1f} ms | "
        f"mean={statistics.mean(prot_lats):6.2f} ms | "
        f"P99={_percentile(prot_lats, 0.99):6.2f} ms | "
        f"peak_arena={controller.stats.peak_active_memory_kib / 1024.0:5.1f} MiB | "
        f"rate_lim={controller.stats.rate_limited_requests} | shed={controller.stats.shed_memory_requests} | "
        f"benign_ok={benign_ok}/12"
    )


if __name__ == "__main__":
    print("=" * 86)
    print(" Argon2id-AuthBench Stage 2: PBKDF2-SHA256 vs Scrypt vs Argon2id Benchmark")
    print("=" * 86)
    benchmark_single_thread_comparison()
    benchmark_heterogeneous_burst()
    print("=" * 86)
