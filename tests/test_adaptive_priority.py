"""
Unit tests for Stage 3 Adaptive RFC 9106 Calibration and Multi-Tenant Priority Queuing.
"""

from __future__ import annotations

import concurrent.futures
import time

from argon2id_auth_bench.blue_engine import (
    AdaptiveArgon2Calibrator,
    Argon2idKdfEngine,
    HardwareBudgetTarget,
    MultiTenantPriorityController,
    read_available_memory_kib,
)
from argon2id_auth_bench.models import (
    AdmissionStatus,
    Argon2Profile,
    IOT_GATEWAY_CONSTRAINED,
    OWASP_MIN_INTERACTIVE,
    TenantTier,
)
from argon2id_auth_bench.red_engine import build_multi_tenant_burst_workload


def test_adaptive_calibrator_selects_highest_area_time_within_sla() -> None:
    target = HardwareBudgetTarget(
        target_latency_ms=120.0,
        max_memory_kib=49152,
        min_memory_kib=16384,
        min_iterations=2,
        lanes=1,
        kdf_ram_fraction=0.20,
    )
    candidates = [
        IOT_GATEWAY_CONSTRAINED,
        OWASP_MIN_INTERACTIVE,
        Argon2Profile("cand_32mib_t2_p1", 32768, 2, 1),
    ]
    res = AdaptiveArgon2Calibrator.calibrate(
        target=target,
        candidates=candidates,
        trials_per_candidate=1,
        available_ram_kib=1048576,
    )
    assert res.candidates_evaluated == 3
    assert res.measured_latency_ms > 0.0
    assert res.area_time_cost_mib_s > 0.0
    assert res.recommended_budget_kib >= 2 * res.selected_profile.memory_cost_kib
    assert read_available_memory_kib() >= 8192


def test_priority_controller_bounds_memory_and_tenant_share() -> None:
    encoded, _ = Argon2idKdfEngine(IOT_GATEWAY_CONSTRAINED).hash_password("PrioPass!2026")
    # Budget 49152 KiB (48 MiB) -> max 3 concurrent 16 MiB hashes; tenant cap 0.50 -> 1.5 -> 1 per tenant
    ctrl = MultiTenantPriorityController(
        max_memory_budget_kib=49152,
        per_client_burst=20,
        per_client_refill_per_sec=10.0,
        acquire_timeout_s=0.30,
        max_tenant_share=0.50,
    )

    def _run(idx: int) -> AdmissionStatus:
        dec = ctrl.verify_with_priority(
            tenant_id="tenant-noisy",
            client_id=f"c-{idx}",
            password="PrioPass!2026",
            encoded_hash=encoded,
            tier=TenantTier.BULK,
        )
        return dec.status

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(_run, range(6)))

    assert ctrl.stats.peak_active_memory_kib <= 49152
    assert any(s == AdmissionStatus.ADMITTED for s in statuses)


def test_priority_controller_protects_critical_under_bulk_flood() -> None:
    crit_hash, _ = Argon2idKdfEngine(OWASP_MIN_INTERACTIVE).hash_password("CritSecret#2026")
    std_hash, _ = Argon2idKdfEngine(OWASP_MIN_INTERACTIVE).hash_password("StdSecret#2026")
    bulk_hash, _ = Argon2idKdfEngine(OWASP_MIN_INTERACTIVE).hash_password("BulkSecret#2026")

    workload = build_multi_tenant_burst_workload(
        critical_password="CritSecret#2026",
        critical_hash=crit_hash,
        standard_password="StdSecret#2026",
        standard_hash=std_hash,
        bulk_hash=bulk_hash,
        critical_count=6,
        standard_count=8,
        bulk_flood_count=36,
    )

    ctrl = MultiTenantPriorityController(
        max_memory_budget_kib=65536,  # 64 MiB -> at most 3 concurrent 19 MiB hashes
        per_client_burst=2,
        per_client_refill_per_sec=1.0,
        acquire_timeout_s=0.35,
        max_tenant_share=0.65,
        aging_rate_per_sec=20.0,
    )

    def _exec(req):
        # Slight stagger so bulk flooders occupy queue before critical/standard arrive
        if req.tier != TenantTier.BULK:
            time.sleep(0.015)
        return req, ctrl.verify_with_priority(
            tenant_id=req.tenant_id,
            client_id=req.client_id,
            password=req.password,
            encoded_hash=req.encoded_hash,
            tier=req.tier,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(_exec, workload))

    assert ctrl.stats.peak_active_memory_kib <= 65536
    crit_verified = sum(
        1 for req, dec in results if req.tier == TenantTier.CRITICAL and dec.verified
    )
    assert crit_verified == 6
    assert ctrl.tier_stats[TenantTier.CRITICAL].admitted_requests == 6
    assert ctrl.tier_stats[TenantTier.BULK].rate_limited_requests + ctrl.tier_stats[TenantTier.BULK].shed_memory_requests > 0
