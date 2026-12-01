import concurrent.futures
import pytest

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


def test_profile_validation_enforces_rfc9106_bounds():
    with pytest.raises(ValueError):
        Argon2Profile(name="bad_mem", memory_cost_kib=16, iterations=1, lanes=4)
    with pytest.raises(ValueError):
        Argon2Profile(name="bad_salt", memory_cost_kib=16384, iterations=1, lanes=1, salt_length=8)
    with pytest.raises(ValueError):
        Argon2Profile(name="bad_iter", memory_cost_kib=16384, iterations=0, lanes=1)


def test_argon2id_hash_and_constant_time_verify():
    engine = Argon2idKdfEngine(IOT_GATEWAY_CONSTRAINED)
    encoded, tel = engine.hash_password("CorrectHorseBatteryStaple!2026")
    assert encoded.startswith("$argon2id$v=19$m=16384,t=2,p=1$")
    assert tel.latency_ms > 0.0

    ok, v_tel = Argon2idKdfEngine.verify_password("CorrectHorseBatteryStaple!2026", encoded)
    assert ok is True
    assert v_tel.verified is True

    bad, b_tel = Argon2idKdfEngine.verify_password("WrongPassword", encoded)
    assert bad is False
    assert b_tel.verified is False


def test_asymmetry_analyzer_and_workload_builder():
    report = AsymmetryAnalyzer.evaluate_profile(RFC9106_SECOND_RECOMMENDED, measured_latency_ms=45.0)
    assert report.memory_mib == 64.0
    assert report.concurrent_ram_per_100_req_mib == 6400.0
    assert report.tmto_penalty_factor == 192.0
    assert report.dos_amplification_ratio > 1000.0

    engine = Argon2idKdfEngine(IOT_GATEWAY_CONSTRAINED)
    encoded, _ = engine.hash_password("GatewaySecret#99")
    workload = AuthFloodSimulator.build_mixed_workload("GatewaySecret#99", encoded, benign_count=4, flood_count=8)
    assert len(workload) == 12
    assert sum(1 for w in workload if not w.is_burst_flood) == 4
    assert sum(1 for w in workload if w.is_burst_flood) == 8


def test_admission_controller_bounds_memory_and_rate_limits_floods():
    engine = Argon2idKdfEngine(OWASP_MIN_INTERACTIVE)  # 19456 KiB (~19 MiB)
    encoded, _ = engine.hash_password("ValidPass#42")

    # Max budget 40,000 KiB permits at most 2 concurrent 19,456 KiB derivations
    controller = MemoryBudgetAdmissionController(
        max_memory_budget_kib=40000,
        per_client_burst=2,
        per_client_refill_per_sec=0.1,
        acquire_timeout_s=0.35,
    )

    workload = AuthFloodSimulator.build_mixed_workload(
        valid_password="ValidPass#42",
        encoded_hash=encoded,
        benign_count=4,
        flood_count=18,
    )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(
            pool.map(
                lambda req: controller.verify_with_admission(req.client_id, req.password, req.encoded_hash),
                workload,
            )
        )

    assert controller.stats.peak_active_memory_kib <= 40000
    assert controller.stats.rate_limited_requests > 0
    admitted_benign = [d for d in decisions if d.status == AdmissionStatus.ADMITTED and d.verified]
    assert len(admitted_benign) == 4
