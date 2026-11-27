import concurrent.futures
import pytest

from argon2id_auth_bench.blue_engine import (
    Argon2idKdfEngine,
    MemoryBudgetAdmissionController,
    MultiKdfVerifier,
    Pbkdf2Sha256Engine,
    ScryptKdfEngine,
)
from argon2id_auth_bench.models import (
    AdmissionStatus,
    IOT_GATEWAY_CONSTRAINED,
    KdfAlgorithm,
    OWASP_MIN_INTERACTIVE,
    PBKDF2_LEGACY_210K,
    Pbkdf2Profile,
    SCRYPT_OWASP_64MIB,
    SCRYPT_RFC7914_16MIB,
    ScryptProfile,
)
from argon2id_auth_bench.red_engine import (
    ComparativeKdfAnalyzer,
    build_heterogeneous_workload,
)


def test_baseline_profile_validation():
    with pytest.raises(ValueError):
        Pbkdf2Profile(name="too_low", iterations=500)
    with pytest.raises(ValueError):
        Pbkdf2Profile(name="short_salt", iterations=100_000, salt_length=8)
    with pytest.raises(ValueError):
        ScryptProfile(name="non_pow2_n", n=10000, r=8, p=1)
    with pytest.raises(ValueError):
        ScryptProfile(name="bad_r", n=16384, r=0, p=1)


def test_pbkdf2_sha256_hash_parse_and_verify():
    profile = Pbkdf2Profile(name="pbkdf2_test_50k", iterations=50_000)
    engine = Pbkdf2Sha256Engine(profile)
    encoded, tel = engine.hash_password("Pbkdf2Secret!2026")
    assert encoded.startswith("$pbkdf2-sha256$i=50000$")
    assert tel.algorithm == KdfAlgorithm.PBKDF2_SHA256
    assert tel.memory_cost_kib == 1

    ok, v_tel = Pbkdf2Sha256Engine.verify_password("Pbkdf2Secret!2026", encoded)
    assert ok is True
    assert v_tel.verified is True

    bad, b_tel = Pbkdf2Sha256Engine.verify_password("WrongPass", encoded)
    assert bad is False
    assert b_tel.verified is False


def test_scrypt_hash_parse_and_verify_including_64mib_maxmem():
    # Fast 16 MiB verification
    engine_16 = ScryptKdfEngine(SCRYPT_RFC7914_16MIB)
    encoded_16, tel_16 = engine_16.hash_password("ScryptSecret#16")
    assert encoded_16.startswith("$scrypt$ln=14,r=8,p=1$")
    assert tel_16.algorithm == KdfAlgorithm.SCRYPT
    assert tel_16.memory_cost_kib == 16385

    ok16, _ = ScryptKdfEngine.verify_password("ScryptSecret#16", encoded_16)
    assert ok16 is True
    bad16, _ = ScryptKdfEngine.verify_password("BadGuess", encoded_16)
    assert bad16 is False

    # 64 MiB verification ensures maxmem exceeds OpenSSL's default 32 MiB cap
    engine_64 = ScryptKdfEngine(SCRYPT_OWASP_64MIB)
    encoded_64, tel_64 = engine_64.hash_password("ScryptSecret#64")
    assert encoded_64.startswith("$scrypt$ln=16,r=8,p=1$")
    assert tel_64.memory_cost_kib > 65536
    ok64, _ = ScryptKdfEngine.verify_password("ScryptSecret#64", encoded_64)
    assert ok64 is True


def test_multi_kdf_verifier_and_heterogeneous_admission_control():
    argon_hash, _ = Argon2idKdfEngine(OWASP_MIN_INTERACTIVE).hash_password("UserArgon#1")
    scrypt_hash, _ = ScryptKdfEngine(SCRYPT_RFC7914_16MIB).hash_password("UserScrypt#2")
    pbkdf2_hash, _ = Pbkdf2Sha256Engine(PBKDF2_LEGACY_210K).hash_password("UserPbkdf2#3")

    for algo, expected_min_kib, h in [
        (KdfAlgorithm.ARGON2ID, 19456, argon_hash),
        (KdfAlgorithm.SCRYPT, 16384, scrypt_hash),
        (KdfAlgorithm.PBKDF2_SHA256, 1, pbkdf2_hash),
    ]:
        detected_algo, mem_kib = MultiKdfVerifier.extract_memory_kib(h)
        assert detected_algo == algo
        assert mem_kib >= expected_min_kib

    assert MultiKdfVerifier.verify_any("UserArgon#1", argon_hash)[0] is True
    assert MultiKdfVerifier.verify_any("UserScrypt#2", scrypt_hash)[0] is True
    assert MultiKdfVerifier.verify_any("UserPbkdf2#3", pbkdf2_hash)[0] is True

    # Budget 40,000 KiB caps simultaneous Scrypt (16 MiB) + Argon2id (19 MiB) arenas
    controller = MemoryBudgetAdmissionController(
        max_memory_budget_kib=40000,
        per_client_burst=2,
        per_client_refill_per_sec=0.1,
        acquire_timeout_s=0.10,
    )
    workload = build_heterogeneous_workload(
        benign_pairs=[
            ("UserArgon#1", argon_hash),
            ("UserScrypt#2", scrypt_hash),
            ("UserPbkdf2#3", pbkdf2_hash),
        ],
        flood_hash=scrypt_hash,
        benign_repeats=1,
        flood_count=15,
    )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(
            pool.map(
                lambda r: controller.verify_with_admission(r.client_id, r.password, r.encoded_hash),
                workload,
            )
        )

    assert controller.stats.peak_active_memory_kib <= 40000
    assert controller.stats.rate_limited_requests > 0
    admitted_benign = [d for d in decisions if d.status == AdmissionStatus.ADMITTED and d.verified]
    assert len(admitted_benign) == 3


def test_comparative_tmto_asymmetry_ordering():
    pbkdf2_rep = ComparativeKdfAnalyzer.evaluate(
        algorithm=KdfAlgorithm.PBKDF2_SHA256,
        profile_name="pbkdf2_600k",
        memory_mib=1.0 / 1024.0,
        latencies_ms=[150.0, 152.0],
        iterations=1,
    )
    scrypt_rep = ComparativeKdfAnalyzer.evaluate(
        algorithm=KdfAlgorithm.SCRYPT,
        profile_name="scrypt_16mib",
        memory_mib=16.0,
        latencies_ms=[40.0, 42.0],
        iterations=1,
    )
    argon_rep = ComparativeKdfAnalyzer.evaluate(
        algorithm=KdfAlgorithm.ARGON2ID,
        profile_name="argon2id_16mib_t2",
        memory_mib=16.0,
        latencies_ms=[40.0, 42.0],
        iterations=2,
    )

    assert pbkdf2_rep.area_time_cost_mib_s < 0.01
    # At alpha=0.25 memory reduction, Argon2id (t=2) exhibits super-linear area-time penalty vs Scrypt
    scrypt_q = [pt for pt in scrypt_rep.tmto_curve if pt.memory_fraction == 0.25][0]
    argon_q = [pt for pt in argon_rep.tmto_curve if pt.memory_fraction == 0.25][0]
    assert argon_q.effective_area_time_mib_s > scrypt_q.effective_area_time_mib_s
