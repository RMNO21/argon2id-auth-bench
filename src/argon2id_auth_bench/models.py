"""
Data models, RFC 9106 Argon2id parameter profiles, and telemetry schemas.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List


class AdmissionStatus(str, Enum):
    ADMITTED = "ADMITTED"
    SHED_MEMORY_BUDGET = "SHED_MEMORY_BUDGET"
    RATE_LIMITED = "RATE_LIMITED"


class KdfAlgorithm(str, Enum):
    ARGON2ID = "argon2id"
    SCRYPT = "scrypt"
    PBKDF2_SHA256 = "pbkdf2-sha256"


class TenantTier(int, Enum):
    CRITICAL = 0
    STANDARD = 1
    BULK = 2


@dataclass(frozen=True)
class Argon2Profile:
    """
    RFC 9106 Argon2id parameter tuple (m, t, p) with output and salt sizes.
    """

    name: str
    memory_cost_kib: int
    iterations: int
    lanes: int
    length: int = 32
    salt_length: int = 16

    def __post_init__(self) -> None:
        if self.lanes < 1:
            raise ValueError(f"lanes must be >= 1, got {self.lanes}")
        if self.iterations < 1:
            raise ValueError(f"iterations must be >= 1, got {self.iterations}")
        if self.memory_cost_kib < 8 * self.lanes:
            raise ValueError(
                f"RFC 9106 requires memory_cost_kib >= 8 * lanes ({8 * self.lanes}), got {self.memory_cost_kib}"
            )
        if self.salt_length < 16:
            raise ValueError(f"RFC 9106 recommends salt_length >= 16 bytes, got {self.salt_length}")
        if self.length < 16:
            raise ValueError(f"Derived tag length must be >= 16 bytes, got {self.length}")

    @property
    def memory_mib(self) -> float:
        return self.memory_cost_kib / 1024.0


# Canonical RFC 9106 Section 4 & OWASP Password Storage Profiles
RFC9106_FIRST_RECOMMENDED = Argon2Profile(
    name="rfc9106_first_2gib_t1_p4",
    memory_cost_kib=2 * 1024 * 1024,
    iterations=1,
    lanes=4,
)
RFC9106_SECOND_RECOMMENDED = Argon2Profile(
    name="rfc9106_second_64mib_t3_p4",
    memory_cost_kib=65536,
    iterations=3,
    lanes=4,
)
OWASP_MIN_INTERACTIVE = Argon2Profile(
    name="owasp_19mib_t2_p1",
    memory_cost_kib=19456,
    iterations=2,
    lanes=1,
)
IOT_GATEWAY_CONSTRAINED = Argon2Profile(
    name="iot_gateway_16mib_t2_p1",
    memory_cost_kib=16384,
    iterations=2,
    lanes=1,
)


@dataclass(frozen=True)
class Pbkdf2Profile:
    """
    RFC 8018 / NIST SP 800-132 PBKDF2-HMAC-SHA256 parameter profile.
    """

    name: str
    iterations: int
    length: int = 32
    salt_length: int = 16

    def __post_init__(self) -> None:
        if self.iterations < 1000:
            raise ValueError(f"PBKDF2 iterations must be >= 1000, got {self.iterations}")
        if self.salt_length < 16:
            raise ValueError(f"salt_length must be >= 16 bytes, got {self.salt_length}")
        if self.length < 16:
            raise ValueError(f"Derived key length must be >= 16 bytes, got {self.length}")

    @property
    def memory_cost_kib(self) -> int:
        # HMAC-SHA256 working state fits in < 1 KiB of L1 cache / stack
        return 1

    @property
    def memory_mib(self) -> float:
        return self.memory_cost_kib / 1024.0


@dataclass(frozen=True)
class ScryptProfile:
    """
    RFC 7914 Scrypt parameter tuple (N, r, p) with output and salt sizes.
    ROMix sequential memory per lane is 128 * N * r bytes.
    """

    name: str
    n: int
    r: int
    p: int = 1
    length: int = 32
    salt_length: int = 16

    def __post_init__(self) -> None:
        if self.n < 2 or (self.n & (self.n - 1)) != 0:
            raise ValueError(f"RFC 7914 requires N to be a power of 2 > 1, got {self.n}")
        if self.r < 1:
            raise ValueError(f"r must be >= 1, got {self.r}")
        if self.p < 1:
            raise ValueError(f"p must be >= 1, got {self.p}")
        if self.salt_length < 16:
            raise ValueError(f"salt_length must be >= 16 bytes, got {self.salt_length}")
        if self.length < 16:
            raise ValueError(f"Derived key length must be >= 16 bytes, got {self.length}")

    @property
    def romix_bytes(self) -> int:
        return 128 * self.n * self.r

    @property
    def memory_cost_kib(self) -> int:
        return (128 * self.n * self.r + 128 * self.r * self.p) // 1024

    @property
    def memory_mib(self) -> float:
        return self.memory_cost_kib / 1024.0


PBKDF2_LEGACY_210K = Pbkdf2Profile(name="pbkdf2_sha256_210k", iterations=210_000)
PBKDF2_OWASP_600K = Pbkdf2Profile(name="pbkdf2_sha256_600k", iterations=600_000)

SCRYPT_RFC7914_16MIB = ScryptProfile(name="scrypt_16mib_n16384_r8_p1", n=16384, r=8, p=1)
SCRYPT_OWASP_32MIB = ScryptProfile(name="scrypt_32mib_n32768_r8_p1", n=32768, r=8, p=1)
SCRYPT_OWASP_64MIB = ScryptProfile(name="scrypt_64mib_n65536_r8_p1", n=65536, r=8, p=1)


@dataclass
class KdfTelemetry:
    profile_name: str
    memory_cost_kib: int
    iterations: int
    lanes: int
    latency_ms: float
    verified: bool = True
    algorithm: KdfAlgorithm = KdfAlgorithm.ARGON2ID


@dataclass
class TmtoTradeoffPoint:
    """
    Attacker time-memory trade-off point at retained memory fraction alpha in (0, 1].
    """

    memory_fraction: float
    attacker_memory_mib: float
    attacker_time_multiplier: float
    effective_area_time_mib_s: float


@dataclass
class ComparativeKdfReport:
    algorithm: KdfAlgorithm
    profile_name: str
    memory_mib: float
    mean_latency_ms: float
    stdev_ms: float
    p99_latency_ms: float
    throughput_hps: float
    area_time_cost_mib_s: float
    concurrent_ram_per_100_req_mib: float
    tmto_curve: List[TmtoTradeoffPoint] = field(default_factory=list)


@dataclass
class AsymmetryReport:
    profile_name: str
    defender_latency_ms: float
    memory_mib: float
    area_time_cost_mib_s: float
    tmto_penalty_factor: float
    concurrent_ram_per_100_req_mib: float
    dos_amplification_ratio: float


@dataclass
class AdmissionDecision:
    status: AdmissionStatus
    client_id: str
    wait_ms: float
    active_memory_kib: int
    verified: bool = False


@dataclass
class AuthGatewayStats:
    total_requests: int = 0
    admitted_requests: int = 0
    shed_memory_requests: int = 0
    rate_limited_requests: int = 0
    peak_active_memory_kib: int = 0
    latencies_ms: List[float] = field(default_factory=list)
    decisions: List[AdmissionDecision] = field(default_factory=list)


@dataclass(frozen=True)
class CalibrationResult:
    selected_profile: Argon2Profile
    measured_latency_ms: float
    area_time_cost_mib_s: float
    recommended_budget_kib: int
    candidates_evaluated: int


@dataclass
class TierStats:
    tier: TenantTier
    total_requests: int = 0
    admitted_requests: int = 0
    shed_memory_requests: int = 0
    rate_limited_requests: int = 0
    latencies_ms: List[float] = field(default_factory=list)
    wait_times_ms: List[float] = field(default_factory=list)


@dataclass(frozen=True)
class VarianceSummary:
    """Distribution, quantile, and 95% confidence-interval summary in ms."""

    sample_count: int
    mean_ms: float
    stdev_ms: float
    cv: float
    min_ms: float
    p25_ms: float
    median_ms: float
    p75_ms: float
    iqr_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    ci95_low_ms: float
    ci95_high_ms: float
    tail_amplification_ratio: float


@dataclass(frozen=True)
class ConcurrencyScalingPoint:
    """Empirical throughput, memory ceiling, and latency spread at a thread count."""

    worker_threads: int
    scheduler_mode: str
    wall_time_ms: float
    throughput_rps: float
    peak_arena_mib: float
    admitted_requests: int
    critical_verified: int
    critical_total: int
    latency_summary: VarianceSummary
