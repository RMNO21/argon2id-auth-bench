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


@dataclass
class KdfTelemetry:
    profile_name: str
    memory_cost_kib: int
    iterations: int
    lanes: int
    latency_ms: float
    verified: bool = True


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
