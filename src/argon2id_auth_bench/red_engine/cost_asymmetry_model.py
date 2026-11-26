"""
Analytical Cost-Asymmetry Modeling (RFC 9106 Memory-Hardness & TMTO Bounds)
and Synthetic Concurrent Authentication Burst Generator for DoS Stress Testing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from argon2id_auth_bench.models import Argon2Profile, AsymmetryReport


@dataclass(frozen=True)
class AuthRequest:
    """Synthetic login verification task used to stress-test admission control."""

    client_id: str
    password: str
    encoded_hash: str
    is_burst_flood: bool = False


class AsymmetryAnalyzer:
    """
    Quantifies memory-hardness cost asymmetry and concurrent DoS amplification
    for an Argon2id parameter profile per RFC 9106 Section 4.
    """

    @staticmethod
    def evaluate_profile(
        profile: Argon2Profile,
        measured_latency_ms: float,
        baseline_sha256_ms: float = 0.002,
    ) -> AsymmetryReport:
        """
        Compute memory-time area cost (MiB * s), Time-Memory Trade-Off (TMTO)
        penalty factor for halving memory, and concurrent RAM footprint.
        """
        mem_mib = profile.memory_mib
        latency_s = max(measured_latency_ms / 1000.0, 1e-6)

        # Biryukov et al. memory-hardness area-time product: Omega(M * T)
        area_time_cost = mem_mib * latency_s

        # Argon2id sequential memory-hardness exhibits quadratic area-time penalty
        # under naive memory reduction (TMTO factor scales with t * M_MiB).
        tmto_penalty = float(profile.iterations) * mem_mib

        # Worst-case concurrent RAM footprint for 100 unthrottled requests
        concurrent_100_mib = 100.0 * mem_mib

        # Defender CPU amplification relative to uniterated fast HMAC/SHA-256
        dos_amp = measured_latency_ms / max(baseline_sha256_ms, 1e-6)

        return AsymmetryReport(
            profile_name=profile.name,
            defender_latency_ms=measured_latency_ms,
            memory_mib=mem_mib,
            area_time_cost_mib_s=area_time_cost,
            tmto_penalty_factor=tmto_penalty,
            concurrent_ram_per_100_req_mib=concurrent_100_mib,
            dos_amplification_ratio=dos_amp,
        )


class AuthFloodSimulator:
    """
    Generates mixed benign and bursty authentication traffic workloads to
    evaluate server OOM resilience and tail latency under concurrent load.
    """

    @staticmethod
    def build_mixed_workload(
        valid_password: str,
        encoded_hash: str,
        benign_count: int = 12,
        flood_count: int = 36,
        flood_source_prefix: str = "198.51.100.",
    ) -> List[AuthRequest]:
        """Construct an interleaved workload of legitimate users and flood sources."""
        workload: List[AuthRequest] = []
        for i in range(benign_count):
            workload.append(
                AuthRequest(
                    client_id=f"192.0.2.{(i % 20) + 1}",
                    password=valid_password,
                    encoded_hash=encoded_hash,
                    is_burst_flood=False,
                )
            )
        for j in range(flood_count):
            workload.append(
                AuthRequest(
                    client_id=f"{flood_source_prefix}{(j % 3) + 1}",
                    password=f"wrong-guess-{j}",
                    encoded_hash=encoded_hash,
                    is_burst_flood=True,
                )
            )
        return workload
