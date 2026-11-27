"""
Comparative Memory-Hardness & Time-Memory Trade-Off (TMTO) Modeling across
PBKDF2-HMAC-SHA256 (RFC 8018), Scrypt (RFC 7914), and Argon2id (RFC 9106).
"""

from __future__ import annotations

from typing import Iterable, List, Sequence

from argon2id_auth_bench.models import (
    ComparativeKdfReport,
    KdfAlgorithm,
    TmtoTradeoffPoint,
)
from argon2id_auth_bench.red_engine.cost_asymmetry_model import AuthRequest


class ComparativeKdfAnalyzer:
    """
    Computes empirical area-time cost (M * T) and analytical TMTO degradation
    curves for memory-less (PBKDF2), sequential memory-hard (Scrypt), and
    hybrid data-dependent/independent memory-hard (Argon2id) KDFs.
    """

    DEFAULT_ALPHAS: tuple[float, ...] = (1.0, 0.5, 0.25, 0.125)

    @staticmethod
    def model_tmto_curve(
        algorithm: KdfAlgorithm,
        memory_mib: float,
        mean_latency_ms: float,
        iterations: int = 1,
        alphas: Sequence[float] = DEFAULT_ALPHAS,
    ) -> List[TmtoTradeoffPoint]:
        """
        Model attacker time multiplier and effective area-time cost when an
        adversary restricts per-instance memory to fraction `alpha` of `memory_mib`:
          - PBKDF2-HMAC-SHA256: non-memory-hard (~1 KiB state); memory reduction
            imposes 1.0x time penalty and ~0 MiB*s area-time cost.
          - Scrypt (RFC 7914 ROMix): storing 1/k-th of V blocks requires k/2
            expected recomputations (Percival 2009), yielding time multiplier
            approx 1 / (2 * alpha) + 0.5 for alpha < 1 (constant-order M*T).
          - Argon2id (RFC 9106): multi-pass Argon2i+Argon2d raises recomputation
            penalty super-linearly with passes; for t >= 2, data-dependent
            indexing yields quadratic cumulative area-time scaling ~ (1/alpha)^2
            bounded by pass depth (Biryukov et al., EuroS&P 2016).
        """
        latency_s = max(mean_latency_ms / 1000.0, 1e-6)
        curve: List[TmtoTradeoffPoint] = []
        for alpha in alphas:
            if not (0.0 < alpha <= 1.0):
                raise ValueError(f"alpha must lie in (0, 1], got {alpha}")

            if algorithm == KdfAlgorithm.PBKDF2_SHA256:
                att_mem = memory_mib
                time_mult = 1.0
            elif algorithm == KdfAlgorithm.SCRYPT:
                att_mem = memory_mib * alpha
                time_mult = 1.0 if alpha == 1.0 else (0.5 + 0.5 / alpha)
            elif algorithm == KdfAlgorithm.ARGON2ID:
                att_mem = memory_mib * alpha
                if alpha == 1.0:
                    time_mult = 1.0
                else:
                    # Hybrid pass structure: first half-pass Argon2i, remaining passes Argon2d
                    pass_exponent = 1.5 if iterations == 1 else 2.0
                    time_mult = (1.0 / alpha) ** pass_exponent
            else:
                raise ValueError(f"Unsupported algorithm: {algorithm}")

            eff_at = att_mem * (latency_s * time_mult)
            curve.append(
                TmtoTradeoffPoint(
                    memory_fraction=alpha,
                    attacker_memory_mib=att_mem,
                    attacker_time_multiplier=time_mult,
                    effective_area_time_mib_s=eff_at,
                )
            )
        return curve

    @classmethod
    def evaluate(
        cls,
        algorithm: KdfAlgorithm,
        profile_name: str,
        memory_mib: float,
        latencies_ms: Sequence[float],
        iterations: int = 1,
    ) -> ComparativeKdfReport:
        if not latencies_ms:
            raise ValueError("latencies_ms must be non-empty")
        ordered = sorted(latencies_ms)
        mean_ms = sum(ordered) / len(ordered)
        if len(ordered) > 1:
            var = sum((x - mean_ms) ** 2 for x in ordered) / (len(ordered) - 1)
            stdev_ms = var ** 0.5
        else:
            stdev_ms = 0.0
        p99_ms = ordered[min(len(ordered) - 1, int(len(ordered) * 0.99))]
        latency_s = max(mean_ms / 1000.0, 1e-6)
        throughput_hps = 1000.0 / max(mean_ms, 1e-6)
        area_time = memory_mib * latency_s
        concurrent_100 = 100.0 * memory_mib
        curve = cls.model_tmto_curve(
            algorithm=algorithm,
            memory_mib=memory_mib,
            mean_latency_ms=mean_ms,
            iterations=iterations,
        )
        return ComparativeKdfReport(
            algorithm=algorithm,
            profile_name=profile_name,
            memory_mib=memory_mib,
            mean_latency_ms=mean_ms,
            stdev_ms=stdev_ms,
            p99_latency_ms=p99_ms,
            throughput_hps=throughput_hps,
            area_time_cost_mib_s=area_time,
            concurrent_ram_per_100_req_mib=concurrent_100,
            tmto_curve=curve,
        )


def build_heterogeneous_workload(
    benign_pairs: Iterable[tuple[str, str]],
    flood_hash: str,
    benign_repeats: int = 1,
    flood_count: int = 36,
    flood_source_prefix: str = "198.51.100.",
) -> List[AuthRequest]:
    """
    Build a mixed-algorithm workload combining legitimate users across
    Argon2id/Scrypt/PBKDF2 hashes with a targeted memory-hard flood stream.
    """
    workload: List[AuthRequest] = []
    pair_list = list(benign_pairs)
    idx = 0
    for _ in range(benign_repeats):
        for pw, encoded in pair_list:
            idx += 1
            workload.append(
                AuthRequest(
                    client_id=f"192.0.2.{(idx % 20) + 1}",
                    password=pw,
                    encoded_hash=encoded,
                    is_burst_flood=False,
                )
            )
    for j in range(flood_count):
        workload.append(
            AuthRequest(
                client_id=f"{flood_source_prefix}{(j % 3) + 1}",
                password=f"wrong-guess-{j}",
                encoded_hash=flood_hash,
                is_burst_flood=True,
            )
        )
    return workload
