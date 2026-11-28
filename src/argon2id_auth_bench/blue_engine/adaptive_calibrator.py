"""
Adaptive RFC 9106 Parameter Calibrator & Host Memory-Budget Estimator.

Empirically probes candidate Argon2id (m, t, p) profiles on the host's OpenSSL C
backend to select the highest area-time cost (M * T) profile within a target
verification latency SLA and memory ceiling.
"""

from __future__ import annotations

import os
import statistics
from dataclasses import dataclass
from typing import Iterable, List, Optional

from argon2id_auth_bench.blue_engine.kdf_engine import Argon2idKdfEngine
from argon2id_auth_bench.models import Argon2Profile, CalibrationResult


@dataclass(frozen=True)
class HardwareBudgetTarget:
    """Target SLA and memory constraints for adaptive Argon2id calibration."""

    target_latency_ms: float = 100.0
    max_memory_kib: int = 65536
    min_memory_kib: int = 19456
    min_iterations: int = 2
    lanes: int = 1
    kdf_ram_fraction: float = 0.25

    def __post_init__(self) -> None:
        if self.target_latency_ms <= 0:
            raise ValueError("target_latency_ms must be > 0")
        if self.max_memory_kib < self.min_memory_kib:
            raise ValueError("max_memory_kib must be >= min_memory_kib")
        if not (0.01 <= self.kdf_ram_fraction <= 0.80):
            raise ValueError("kdf_ram_fraction must be in [0.01, 0.80]")


def read_available_memory_kib(fallback_kib: int = 524288) -> int:
    """Read Linux MemAvailable from /proc/meminfo, returning fallback_kib if unavailable."""
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return max(8192, int(parts[1]))
    except OSError:
        pass
    return fallback_kib


class AdaptiveArgon2Calibrator:
    """
    Calibrates RFC 9106 Argon2id parameters against actual OpenSSL C execution
    latency on the host CPU and derives a safe concurrent heap budget.
    """

    @staticmethod
    def default_candidates(target: HardwareBudgetTarget) -> List[Argon2Profile]:
        """Generate ordered (m, t, p) candidates respecting RFC 9106 lower bounds."""
        memory_tiers_kib = [16384, 19456, 32768, 49152, 65536, 98304, 131072]
        candidates: List[Argon2Profile] = []
        for m_kib in memory_tiers_kib:
            if m_kib < target.min_memory_kib or m_kib > target.max_memory_kib:
                continue
            if m_kib < 8 * target.lanes:
                continue
            for t in (target.min_iterations, target.min_iterations + 1, target.min_iterations + 2):
                candidates.append(
                    Argon2Profile(
                        name=f"calibrated_{m_kib // 1024}mib_t{t}_p{target.lanes}",
                        memory_cost_kib=m_kib,
                        iterations=t,
                        lanes=target.lanes,
                    )
                )
        if not candidates:
            candidates.append(
                Argon2Profile(
                    name=f"calibrated_floor_{target.min_memory_kib // 1024}mib_t{target.min_iterations}_p{target.lanes}",
                    memory_cost_kib=max(target.min_memory_kib, 8 * target.lanes),
                    iterations=target.min_iterations,
                    lanes=target.lanes,
                )
            )
        return candidates

    @staticmethod
    def calibrate(
        target: HardwareBudgetTarget,
        candidates: Optional[Iterable[Argon2Profile]] = None,
        trials_per_candidate: int = 2,
        available_ram_kib: Optional[int] = None,
    ) -> CalibrationResult:
        """
        Benchmark candidate profiles and pick the highest area-time cost (M * T)
        profile whose median latency does not exceed `target.target_latency_ms`.
        Falls back to the fastest candidate if all exceed the target latency.
        """
        if trials_per_candidate < 1:
            raise ValueError("trials_per_candidate must be >= 1")

        pool = list(candidates) if candidates is not None else AdaptiveArgon2Calibrator.default_candidates(target)
        if not pool:
            raise ValueError("Candidate profile list cannot be empty")

        measured: List[tuple[Argon2Profile, float, float]] = []
        for prof in pool:
            engine = Argon2idKdfEngine(prof)
            encoded, _ = engine.hash_password("CalibrationProbe!2026")
            samples: List[float] = []
            for _ in range(trials_per_candidate):
                ok, tel = Argon2idKdfEngine.verify_password("CalibrationProbe!2026", encoded)
                if not ok:
                    raise RuntimeError(f"Calibration self-check failed for {prof.name}")
                samples.append(tel.latency_ms)
            median_ms = statistics.median(samples)
            area_time = prof.memory_mib * (median_ms / 1000.0)
            measured.append((prof, median_ms, area_time))

        within_sla = [item for item in measured if item[1] <= target.target_latency_ms]
        if within_sla:
            best_prof, best_ms, best_at = max(within_sla, key=lambda x: (x[2], x[0].memory_cost_kib))
        else:
            best_prof, best_ms, best_at = min(measured, key=lambda x: x[1])

        avail_kib = available_ram_kib if available_ram_kib is not None else read_available_memory_kib()
        raw_budget = int(avail_kib * target.kdf_ram_fraction)
        # Ensure budget can admit at least 2 concurrent instances of the selected profile
        # unless capped by raw_budget < 8192, and respect minimum 8192 KiB floor.
        recommended_budget_kib = max(8192, max(raw_budget, 2 * best_prof.memory_cost_kib))

        return CalibrationResult(
            selected_profile=best_prof,
            measured_latency_ms=best_ms,
            area_time_cost_mib_s=best_at,
            recommended_budget_kib=recommended_budget_kib,
            candidates_evaluated=len(measured),
        )
