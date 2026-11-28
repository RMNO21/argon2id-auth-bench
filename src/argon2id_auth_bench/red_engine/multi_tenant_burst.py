"""
Multi-Tenant Burst Workload Generator for Priority Queue & Noisy-Neighbor Testing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from argon2id_auth_bench.models import TenantTier


@dataclass(frozen=True)
class TenantAuthRequest:
    """Authentication request tagged with tenant identity and service tier."""

    tenant_id: str
    tier: TenantTier
    client_id: str
    password: str
    encoded_hash: str
    is_burst_flood: bool = False


def build_multi_tenant_burst_workload(
    critical_password: str,
    critical_hash: str,
    standard_password: str,
    standard_hash: str,
    bulk_hash: str,
    critical_count: int = 8,
    standard_count: int = 16,
    bulk_flood_count: int = 48,
) -> List[TenantAuthRequest]:
    """
    Construct a multi-tenant burst workload combining:
    - CRITICAL tier interactive/admin logins (`tenant-crit`)
    - STANDARD tier regular user logins (`tenant-std`)
    - BULK tier noisy-neighbor flood across distributed client IPs (`tenant-bulk`)
    """
    workload: List[TenantAuthRequest] = []

    # Enqueue bulk flood first to create queue contention before higher-tier arrivals
    for j in range(bulk_flood_count // 2):
        workload.append(
            TenantAuthRequest(
                tenant_id="tenant-bulk",
                tier=TenantTier.BULK,
                client_id=f"198.51.100.{(j % 12) + 1}",
                password=f"bulk-guess-{j}",
                encoded_hash=bulk_hash,
                is_burst_flood=True,
            )
        )

    for i in range(critical_count):
        workload.append(
            TenantAuthRequest(
                tenant_id="tenant-crit",
                tier=TenantTier.CRITICAL,
                client_id=f"10.0.1.{(i % 8) + 1}",
                password=critical_password,
                encoded_hash=critical_hash,
                is_burst_flood=False,
            )
        )

    for i in range(standard_count):
        workload.append(
            TenantAuthRequest(
                tenant_id="tenant-std",
                tier=TenantTier.STANDARD,
                client_id=f"192.0.2.{(i % 16) + 1}",
                password=standard_password,
                encoded_hash=standard_hash,
                is_burst_flood=False,
            )
        )

    for j in range(bulk_flood_count // 2, bulk_flood_count):
        workload.append(
            TenantAuthRequest(
                tenant_id="tenant-bulk",
                tier=TenantTier.BULK,
                client_id=f"198.51.100.{(j % 12) + 1}",
                password=f"bulk-guess-{j}",
                encoded_hash=bulk_hash,
                is_burst_flood=True,
            )
        )

    return workload
