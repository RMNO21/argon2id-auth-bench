# RFC 9106 Argon2id Parameter Tuning & Admission Control Guide

## Overview
RFC 9106 defines Argon2id as the default password-hashing and memory-hard key derivation function, combining data-independent passes (Argon2i) against cache-timing side channels with data-dependent passes (Argon2d) against GPU/ASIC time-memory trade-off (TMTO) attacks.

## Recommended Profiles
1. **RFC 9106 Second Recommended (`m=65536 KiB / 64 MiB`, `t=3`, `p=4`)**: Suitable for high-security interactive authentication servers with dedicated memory budgets.
2. **OWASP Minimum Interactive (`m=19456 KiB / 19 MiB`, `t=2`, `p=1`)**: Balanced latency/memory floor for multi-tenant authentication gateways.
3. **Constrained IoT Gateway (`m=16384 KiB / 16 MiB`, `t=2`, `p=1`)**: Practical baseline for embedded Linux edge brokers.

## Preventing KDF Memory-Exhaustion DoS
Because each Argon2id invocation allocates $m$ KiB on the heap, $N$ concurrent unthrottled requests consume $N \cdot m$ KiB. `MemoryBudgetAdmissionController` bounds concurrent arena memory via `max_memory_budget_kib` and isolates flood sources with a per-client token bucket before invoking OpenSSL/libargon2.
