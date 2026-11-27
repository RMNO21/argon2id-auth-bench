# RFC 9106 Argon2id Parameter Tuning & Admission Control Guide

## Overview
RFC 9106 defines Argon2id as the default password-hashing and memory-hard key derivation function, combining data-independent passes (Argon2i) against cache-timing side channels with data-dependent passes (Argon2d) against GPU/ASIC time-memory trade-off (TMTO) attacks.

## Recommended Profiles
1. **RFC 9106 Second Recommended (`m=65536 KiB / 64 MiB`, `t=3`, `p=4`)**: Suitable for high-security interactive authentication servers with dedicated memory budgets.
2. **OWASP Minimum Interactive (`m=19456 KiB / 19 MiB`, `t=2`, `p=1`)**: Balanced latency/memory floor for multi-tenant authentication gateways.
3. **Constrained IoT Gateway (`m=16384 KiB / 16 MiB`, `t=2`, `p=1`)**: Practical baseline for embedded Linux edge brokers.

## Migrating From Legacy PBKDF2-HMAC-SHA256 & Scrypt
- **PBKDF2-HMAC-SHA256 (RFC 8018)**: Requires only ~1 KiB of working state. At 600,000 iterations, OpenSSL verification takes 113.12 ms on host CPU, nearly 3.7x slower than OWASP Argon2id (`19 MiB, t=2, p=1` at 30.76 ms), while offering negligible area-time cost (`0.0001 MiB*s`).
- **Scrypt (RFC 7914)**: Enforces sequential ROMix memory (`128 * N * r` bytes). Note that OpenSSL `EVP_PBE_scrypt` enforces a default `maxmem` ceiling of 32 MiB; `ScryptKdfEngine` overrides `maxmem` dynamically so 64 MiB profiles (`N=65536, r=8, p=1`) execute reliably.
- **Heterogeneous Verification**: `MultiKdfVerifier` inspects PHC prefixes (`$argon2id$`, `$scrypt$`, `$pbkdf2-sha256$`) to dispatch legacy and migrated credentials through a unified constant-time path.

## Preventing KDF Memory-Exhaustion DoS
Because each Argon2id or Scrypt invocation allocates $m$ KiB on the heap, $N$ concurrent unthrottled requests consume $N \cdot m$ KiB. `MemoryBudgetAdmissionController` parses the algorithm-specific memory cost before KDF execution, caps concurrent arena memory via `max_memory_budget_kib`, and isolates flood sources with a per-client token bucket prior to invoking OpenSSL.
