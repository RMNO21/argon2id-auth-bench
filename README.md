# 🔐 Argon2id-AuthBench: RFC 9106 Memory-Hard KDF Tuning & Concurrent DoS-Resilient Admission Control

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Academic: Paper Ready](https://img.shields.io/badge/Paper-IEEE_Format-orange.svg)](paper/paper.md)
[![Build Status](https://img.shields.io/badge/Tests-12_Passing-success.svg)](tests/)

**Argon2id-AuthBench** models and mitigates the central operational tension of modern password hashing: increasing memory-hardness parameters $(m, t, p)$ per **RFC 9106** raises attacker Time-Memory Trade-Off (TMTO) cost relative to **PBKDF2-HMAC-SHA256 (RFC 8018)** and **Scrypt (RFC 7914)**, while simultaneously amplifying server-side heap exhaustion and tail-latency degradation under concurrent authentication bursts.

---

## 🏗️ Dual Analytical / Defensive Architecture

- **Analytical Asymmetry & Burst Engine (`red_engine/`)**:
  - `AsymmetryAnalyzer` & `ComparativeKdfAnalyzer`: Computes area-time cost ($M \cdot T$), analytical TMTO curves across $\alpha \in \{1.0, 0.5, 0.25, 0.125\}$, and worst-case concurrent RAM footprints per 100 unthrottled requests.
  - `AuthFloodSimulator`, `build_heterogeneous_workload`, & `build_multi_tenant_burst_workload`: Generates reproducible homogeneous, multi-algorithm, and multi-tenant (`CRITICAL`, `STANDARD`, `BULK`) contention workloads.
- **Defensive KDF & Admission Engine (`blue_engine/`)**:
  - `Argon2idKdfEngine`, `ScryptKdfEngine`, `Pbkdf2Sha256Engine`, & `MultiKdfVerifier`: OpenSSL/cryptography C-backed derivation, canonical PHC string parsing (`$argon2id$`, `$scrypt$`, `$pbkdf2-sha256$`), dynamic Scrypt `maxmem` sizing, and constant-time verification (`hmac.compare_digest`).
  - `MemoryBudgetAdmissionController`: Thread-safe heap budget semaphore (`max_memory_budget_kib`) paired with a per-client token-bucket rate limiter that sheds flood traffic before KDF arena allocation.
  - `AdaptiveArgon2Calibrator` & `MultiTenantPriorityController`: Empirical OpenSSL SLA calibration (`M * T` maximization within target latency) and priority-queued multi-tenant admission with anti-starvation aging and per-tenant memory share caps.

---

## 📊 Empirical Results (Python 3.14.4 / OpenSSL C Backends)

### Comparative Single-Thread KDF Sweep (8 iterations each)
| Algorithm / Profile | Memory | Mean Latency | P99 Latency | Throughput | Area-Time ($M \cdot T$) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `pbkdf2_sha256_210k` | 0.001 MiB | 42.07 ms (±3.79) | 48.93 ms | 23.77 rps | 0.0000 MiB·s |
| `pbkdf2_sha256_600k` | 0.001 MiB | 113.12 ms (±0.19) | 113.41 ms | 8.84 rps | 0.0001 MiB·s |
| `scrypt_16mib_n16384_r8_p1` | 16.001 MiB | 50.72 ms (±3.23) | 58.12 ms | 19.71 rps | 0.8116 MiB·s |
| `scrypt_32mib_n32768_r8_p1` | 32.001 MiB | 119.27 ms (±1.33) | 121.16 ms | 8.38 rps | 3.8169 MiB·s |
| `scrypt_64mib_n65536_r8_p1` | 64.001 MiB | 245.21 ms (±1.11) | 246.35 ms | 4.08 rps | 15.6939 MiB·s |
| `iot_gateway_16mib_t2_p1` | 16.000 MiB | 25.96 ms (±0.69) | 27.30 ms | 38.52 rps | 0.4154 MiB·s |
| `owasp_19mib_t2_p1` | 19.000 MiB | 30.76 ms (±0.84) | 32.81 ms | 32.51 rps | 0.5845 MiB·s |
| `custom_32mib_t2_p2` | 32.000 MiB | 86.37 ms (±5.47) | 96.32 ms | 11.58 rps | 2.7640 MiB·s |
| `rfc9106_second_64mib_t3_p4` | 64.000 MiB | 169.17 ms (±5.63) | 177.00 ms | 5.91 rps | 10.8267 MiB·s |

### Concurrent Mixed Workloads (60 requests, 16 threads, 12 benign)
| Workload & Mode | Wall Time | Mean Latency | P99 Latency | Peak KDF Arena | Benign Verified |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Homogeneous (19 MiB) Unprotected** | 3,537.4 ms | 215.32 ms | 664.51 ms | 304.0 MiB | 12 / 12 |
| **Homogeneous (19 MiB) Admission Guard** | 1,174.7 ms | 175.41 ms | 394.06 ms | 76.0 MiB | 12 / 12 |
| **Heterogeneous Multi-KDF Unprotected** | 1,420.8 ms | 172.64 ms | 320.50 ms | 512.0 MiB | 12 / 12 |
| **Heterogeneous Multi-KDF Admission Guard** | 1,061.9 ms | 176.45 ms | 315.89 ms | 83.0 MiB | 12 / 12 |

### Multi-Tenant Contention: FIFO vs. Priority Guard (72 requests, 16 threads, $B_{\max}=64\text{ MiB}$)
| Scheduler / Tier | Admitted | Verified | Mean Latency | P99 Latency |
| :--- | :--- | :--- | :--- | :--- |
| **FIFO `CRITICAL`** | 6 / 8 | 6 / 8 | 200.11 ms | 360.17 ms |
| **FIFO `STANDARD`** | 9 / 16 | 9 / 16 | 242.79 ms | 540.04 ms |
| **FIFO `BULK` (Flood)** | 39 / 48 | 0 | 215.77 ms | 622.52 ms |
| **Priority `CRITICAL`** | **8 / 8** | **8 / 8** | **161.50 ms** | **323.30 ms** |
| **Priority `STANDARD`** | 9 / 16 | 9 / 16 | 364.43 ms | 572.22 ms |
| **Priority `BULK` (Flood)** | 30 / 48 | 0 | 217.95 ms | 499.21 ms |

---

## 🚀 Quick Start
```bash
pytest -v
python3 benchmarks/benchmark_rfc9106_profiles.py
python3 benchmarks/benchmark_baseline_kdfs.py
python3 benchmarks/benchmark_adaptive_priority.py
```

## 📄 Documentation & Paper
- Parameter tuning & migration guide: [`docs/rfc9106_tuning_guide.md`](docs/rfc9106_tuning_guide.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md) and [`paper/paper.tex`](paper/paper.tex)

## 👤 Author
**RMNO21** (`tondroraman83@gmail.com`)
