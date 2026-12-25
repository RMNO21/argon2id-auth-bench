# 🔐 Argon2id-AuthBench: RFC 9106 Memory-Hard KDF Tuning & Concurrent DoS-Resilient Admission Control

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25630193.svg)](https://doi.org/10.5281/zenodo.25630193)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Academic: Paper Ready](https://img.shields.io/badge/Paper-IEEE_Format-orange.svg)](paper/paper.md)
[![Build Status](https://img.shields.io/badge/Tests-14_Passing-success.svg)](tests/)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25127363.svg)](https://doi.org/10.5281/zenodo.25127363)

**Argon2id-AuthBench** models and mitigates the central operational tension of modern password hashing: increasing memory-hardness parameters $(m, t, p)$ per **RFC 9106** raises attacker Time-Memory Trade-Off (TMTO) cost relative to **PBKDF2-HMAC-SHA256 (RFC 8018)** and **Scrypt (RFC 7914)**, while simultaneously amplifying server-side heap exhaustion and tail-latency variance under concurrent authentication bursts.

---


```mermaid
flowchart LR
    A[Auth Flood Workload<br/>Multi-Tenant Burst] --> B[MemoryBudgetAdmissionController<br/>Heap Semaphore KiB]
    B --> C[AdaptiveArgon2Calibrator<br/>RFC 9106 SLA Tuning]
    C --> D[Bounded Tail Latency<br/>Zero OOM Exhaustion]
```

## 🏗️ Dual Analytical / Defensive Architecture

- **Analytical Asymmetry & Variance Engine (`red_engine/`)**:
  - `AsymmetryAnalyzer` & `ComparativeKdfAnalyzer`: Computes area-time cost ($M \cdot T$), analytical TMTO curves across $\alpha \in \{1.0, 0.5, 0.25, 0.125\}$, and worst-case concurrent RAM footprints per 100 unthrottled requests.
  - `VarianceAnalyzer`: Computes nonparametric quantiles ($P_{25}, P_{50}, P_{75}, P_{95}, P_{99}$, IQR), coefficient of variation (CV), tail-amplification ratio ($P_{99}/P_{50}$), Student-$t$ 95% confidence intervals, and multi-thread contention scaling sweeps.
  - `AuthFloodSimulator`, `build_heterogeneous_workload`, & `build_multi_tenant_burst_workload`: Generates reproducible homogeneous, multi-algorithm, and multi-tenant (`CRITICAL`, `STANDARD`, `BULK`) contention workloads.
- **Defensive KDF & Admission Engine (`blue_engine/`)**:
  - `Argon2idKdfEngine`, `ScryptKdfEngine`, `Pbkdf2Sha256Engine`, & `MultiKdfVerifier`: OpenSSL/cryptography C-backed derivation, canonical PHC string parsing (`$argon2id$`, `$scrypt$`, `$pbkdf2-sha256$`), dynamic Scrypt `maxmem` sizing, and constant-time verification (`hmac.compare_digest`).
  - `MemoryBudgetAdmissionController`: Thread-safe heap budget semaphore (`max_memory_budget_kib`) paired with a per-client token-bucket rate limiter that sheds flood traffic before KDF arena allocation.
  - `AdaptiveArgon2Calibrator` & `MultiTenantPriorityController`: Empirical OpenSSL SLA calibration (`M * T` maximization within target latency) and priority-queued multi-tenant admission with anti-starvation aging and per-tenant memory share caps.

---

## 📊 Empirical Results (16-Core Intel Core Ultra 9 285H / Python 3.14.4 / OpenSSL C)

### 20-Trial Single-Thread KDF Variance & 95% Confidence Intervals
| Algorithm / Profile | Memory | Mean (95% CI) | Median (IQR) | $P_{99}$ ($P_{99}/P_{50}$) | CV |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `pbkdf2_sha256_210k` | 0.001 MiB | 40.00 ms [39.41, 40.59] | 39.73 ms (0.09) | 44.30 ms (1.12x) | 0.031 |
| `pbkdf2_sha256_600k` | 0.001 MiB | 113.49 ms [113.39, 113.58] | 113.45 ms (0.26) | 114.02 ms (1.01x) | 0.002 |
| `scrypt_16mib_n16384_r8_p1` | 16.001 MiB | 47.92 ms [47.16, 48.69] | 47.45 ms (0.61) | 53.23 ms (1.12x) | 0.034 |
| `scrypt_32mib_n32768_r8_p1` | 32.001 MiB | 116.80 ms [116.53, 117.07] | 116.71 ms (0.63) | 118.30 ms (1.01x) | 0.005 |
| `scrypt_64mib_n65536_r8_p1` | 64.001 MiB | 239.97 ms [239.74, 240.20] | 239.98 ms (0.80) | 240.90 ms (1.00x) | 0.002 |
| `iot_gateway_16mib_t2_p1` | 16.000 MiB | 25.53 ms [25.42, 25.63] | 25.50 ms (0.26) | 26.03 ms (1.02x) | 0.009 |
| `owasp_19mib_t2_p1` | 19.000 MiB | 31.37 ms [31.00, 31.73] | 31.12 ms (0.51) | 33.42 ms (1.07x) | 0.025 |
| `custom_32mib_t2_p2` | 32.000 MiB | 84.73 ms [83.79, 85.66] | 84.35 ms (2.19) | 88.44 ms (1.05x) | 0.024 |
| `rfc9106_second_64mib_t3_p4` | 64.000 MiB | 153.49 ms [150.52, 156.46] | 151.45 ms (9.69) | 167.95 ms (1.11x) | 0.041 |

### Concurrent Mixed Workloads (60 requests, 16 threads, 12 benign)
| Workload & Mode | Wall Time | Mean Latency | P99 Latency | Peak KDF Arena | Benign Verified |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Homogeneous (19 MiB) Unprotected** | 3,537.4 ms | 215.32 ms | 664.51 ms | 304.0 MiB | 12 / 12 |
| **Homogeneous (19 MiB) Admission Guard** | 1,174.7 ms | 175.41 ms | 394.06 ms | 76.0 MiB | 12 / 12 |
| **Heterogeneous Multi-KDF Unprotected** | 1,420.8 ms | 172.64 ms | 320.50 ms | 512.0 MiB | 12 / 12 |
| **Heterogeneous Multi-KDF Admission Guard** | 1,061.9 ms | 176.45 ms | 315.89 ms | 83.0 MiB | 12 / 12 |

### Thread-Scaling Contention Sweep (64 requests, $B_{\max}=64\text{ MiB}$, $\gamma_{\text{age}}=25.0\text{ s}^{-1}$)
| Workers | Mode | Wall Time | Throughput | Peak Arena | `CRITICAL` OK | $P_{99}$ Latency | CV |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 8 | Unprotected | 4,235.9 ms | 15.11 rps | 152.0 MiB | 8 / 8 | 1,713.72 ms | 1.04 |
| 8 | FIFO Guard | 3,370.5 ms | 18.99 rps | 57.0 MiB | 3 / 8 | 915.62 ms | 0.89 |
| 8 | Priority Guard | 3,231.2 ms | 19.81 rps | 57.0 MiB | 5 / 8 | 593.60 ms | 0.39 |
| 16 | Unprotected | 3,984.2 ms | 16.06 rps | 304.0 MiB | 8 / 8 | 1,167.92 ms | 0.85 |
| 16 | FIFO Guard | 3,354.4 ms | 19.08 rps | 57.0 MiB | 8 / 8 | 618.54 ms | 0.63 |
| 16 | **Priority Guard** | **2,725.7 ms** | **23.48 rps** | **57.0 MiB** | **8 / 8** | **556.63 ms** | **0.53** |

---

## 🚀 Quick Start
```bash
pytest -v
python3 benchmarks/benchmark_rfc9106_profiles.py
python3 benchmarks/benchmark_baseline_kdfs.py
python3 benchmarks/benchmark_adaptive_priority.py
python3 benchmarks/benchmark_variance_scaling.py
```

## 📄 Documentation & Paper
- Parameter tuning & migration guide: [`docs/rfc9106_tuning_guide.md`](docs/rfc9106_tuning_guide.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md) and [`paper/paper.tex`](paper/paper.tex)

## 👤 Author
**Raman Tondro** (`RMNO21`, `tondroraman83@gmail.com`)
