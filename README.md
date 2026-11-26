# 🔐 Argon2id-AuthBench: RFC 9106 Memory-Hard KDF Tuning & Concurrent DoS-Resilient Admission Control

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Academic: Paper Ready](https://img.shields.io/badge/Paper-IEEE_Format-orange.svg)](paper/paper.md)
[![Build Status](https://img.shields.io/badge/Tests-4_Passing-success.svg)](tests/)

**Argon2id-AuthBench** models and mitigates the central operational tension of modern password hashing: increasing memory-hardness parameters $(m, t, p)$ per **RFC 9106** raises attacker Time-Memory Trade-Off (TMTO) cost, while simultaneously amplifying server-side heap exhaustion and tail-latency degradation under concurrent authentication bursts.

---

## 🏗️ Dual Analytical / Defensive Architecture

- **Analytical Asymmetry & Burst Engine (`red_engine/`)**:
  - `AsymmetryAnalyzer`: Computes area-time cost ($M \cdot T$), TMTO penalty factors, and worst-case concurrent RAM footprints per 100 unthrottled verification requests.
  - `AuthFloodSimulator`: Generates reproducible mixed workloads combining legitimate client authentications with bursty invalid-credential request streams.
- **Defensive KDF & Admission Engine (`blue_engine/`)**:
  - `Argon2idKdfEngine`: OpenSSL/cryptography-backed RFC 9106 Argon2id derivation, PHC string parsing (`$argon2id$v=19$...`), and constant-time digest verification (`hmac.compare_digest`).
  - `MemoryBudgetAdmissionController`: Thread-safe heap budget semaphore (`max_memory_budget_kib`) paired with a per-client token-bucket rate limiter that sheds flood traffic before KDF arena allocation.

---

## 📊 Empirical Results (Python 3.14.4 / OpenSSL C Backend)

### Single-Thread RFC 9106 Profile Sweep (12 iterations each)
| Profile | Memory ($m$) | Time ($t$) | Lanes ($p$) | Mean Latency | P99 Latency | Area-Time ($M \cdot T$) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `iot_gateway_16mib_t2_p1` | 16.0 MiB | 2 | 1 | 26.35 ms (±5.08) | 41.84 ms | 0.422 MiB·s |
| `owasp_19mib_t2_p1` | 19.0 MiB | 2 | 1 | 31.51 ms (±1.01) | 34.02 ms | 0.599 MiB·s |
| `custom_32mib_t2_p2` | 32.0 MiB | 2 | 2 | 97.57 ms (±2.88) | 102.53 ms | 3.122 MiB·s |
| `rfc9106_second_64mib_t3_p4` | 64.0 MiB | 3 | 4 | 161.94 ms (±4.33) | 168.75 ms | 10.364 MiB·s |
| `high_sec_128mib_t3_p4` | 128.0 MiB | 3 | 4 | 302.80 ms (±10.01) | 332.47 ms | 38.758 MiB·s |

### Concurrent Mixed Workload (60 requests, 16 threads, 19 MiB/req)
| Mode | Wall Time | Mean Latency | P99 Latency | Peak KDF Arena | Benign Verified |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Unprotected Thread Pool** | 3,537.4 ms | 215.32 ms | 664.51 ms | 304.0 MiB | 12 / 12 |
| **MemoryBudgetAdmissionController** | 1,174.7 ms | 175.41 ms | 394.06 ms | 76.0 MiB | 12 / 12 |

---

## 🚀 Quick Start
```bash
pytest -v
python3 benchmarks/benchmark_rfc9106_profiles.py
```

## 📄 Documentation & Paper
- Parameter tuning guide: [`docs/rfc9106_tuning_guide.md`](docs/rfc9106_tuning_guide.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md) and [`paper/paper.tex`](paper/paper.tex)

## 👤 Author
**RMNO21** (`tondroraman83@gmail.com`)
