# Bounding KDF Memory-Exhaustion DoS in RFC 9106 Argon2id Authentication Gateways

**Author**: RMNO21 (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE Transactions on Information Forensics and Security / ACM CCS Workshop  

---

## Abstract
Modern password authentication services rely on memory-hard key derivation functions, principally Argon2id (RFC 9106), to deter parallelized GPU and ASIC brute-force attacks. While raising memory parameter $m$ and iteration count $t$ strengthens cryptographic resistance against time-memory trade-off (TMTO) strategies, it introduces an asymmetric denial-of-service (DoS) risk: each unauthenticated login attempt forces the server to allocate tens of megabytes of transient heap memory. In this work, we analyze the empirical cost-asymmetry curve of RFC 9106 Argon2id profiles and present **Argon2id-AuthBench**, a dual analytical and defensive benchmarking framework. Our defensive `MemoryBudgetAdmissionController` enforces a global concurrent heap ceiling (`max_memory_budget_kib`) combined with per-client token-bucket isolation prior to KDF arena allocation. Empirical benchmarks in Python 3.14 backed by OpenSSL Argon2id C primitives show that moving from 16 MiB ($t=2, p=1$) to 64 MiB ($t=3, p=4$) raises area-time cost $M \cdot T$ by 24.5x (0.422 to 10.364 MiB·s). Under a 60-request, 16-thread mixed burst workload at 19 MiB/request, the admission guard reduces peak concurrent KDF arena allocation by 75.0% (304.0 MiB down to 76.0 MiB) and lowers P99 tail latency from 664.51 ms to 394.06 ms while preserving 100% (12/12) legitimate authentications.

---

## 1. Introduction
Password-authenticated network endpoints must balance two competing requirements: offline resistance against specialized hardware and online availability under bursty traffic. Argon2id (RFC 9106) merges data-independent memory addressing (Argon2i) during initial passes to prevent cache-timing side channels with data-dependent indexing (Argon2d) to maximize memory-bandwidth pressure.

However, memory-hardness creates an operational vulnerability when verification endpoints execute KDF derivations inside unbounded worker pools. At $m = 65536\text{ KiB}$ (64 MiB), just 100 simultaneous login requests require $6,400\text{ MiB}$ of active heap memory, triggering swap thrashing or kernel OOM kills long before CPU cores saturate.

---

## 2. Analytical Cost-Asymmetry & Admission Model

### 2.1 Memory-Hardness Area-Time Cost
For an Argon2id profile $(m, t, p)$ with measured single-thread derivation time $T_d$ (in seconds) and memory footprint $M = m / 1024$ (in MiB), the defender's area-time cost is $C_{\text{AT}} = M \cdot T_d$. Under concurrent arrivals of rate $\lambda$, unthrottled memory demand follows Little's Law:
$$M_{\text{concurrent}} = \lambda \cdot T_d \cdot M$$

### 2.2 Memory-Budget Admission Control
To eliminate unbounded heap growth, `MemoryBudgetAdmissionController` enforces the invariant:
$$\sum_{i \in \mathcal{A}(t)} m_i \le B_{\max}$$
where $\mathcal{A}(t)$ denotes active Argon2id derivations at instant $t$ and $B_{\max}$ is the configured memory budget in KiB. Requests first pass a per-client token bucket $(b, r)$; excess flood requests are rejected in microseconds without allocating KDF memory.

---

## 3. Empirical Evaluation
Benchmarks ran on Linux under Python 3.14.4 using the OpenSSL/cryptography Argon2id C backend (`time.perf_counter()`).

### 3.1 Single-Thread Profile Sweep (12 runs per profile)
| Profile | $m$ (MiB) | $t$ | $p$ | Mean (ms) | Stdev (ms) | P99 (ms) | $M \cdot T$ (MiB·s) | 100-Req RAM |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `iot_gateway_16mib_t2_p1` | 16.0 | 2 | 1 | 26.35 | 5.08 | 41.84 | 0.422 | 1,600 MiB |
| `owasp_19mib_t2_p1` | 19.0 | 2 | 1 | 31.51 | 1.01 | 34.02 | 0.599 | 1,900 MiB |
| `custom_32mib_t2_p2` | 32.0 | 2 | 2 | 97.57 | 2.88 | 102.53 | 3.122 | 3,200 MiB |
| `rfc9106_second_64mib_t3_p4` | 64.0 | 3 | 4 | 161.94 | 4.33 | 168.75 | 10.364 | 6,400 MiB |
| `high_sec_128mib_t3_p4` | 128.0 | 3 | 4 | 302.80 | 10.01 | 332.47 | 38.758 | 12,800 MiB |

### 3.2 Concurrent Mixed Workload (60 requests, 16 worker threads)
Using the OWASP interactive profile (`m=19456 KiB`, `t=2`, `p=1`) across 12 benign requests interleaved with 48 burst-flood requests:
- **Unprotected 16-Thread Pool**: 3,537.4 ms total wall time, 215.32 ms mean latency, 664.51 ms P99 latency, and 304.0 MiB peak concurrent KDF arena allocation.
- **MemoryBudgetAdmissionController ($B_{\max}=80000\text{ KiB}$)**: 1,174.7 ms total wall time (3.01x faster completion), 175.41 ms mean latency, 394.06 ms P99 latency (-40.7%), 76.0 MiB peak arena (-75.0%), 39 flood requests rate-limited, 1 shed on budget timeout, and 12/12 benign authentications verified.

---

## 4. Conclusion
By coupling RFC 9106 Argon2id parameter calibration with deterministic heap-budget admission control, authentication gateways achieve strong offline TMTO resistance without exposing online workers to memory-exhaustion denial of service.
