# Bounding KDF Memory-Exhaustion DoS in RFC 9106 Argon2id Authentication Gateways

**Author**: RMNO21 (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE Transactions on Information Forensics and Security / ACM CCS Workshop  

---

## Abstract
Modern password authentication services rely on memory-hard key derivation functions, principally Argon2id (RFC 9106), to deter parallelized GPU and ASIC brute-force attacks. While raising memory parameter $m$ and iteration count $t$ strengthens cryptographic resistance against time-memory trade-off (TMTO) strategies, it introduces an asymmetric denial-of-service (DoS) risk: each unauthenticated login attempt forces the server to allocate tens of megabytes of transient heap memory. In this work, we analyze the empirical cost-asymmetry curve of RFC 9106 Argon2id profiles against PBKDF2-HMAC-SHA256 (RFC 8018) and Scrypt (RFC 7914), and present **Argon2id-AuthBench**, a dual analytical and defensive benchmarking framework. Our defensive `MemoryBudgetAdmissionController` enforces a global concurrent heap ceiling (`max_memory_budget_kib`) combined with per-client token-bucket isolation prior to KDF arena allocation across heterogeneous PHC formats. Empirical benchmarks in Python 3.14 backed by OpenSSL C primitives show that OWASP Argon2id (`19 MiB, t=2, p=1`) verifies in 30.76 ms compared to 113.12 ms for 600,000-iteration PBKDF2-HMAC-SHA256 while delivering $0.5845\text{ MiB}\cdot\text{s}$ area-time cost versus $0.0001\text{ MiB}\cdot\text{s}$. Under a 60-request, 16-thread homogeneous 19 MiB burst workload, the admission guard reduces peak concurrent KDF arena allocation by 75.0% (304.0 MiB down to 76.0 MiB) and lowers P99 tail latency from 664.51 ms to 394.06 ms. Under a 60-request heterogeneous workload mixing Argon2id, 32 MiB Scrypt, and PBKDF2-HMAC-SHA256, it bounds peak arena usage to 83.0 MiB (-83.8% vs. 512.0 MiB worst-case) while preserving 100% (12/12) legitimate authentications.

---

## 1. Introduction
Password-authenticated network endpoints must balance two competing requirements: offline resistance against specialized hardware and online availability under bursty traffic. Legacy deployments relied on PBKDF2-HMAC-SHA256 (RFC 8018), which executes iterated HMAC calls inside less than 1 KiB of stack memory and maps directly onto parallel GPU and ASIC pipelines. Scrypt (RFC 7914) introduced sequential ROMix memory-hardness, yet single-pass ROMix incurs higher verification latency per megabyte than multi-pass Argon2id and remains constrained by OpenSSL's default 32 MiB `maxmem` limit unless explicitly overridden. Argon2id (RFC 9106) merges data-independent memory addressing (Argon2i) during initial passes to prevent cache-timing side channels with data-dependent indexing (Argon2d) to maximize memory-bandwidth pressure.

However, memory-hardness creates an operational vulnerability when verification endpoints execute KDF derivations inside unbounded worker pools. At $m = 65536\text{ KiB}$ (64 MiB), just 100 simultaneous login requests require $6,400\text{ MiB}$ of active heap memory, triggering swap thrashing or kernel OOM kills long before CPU cores saturate.

---

## 2. Analytical Cost-Asymmetry & Admission Model

### 2.1 Memory-Hardness Area-Time Cost & TMTO Scaling
For a KDF profile with measured single-thread derivation time $T_d$ (in seconds) and active memory footprint $M$ (in MiB), the defender's area-time cost is $C_{\text{AT}} = M \cdot T_d$. Under concurrent arrivals of rate $\lambda$, unthrottled memory demand follows Little's Law:
$$M_{\text{concurrent}} = \lambda \cdot T_d \cdot M$$

When a memory-constrained adversary reduces per-instance SRAM/HBM allocation to fraction $\alpha \in (0, 1]$ of $M$, the effective area-time cost diverges by algorithm:
- **PBKDF2-HMAC-SHA256**: Because $M \approx 0.001\text{ MiB}$, restricting memory imposes a $1.0\times$ time multiplier and near-zero area-time resistance.
- **Scrypt (RFC 7914)**: Storing a fraction $\alpha$ of the ROMix table $V$ requires $\approx 0.5 + 0.5/\alpha$ recomputations per lookup, keeping $M_{\text{att}} \cdot T_{\text{att}}$ roughly constant in order.
- **Argon2id (RFC 9106)**: Multi-pass data-dependent indexing ($t \ge 2$) induces super-linear recomputation penalties scaling as $(1/\alpha)^2$, amplifying attacker area-time cost as $\alpha$ shrinks.

### 2.2 Heterogeneous Memory-Budget Admission Control
To eliminate unbounded heap growth during both steady state and legacy KDF migrations, `MemoryBudgetAdmissionController` inspects PHC prefixes (`$argon2id$`, `$scrypt$`, `$pbkdf2-sha256$`) via `MultiKdfVerifier` and enforces:
$$\sum_{i \in \mathcal{A}(t)} m_i \le B_{\max}$$
where $\mathcal{A}(t)$ denotes active KDF derivations at instant $t$ and $B_{\max}$ is the configured memory budget in KiB. Requests first pass a per-client token bucket $(b, r)$; excess flood requests are rejected in microseconds without allocating KDF memory.

---

## 3. Empirical Evaluation
Benchmarks ran on Linux under Python 3.14.4 using OpenSSL C backends (`cryptography` 46.0.5 and `hashlib.scrypt` with explicit `maxmem` sizing) timed via `time.perf_counter()`.

### 3.1 Single-Thread Argon2id Profile Sweep (12 runs per profile)
| Profile | $m$ (MiB) | $t$ | $p$ | Mean (ms) | Stdev (ms) | P99 (ms) | $M \cdot T$ (MiB·s) | 100-Req RAM |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `iot_gateway_16mib_t2_p1` | 16.0 | 2 | 1 | 26.35 | 5.08 | 41.84 | 0.422 | 1,600 MiB |
| `owasp_19mib_t2_p1` | 19.0 | 2 | 1 | 31.51 | 1.01 | 34.02 | 0.599 | 1,900 MiB |
| `custom_32mib_t2_p2` | 32.0 | 2 | 2 | 97.57 | 2.88 | 102.53 | 3.122 | 3,200 MiB |
| `rfc9106_second_64mib_t3_p4` | 64.0 | 3 | 4 | 161.94 | 4.33 | 168.75 | 10.364 | 6,400 MiB |
| `high_sec_128mib_t3_p4` | 128.0 | 3 | 4 | 302.80 | 10.01 | 332.47 | 38.758 | 12,800 MiB |

### 3.2 Comparative PBKDF2-HMAC-SHA256, Scrypt & Argon2id Sweep (8 runs per profile)
| Algorithm / Profile | Memory (MiB) | Mean (ms) | Stdev (ms) | P99 (ms) | Throughput (req/s) | $M \cdot T$ (MiB·s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `pbkdf2_sha256_210k` | 0.001 | 42.07 | 3.79 | 48.93 | 23.77 | 0.0000 |
| `pbkdf2_sha256_600k` | 0.001 | 113.12 | 0.19 | 113.41 | 8.84 | 0.0001 |
| `scrypt_16mib_n16384_r8_p1` | 16.001 | 50.72 | 3.23 | 58.12 | 19.71 | 0.8116 |
| `scrypt_32mib_n32768_r8_p1` | 32.001 | 119.27 | 1.33 | 121.16 | 8.38 | 3.8169 |
| `scrypt_64mib_n65536_r8_p1` | 64.001 | 245.21 | 1.11 | 246.35 | 4.08 | 15.6939 |
| `iot_gateway_16mib_t2_p1` | 16.000 | 25.96 | 0.69 | 27.30 | 38.52 | 0.4154 |
| `owasp_19mib_t2_p1` | 19.000 | 30.76 | 0.84 | 32.81 | 32.51 | 0.5845 |
| `custom_32mib_t2_p2` | 32.000 | 86.37 | 5.47 | 96.32 | 11.58 | 2.7640 |
| `rfc9106_second_64mib_t3_p4` | 64.000 | 169.17 | 5.63 | 177.00 | 5.91 | 10.8267 |

At 600,000 iterations, PBKDF2-HMAC-SHA256 imposes 113.12 ms of server CPU latency (3.68x slower than OWASP Argon2id at 30.76 ms) while providing virtually zero memory-hardness. Under an 8x attacker memory reduction ($\alpha = 0.125$), analytical TMTO modeling shows `scrypt_64mib_n65536_r8_p1` drops from 15.694 to 8.828 MiB·s ($4.5\times$ time penalty), whereas `rfc9106_second_64mib_t3_p4` increases to 86.614 MiB·s ($64.0\times$ time penalty).

### 3.3 Concurrent Homogeneous & Heterogeneous Burst Workloads (60 requests, 16 threads)
1. **Homogeneous 19 MiB Argon2id Workload** (12 benign + 48 burst flood):
   - **Unprotected 16-Thread Pool**: 3,537.4 ms total wall time, 215.32 ms mean latency, 664.51 ms P99 latency, and 304.0 MiB peak concurrent KDF arena allocation.
   - **MemoryBudgetAdmissionController ($B_{\max}=80000\text{ KiB}$)**: 1,174.7 ms total wall time (3.01x faster completion), 175.41 ms mean latency, 394.06 ms P99 latency (-40.7%), 76.0 MiB peak arena (-75.0%), 39 flood requests rate-limited, 1 shed on budget timeout, and 12/12 benign authentications verified.
2. **Heterogeneous Multi-KDF Workload** (12 benign across Argon2id 19 MiB, Scrypt 32 MiB, and PBKDF2 600k + 48 burst flood targeting Scrypt 32 MiB):
   - **Unprotected 16-Thread Pool**: 1,420.8 ms wall time, 172.64 ms mean latency, 320.50 ms P99 latency, and up to 512.0 MiB worst-case concurrent arena footprint.
   - **MemoryBudgetAdmissionController ($B_{\max}=98304\text{ KiB}$)**: 1,061.9 ms wall time (-25.3%), 176.45 ms mean latency, 315.89 ms P99 latency, 83.0 MiB peak arena (-83.8%), 39 rate-limited, 5 shed on memory budget timeout, and 12/12 benign authentications verified.

### 3.4 Adaptive Calibration & Multi-Tenant Priority Queuing (72 requests, 16 threads)
`AdaptiveArgon2Calibrator` probes candidate `(m, t, p)` profiles directly against the host OpenSSL C backend and selects the highest $M \cdot T$ configuration within the latency SLA. On a host with 21,372.6 MiB `MemAvailable`, an SLA of $\le 45.0\text{ ms}$ selects `19 MiB, t=2, p=1` (45.87 ms median, $0.8715\text{ MiB}\cdot\text{s}$), $\le 100.0\text{ ms}$ selects `32 MiB, t=2, p=1` (80.89 ms median, $2.5884\text{ MiB}\cdot\text{s}$), and $\le 180.0\text{ ms}$ selects `64 MiB, t=2, p=1` (174.05 ms median, $11.1391\text{ MiB}\cdot\text{s}$).

Under a 72-request multi-tenant contention workload (8 `CRITICAL`, 16 `STANDARD`, 48 `BULK` flooders) capped at $B_{\max}=65536\text{ KiB}$ (57.0 MiB peak arena):
- **FIFO MemoryBudgetAdmissionController**: 3,380.2 ms wall time; `BULK` traffic consumed 39 admissions while `CRITICAL` dropped to 6/8 (75%) verified with 200.11 ms mean and 360.17 ms P99 latency.
- **MultiTenantPriorityController** (per-tenant share 65%, aging $25.0\text{ s}^{-1}$): 2,614.0 ms wall time (-22.7%); `CRITICAL` achieved **8/8 (100%)** verified with zero shed requests, 161.50 ms mean latency (-19.3%), 323.30 ms P99 latency, and 53.54 ms mean queue wait, while `BULK` was contained to 30 admitted and 18 shed requests.

---

## 4. Conclusion
By coupling empirical RFC 9106 Argon2id calibration and comparative RFC 7914 / RFC 8018 baseline profiling with deterministic heap-budget and priority-aware multi-tenant admission control, authentication gateways achieve strong offline TMTO resistance without exposing online workers or critical tenants to memory-exhaustion denial of service.
