# Bounding KDF Memory-Exhaustion DoS in RFC 9106 Argon2id Authentication Gateways

**Author**: Raman Tondro (RMNO21) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE Conference / IEEE Transactions on Information Forensics and Security

---

## Abstract
Memory-hard password hashing via Argon2id (RFC 9106) increases offline time-memory trade-off (TMTO) resistance against GPU and ASIC brute-force cracking, yet it introduces an asymmetric online denial-of-service (DoS) vector: each concurrent verification forces the authentication server to allocate tens of megabytes of transient heap state. We present **Argon2id-AuthBench**, an empirical measurement, analytical cost-asymmetry, and concurrency-control framework comparing RFC 9106 Argon2id against PBKDF2-HMAC-SHA256 (RFC 8018) and Scrypt (RFC 7914). On a 16-core Intel Core Ultra 9 285H Linux host running Python 3.14.4 with OpenSSL C cryptographic backends, 20-trial sweeps confirm that OWASP Argon2id (`19 MiB, t=2, p=1`) verifies in 31.37 ms mean latency (95% CI [31.00, 31.73] ms) versus 113.49 ms for 600,000-iteration PBKDF2 while delivering four orders of magnitude higher area-time cost ($0.5845\text{ MiB}\cdot\text{s}$ vs. $0.0001\text{ MiB}\cdot\text{s}$). Pairing a global heap-budget semaphore ($B_{\max}$) with per-client token buckets reduces peak concurrent KDF arena allocation by 75.0% on homogeneous 19 MiB bursts (304.0 MiB to 76.0 MiB) and by 83.8% on heterogeneous multi-KDF bursts (512.0 MiB worst-case to 83.0 MiB), preserving 12/12 legitimate logins. Across a 64-request multi-tenant contention sweep at $B_{\max}=64\text{ MiB}$ ($w=16$ threads), priority-aged admission caps peak arenas at 57.0 MiB, lowers $P_{99}$ tail latency by 52.3% (1,167.92 ms to 556.63 ms), raises throughput to 23.48 req/s, and preserves 8/8 `CRITICAL` authentications.

---

## 1. Introduction
Online authentication gateways sit at an operational fault line between two opposing adversarial pressures. Offline adversaries who obtain leaked credential databases deploy massively parallel GPU clusters, FPGAs, and custom ASICs to test billions of candidate passwords. Online adversaries exploit the server's defensive cryptographic cost by flooding public login endpoints with invalid password attempts to exhaust CPU cycles and transient heap memory.

For nearly two decades, production web services relied on PBKDF2-HMAC-SHA256 (RFC 8018 and NIST SP 800-132), following earlier adaptive CPU-bound designs such as bcrypt. Because HMAC-SHA256 executes within less than 1 KiB of working state, PBKDF2 maps cleanly onto thousands of SIMD arithmetic units with minimal memory-bandwidth penalty. Scrypt (RFC 7914) introduced sequential memory-hardness via a large ROMix lookup table, raising hardware area-time costs. However, single-pass ROMix incurs higher verification latency per megabyte than multi-pass Argon2id, and OpenSSL's `EVP_PBE_scrypt` primitive enforces a 32 MiB default `maxmem` ceiling unless callers override it explicitly. Following the Password Hashing Competition (PHC), RFC 9106 standardized Argon2id, combining data-independent addressing (Argon2i) in the first half-pass against cache-timing side channels with data-dependent addressing (Argon2d) across subsequent blocks to punish TMTO cracking.

Increasing memory-hardness parameters $(m, t, p)$ creates an immediate online availability hazard. At $m = 65536\text{ KiB}$ (64 MiB), 100 concurrent unthrottled verification threads demand 6,400 MiB of active heap arenas. Even at the OWASP minimum interactive profile of 19 MiB ($t=2, p=1$), 16 simultaneous worker threads allocate 304.0 MiB solely for KDF scratchpads and trigger severe L3 cache-bandwidth saturation, causing $P_{99}$ tail latency to exceed 1.1 s.

To close this gap, **Argon2id-AuthBench** makes four contributions:
1. **Formal Cost-Asymmetry & Amplification Model**: Unifies offline TMTO degradation across retained memory fractions $\alpha \in (0, 1]$ with Little's Law online heap amplification ($M_{\text{concurrent}} = \lambda T_d M$).
2. **Bounded-Heap, Priority-Aged Admission Control**: Parses canonical PHC headers prior to KDF allocation, sheds per-client floods via token buckets in microseconds, enforces $\sum m_i \le B_{\max}$, and schedules multi-tenant tiers (`CRITICAL`, `STANDARD`, `BULK`) with per-tenant share caps and linear anti-starvation aging without priority-inversion races.
3. **Empirical Host Calibration & OpenSSL Integration**: Probes Linux `MemAvailable` and OpenSSL C latency across candidate $(m, t, p)$ tuples to maximize area-time cost $M \cdot T_d$, while handling OpenSSL's GIL release and dynamic Scrypt `maxmem` sizing.
4. **Comprehensive Root-Cause Evaluation**: Explains microarchitectural and queuing causes behind observed latency dispersion, cache saturation, and tail-latency suppression across single-thread, mixed-burst, thread-scaling, and aging-sensitivity sweeps.

---

## 2. Background & Formal Threat Model

### 2.1 Dual Adversary Model
We consider a single authentication gateway host serving heterogeneous PHC-encoded credentials under two distinct adversaries:
- **Offline TMTO Adversary ($\mathcal{A}_{\text{off}}$)**: Possesses leaked PHC digests and evaluates candidate passwords on memory-constrained hardware by restricting per-instance memory to $M_{\text{att}} = \alpha M$ for $\alpha \in (0, 1]$ and recomputing missing blocks on demand.
- **Online Heap-Exhaustion Adversary ($\mathcal{A}_{\text{on}}$)**: Controls distributed unprivileged client addresses or noisy-neighbor `BULK` tenant identities and submits concurrent bursts of invalid login attempts targeting memory-heavy PHC digests (e.g., 19 MiB Argon2id or 32 MiB Scrypt) to trigger OOM termination or starve `CRITICAL` interactive logins.

### 2.2 Area-Time Cost & Little's Law Amplification
Let $T_d$ denote single-thread verification latency in seconds and $M$ denote active KDF memory footprint in MiB. The defender's single-invocation area-time cost is:
$$C_{\text{AT}} = M \cdot T_d \quad [\text{MiB}\cdot\text{s}]$$

Under arrival rate $\lambda$ (requests/s) without admission control, expected concurrent KDF heap occupancy follows Little's Law:
$$M_{\text{concurrent}} = \lambda \cdot T_d \cdot M$$

When $\mathcal{A}_{\text{off}}$ restricts per-instance memory to $\alpha M$, the recomputation time multiplier $\tau(\alpha)$ and effective attacker area-time cost $C_{\text{att}}(\alpha) = (\alpha M) \cdot (\tau(\alpha) T_d)$ diverge by KDF structure:
- **PBKDF2-HMAC-SHA256 (RFC 8018)**: Working state fits in $M \approx 0.001\text{ MiB}$, so $\tau(\alpha) = 1.0$ and $C_{\text{att}}(\alpha) \approx 0$.
- **Scrypt (RFC 7914)**: Retaining fraction $\alpha$ of the ROMix vector $V$ yields expected recomputation multiplier $\tau(\alpha) \approx 0.5 + 0.5/\alpha$, keeping $C_{\text{att}}(\alpha)$ constant in asymptotic order.
- **Argon2id (RFC 9106)**: Multi-pass data-dependent indexing ($t \ge 2$) induces super-linear recomputation penalties scaling as $\tau(\alpha) \approx (1/\alpha)^\beta$ ($\beta = 2.0$ for $t \ge 2$, $\beta = 1.5$ for $t = 1$), raising $C_{\text{att}}(\alpha)$ as $\alpha$ decreases.

---

## 3. Related Work Comparison

| System / Primitive | Domain | Memory Footprint | TMTO / DoS Defense | Side-Channel Posture | Online Heap Bounding |
| :--- | :--- | :--- | :--- | :--- | :--- |
| PBKDF2-HMAC-SHA256 | KDF (RFC 8018) | $<1$ KiB | CPU-bound only | Constant-time | N/A (negligible RAM) |
| bcrypt | KDF (Eksblowfish) | $\approx 4$ KiB | Cache-resident CPU | Key-dependent S-box | N/A (negligible RAM) |
| Scrypt | KDF (RFC 7914) | $128Nr$ bytes | Sequential ROMix | Data-dependent $V$ lookup | Unbounded in std pools |
| Balloon Hashing | MHF (ASIACRYPT'16) | Tunable ($n$ blocks) | Provable sequential CMC | Data-independent access | Unbounded in std pools |
| Catena / Lyra2 / yescrypt | MHF (PHC) | Tunable matrix / ROM | Bit-reversal / sponge / ROM | Indep. (Catena) / Mixed | Unbounded in std pools |
| Argon2id | KDF (RFC 9106) | $m$ KiB | Hybrid ($2i$ then $2d$) | Balanced (first half-pass $2i$) | Unbounded in std pools |
| Client Puzzles / SEDA / SBAC | Network / Overload | Low / stage queues | Shifts CPU / load shedding | N/A | Queue/CPU, not KDF KiB |
| **Argon2id-AuthBench** | **KDF + Admission** | **Strict $\sum m_i \le B_{\max}$** | **Token bucket + heap cap** | **PHC $2i/2d$ + const-time** | **Yes (per-tier aged KiB)** |

---

## 4. System & Protocol Design

### 4.1 Heterogeneous PHC Parsing & OpenSSL C Dispatch
Before any KDF arena is allocated, the heterogeneous verifier inspects canonical PHC prefixes (`$argon2id$v=19$m=...,t=...,p=...`, `$scrypt$ln=...,r=...,p=...`, and `$pbkdf2-sha256$i=...`), extracts exact memory requirements $m_i$ in KiB, dynamically sizes `maxmem` above OpenSSL's 32 MiB Scrypt ceiling when needed, and completes all tag comparisons via constant-time `hmac.compare_digest`.

### 4.2 Token-Bucket Pre-Filtering & Global Heap Invariant
Each client key $c$ refills at rate $r$ tokens/s up to burst capacity $b$. Excess burst requests receive `RATE_LIMITED` in microseconds at zero KDF heap cost. Across all admitted requests $\mathcal{A}(t)$, the admission controller enforces:
$$\sum_{i \in \mathcal{A}(t)} m_i \le B_{\max}$$

### 4.3 Multi-Tenant Priority Queuing with Aging
The multi-tenant priority scheduler partitions traffic into `CRITICAL` ($\tau = 0$), `STANDARD` ($\tau = 1$), and `BULK` ($\tau = 2$) tiers, enforcing a per-tenant share cap $\sigma \in [0.1, 1.0]$ so no single tenant exceeds $\max(m_{\text{req}}, \lfloor \sigma B_{\max} \rfloor)$ KiB. Queued waiters are ordered in a min-heap by:
$$S(r, t) = 100 \cdot \tau_r - \gamma_{\text{age}} \cdot (t - t_{\text{enqueue}})$$
When an active worker finishes, it decrements active memory, re-scores non-cancelled waiters under the mutex, reserves memory directly for the highest-priority eligible waiter, and signals that waiter's private event.

### 4.4 Adaptive Parameter Calibration
The adaptive calibrator reads Linux `/proc/meminfo` (`MemAvailable`) and benchmarks candidate $(m, t, p)$ tuples directly against the host OpenSSL C backend, selecting the profile that maximizes $M \cdot T_d$ within the target SLA latency and deriving $B_{\max} = \max(8192\text{ KiB}, \lfloor f_{\text{ram}} \cdot \text{MemAvailable} \rfloor, 2 m_{\text{best}})$.

---

## 5. Security Analysis & Automated Verification

### 5.1 Analytical Security Theorems
1. **Theorem 1 (Strict Heap-Ceiling Invariant)**: Because every increment $A \leftarrow A + m$ occurs under mutex $\mu$ only when $A + m \le B_{\max}$ and every admitted execution releases $m$ inside a `finally`-guarded block, $\sum_{i \in \mathcal{A}(t)} m_i \le B_{\max}$ holds across all thread interleavings.
2. **Theorem 2 (Bounded Starvation Crossover Time)**: For any $\gamma_{\text{age}} > 0$, a queued request of tier $\tau_r > \tau_q$ surpasses a fresh arrival of tier $\tau_q$ after waiting at most $T_{\text{cross}} = \frac{100(\tau_r - \tau_q)}{\gamma_{\text{age}}}$ seconds (e.g., 4.0 s for `STANDARD` vs. `CRITICAL` at $\gamma_{\text{age}} = 25.0\text{ s}^{-1}$).
3. **Theorem 3 (Priority-Inversion Race Freedom)**: Reserving $A \leftarrow A + m_{\text{top}}$ inside the releasing worker's critical section prior to signaling eliminates slot-stealing races against newly arriving `BULK` threads.

### 5.2 Automated Property & Unit Verification
All 14 automated `pytest` checks pass against the OpenSSL C backend, covering RFC parameter bounds, PHC round-trip verification including 64 MiB Scrypt `maxmem` overrides, TMTO monotonicity ordering, strict heap-ceiling enforcement under 16-thread bursts, `CRITICAL` isolation under `BULK` floods, and SLA-bounded adaptive calibration.

---

## 6. Implementation & Experimental Setup
All benchmarks executed on Linux kernel `7.0.0-43-generic` (`x86_64`) powered by a 16-core Intel Core Ultra 9 285H processor (1 thread/core, 21,372.6 MiB `MemAvailable`), Python 3.14.4, and `cryptography` 46.0.5 linked against OpenSSL C primitives (`EVP_KDF` and `EVP_PBE_scrypt`). Both OpenSSL C backends release Python's GIL during derivation, enabling genuine multi-core parallel execution up to L3 cache bandwidth limits. Under `glibc` `ptmalloc2`, KDF arenas $\ge 128\text{ KiB}$ allocate via `mmap` and unmap promptly via `munmap` upon completion. Timing used monotonic `time.perf_counter()`.

---

## 7. Empirical Evaluation & Root-Cause Analysis

### 7.1 Single-Thread Latency Distributions (20 Trials)
| Profile | Mem (MiB) | Mean (ms) | 95% CI (ms) | Median (ms) | IQR (ms) | $P_{95}$ (ms) | $P_{99}$ (ms) | CV | $P_{99}/P_{50}$ |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `pbkdf2_sha256_210k` | 0.001 | 40.00 | [39.41, 40.59] | 39.73 | 0.09 | 40.11 | 44.30 | 0.031 | 1.12x |
| `pbkdf2_sha256_600k` | 0.001 | 113.49 | [113.39, 113.58] | 113.45 | 0.26 | 113.72 | 114.02 | 0.002 | 1.01x |
| `scrypt_16mib_n16384` | 16.001 | 47.92 | [47.16, 48.69] | 47.45 | 0.61 | 50.03 | 53.23 | 0.034 | 1.12x |
| `scrypt_32mib_n32768` | 32.001 | 116.80 | [116.53, 117.07] | 116.71 | 0.63 | 117.65 | 118.30 | 0.005 | 1.01x |
| `scrypt_64mib_n65536` | 64.001 | 239.97 | [239.74, 240.20] | 239.98 | 0.80 | 240.80 | 240.90 | 0.002 | 1.00x |
| `argon2id_16mib_t2_p1` | 16.000 | 25.53 | [25.42, 25.63] | 25.50 | 0.26 | 25.90 | 26.03 | 0.009 | 1.02x |
| `argon2id_19mib_t2_p1` | 19.000 | 31.37 | [31.00, 31.73] | 31.12 | 0.51 | 32.58 | 33.42 | 0.025 | 1.07x |
| `argon2id_32mib_t2_p2` | 32.000 | 84.73 | [83.79, 85.66] | 84.35 | 2.19 | 87.74 | 88.44 | 0.024 | 1.05x |
| `argon2id_64mib_t3_p4` | 64.000 | 153.49 | [150.52, 156.46] | 151.45 | 9.69 | 165.81 | 167.95 | 0.041 | 1.11x |

Two architectural root causes explain these results. First, `argon2id_19mib_t2_p1` is 3.62x faster than `pbkdf2_sha256_600k` (31.37 ms vs. 113.49 ms) because PBKDF2-600k executes 1.2 million serial SHA-256 compressions, whereas Argon2id-19M completes two passes of wide BLAKE2b block fills. Second, multi-lane Argon2id (`p=4` at 64 MiB) displays wider spread (IQR 9.69 ms, CV 0.041) than single-lane Scrypt at 64 MiB (IQR 0.80 ms, CV 0.002) because four internal OpenSSL threads contend on shared cache lines and quarter-pass slice barriers.

### 7.2 Comparative Area-Time Cost & TMTO Scaling
In 8-run comparative sweeps, `pbkdf2_sha256_600k` (113.12 ms, 8.84 req/s) achieved $0.0001\text{ MiB}\cdot\text{s}$ area-time cost versus $0.5845\text{ MiB}\cdot\text{s}$ for `owasp_19mib_t2_p1` (30.76 ms, 32.51 req/s) and $10.8267\text{ MiB}\cdot\text{s}$ for `rfc9106_second_64mib_t3_p4` (169.17 ms). At $\alpha = 0.125$, `scrypt_64mib_n65536` drops from $15.694$ to $8.828\text{ MiB}\cdot\text{s}$ ($4.5\times$ time penalty), while `rfc9106_second_64mib_t3_p4` escalates to $86.614\text{ MiB}\cdot\text{s}$ ($64.0\times$ time penalty).

### 7.3 Homogeneous & Heterogeneous 16-Thread Flood Mitigation (60 Requests)
| Workload / Mode | Wall (ms) | Mean (ms) | $P_{99}$ (ms) | Peak Arena | Benign Verified |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Homog. (19 MiB) Unprotected | 3,537.4 | 215.32 | 664.51 | 304.0 MiB | 12/12 |
| Homog. (19 MiB) Guard (78.1 MiB) | 1,174.7 | 175.41 | 394.06 | 76.0 MiB | 12/12 |
| Heterog. Unprotected | 1,420.8 | 172.64 | 320.50 | 512.0 MiB | 12/12 |
| Heterog. Guard (96.0 MiB) | 1,061.9 | 176.45 | 315.89 | 83.0 MiB | 12/12 |

On homogeneous bursts ($B_{\max}=80000\text{ KiB}$), the guard cut wall time by 3.01x, $P_{99}$ by 40.7%, and peak arena by 75.0% (39 rate-limited, 1 shed). On heterogeneous bursts ($B_{\max}=98304\text{ KiB}$), peak arena dropped by 83.8% (39 rate-limited, 5 shed).

### 7.4 Thread-Scaling Contention Sweep ($w \in \{2, 4, 8, 16\}$)
| Workers ($w$) | Mode | Wall (ms) | RPS | Peak (MiB) | Admitted | `CRITICAL` OK | Med / $P_{99}$ (ms) | CV |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 2 | Unprotected | 3,849.1 | 16.63 | 38.0 | 64/64 | 8/8 | 120.45 / 189.23 | 0.36 |
| 2 | FIFO Guard | 4,005.8 | 15.98 | 38.0 | 64/64 | 8/8 | 126.67 / 188.74 | 0.33 |
| 2 | Priority Guard | 2,981.6 | 21.46 | 38.0 | 64/64 | 8/8 | 84.73 / 194.19 | 0.35 |
| 4 | Unprotected | 3,699.3 | 17.30 | 76.0 | 64/64 | 8/8 | 173.55 / 597.55 | 0.63 |
| 4 | FIFO Guard | 3,453.8 | 18.53 | 57.0 | 60/64 | 7/8 | 142.38 / 575.35 | 0.65 |
| 4 | Priority Guard | 4,130.0 | 15.50 | 57.0 | 64/64 | 8/8 | 243.35 / 384.33 | 0.30 |
| 8 | Unprotected | 4,235.9 | 15.11 | 152.0 | 64/64 | 8/8 | 257.23 / 1,713.72 | 1.04 |
| 8 | FIFO Guard | 3,370.5 | 18.99 | 57.0 | 54/64 | 3/8 | 156.61 / 915.62 | 0.89 |
| 8 | Priority Guard | 3,231.2 | 19.81 | 57.0 | 49/64 | 5/8 | 339.65 / 593.60 | 0.39 |
| 16 | Unprotected | 3,984.2 | 16.06 | 304.0 | 64/64 | 8/8 | 204.26 / 1,167.92 | 0.85 |
| 16 | FIFO Guard | 3,354.4 | 19.08 | 57.0 | 56/64 | 8/8 | 184.35 / 618.54 | 0.63 |
| 16 | Priority Guard | 2,725.7 | 23.48 | 57.0 | 44/64 | 8/8 | 273.37 / 556.63 | 0.53 |

Unprotected throughput saturates at 15.11 to 17.30 req/s as concurrent working sets exceed shared L3 cache, spiking $P_{99}$ to 1,713.72 ms (`CV = 1.04` at $w=8$). Capping active arenas to 3 slots (57.0 MiB) keeps working sets cache-friendly; at $w=16$, Priority Guard hits 23.48 req/s, cuts wall time by 31.6% (2,725.7 ms), halves $P_{99}$ to 556.63 ms (-52.3%), and verifies 8/8 `CRITICAL` requests.

### 7.5 Adaptive Calibration & Aging-Rate Sensitivity
On the 21,372.6 MiB `MemAvailable` host, the calibrator selected `(19 MiB, t=2, p=1)` (45.87 ms, $0.8715\text{ MiB}\cdot\text{s}$) for SLA $\le 45\text{ ms}$, `(32 MiB, t=2, p=1)` (80.89 ms, $2.5884\text{ MiB}\cdot\text{s}$) for $\le 100\text{ ms}$, and `(64 MiB, t=2, p=1)` (174.05 ms, $11.1391\text{ MiB}\cdot\text{s}$) for $\le 180\text{ ms}$.

| Aging Rate ($\gamma_{\text{age}}$) | Wall (ms) | `CRITICAL` OK | `CRIT` Med / $P_{99}$ (ms) | `STANDARD` OK | `STD` Med / $P_{99}$ (ms) | `BULK` Adm / Shed |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| $0.0\text{ s}^{-1}$ (Strict) | 2,570.7 | 5/8 | 360.2 / 721.3 | 12/16 | 346.6 / 528.0 | 26 / 14 |
| $10.0\text{ s}^{-1}$ | 3,191.6 | 8/8 | 228.0 / 291.8 | 11/16 | 416.6 / 584.2 | 27 / 13 |
| $25.0\text{ s}^{-1}$ | 3,102.9 | 8/8 | 267.7 / 630.4 | 13/16 | 340.0 / 630.7 | 31 / 9 |
| $50.0\text{ s}^{-1}$ | 2,605.8 | 7/8 | 321.9 / 532.0 | 11/16 | 343.0 / 680.4 | 27 / 13 |

Moderate aging ($\gamma_{\text{age}} \in [10, 25]\text{ s}^{-1}$) guarantees 8/8 `CRITICAL` verification while draining aged `STANDARD` requests.

---

## 8. Discussion, Deployment & Threats to Validity
For production gateways, we recommend single-lane interactive profiles ($p=1$), sizing $B_{\max}$ to keep active KDF arenas within L3-friendly bounds, and configuring $\gamma_{\text{age}} \in [10, 25]\text{ s}^{-1}$ with $\sigma \in [0.65, 0.75]$. In containerized Kubernetes pods, setting $B_{\max} = \lfloor 0.6 \cdot (M_{\text{pod}} - M_{\text{base}}) \rfloor$ prevents cgroup OOM kills, while pairing per-node admission with upstream L7 edge rate limiting preserves isolation across clusters. For a 100 req/s OWASP Argon2id-19M gateway ($M_{\text{concurrent}} \approx 59.6\text{ MiB}$), a 78.1 MiB ceiling absorbs steady-state logins while shedding 10x flood spikes in microseconds. Key limitations include logical arena accounting versus OS `glibc` RSS retention and idealized analytical TMTO multipliers.

---

## 9. Conclusion
RFC 9106 Argon2id delivers decisive offline TMTO resistance and faster single-thread execution than 600k PBKDF2 and 32 MiB Scrypt, yet unthrottled bursts drive transient heap demand past 300 MiB and spike $P_{99}$ latency above 1.1 s. Pairing empirical OpenSSL SLA calibration with bounded-heap, priority-aged admission control caps peak arenas deterministically, suppresses tail-latency variance, and preserves critical login availability under active contention.
