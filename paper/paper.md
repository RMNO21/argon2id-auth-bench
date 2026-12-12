# Bounding KDF Memory-Exhaustion DoS in RFC 9106 Argon2id Authentication Gateways

**Author**: Raman Tondro (RMNO21) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE Transactions on Information Forensics and Security / ACM CCS Workshop  

---

## Abstract
Memory-hard password hashing protects stored credentials against parallelized GPU and ASIC brute-force attacks. Argon2id (RFC 9106) strengthens offline resistance as memory size $m$ and pass count $t$ grow. Yet that same parameter growth exposes online authentication gateways to asymmetric heap-exhaustion denial of service (DoS): a single unauthenticated login burst forces the server to allocate tens of megabytes of transient KDF state per request. In this paper, we analyze the operational trade-off between offline time-memory trade-off (TMTO) defense and online memory safety across RFC 9106 Argon2id, RFC 7914 Scrypt, and RFC 8018 PBKDF2-HMAC-SHA256. We introduce **Argon2id-AuthBench**, an empirical measurement and concurrency-control framework combining analytical TMTO modeling, OpenSSL C hardware calibration, and bounded-heap priority admission control. Benchmarks on a 16-core Intel Core Ultra 9 285H Linux host (Python 3.14.4, OpenSSL C backends) confirm that OWASP Argon2id (`19 MiB, t=2, p=1`) verifies in 31.37 ms mean latency (95% CI [31.00, 31.73] ms) versus 113.49 ms for 600,000-iteration PBKDF2-HMAC-SHA256, while achieving four orders of magnitude higher area-time cost ($0.5845\text{ MiB}\cdot\text{s}$ vs. $0.0001\text{ MiB}\cdot\text{s}$). Under 16-thread flood bursts, our `MemoryBudgetAdmissionController` cuts peak concurrent KDF arena allocation by 75.0% on homogeneous 19 MiB workloads (304.0 MiB to 76.0 MiB) and by 83.8% on heterogeneous multi-KDF workloads (512.0 MiB worst-case to 83.0 MiB) while preserving 12/12 legitimate logins. Under 64-request multi-tenant contention at a 64 MiB ceiling, `MultiTenantPriorityController` bounds peak arena memory to 57.0 MiB, halves P99 tail latency from 1,167.92 ms to 556.63 ms (-52.3%), and preserves 8/8 `CRITICAL` authentications.

---

## 1. Introduction
Authentication gateways sit at an awkward cryptographic boundary. Offline attackers crack leaked credential databases on massively parallel GPUs and custom ASICs. Online attackers exploit the exact opposite asymmetry: they flood public login endpoints with invalid passwords to exhaust server memory and CPU cycles.

For two decades, production services defaulted to PBKDF2-HMAC-SHA256 (RFC 8018). Because HMAC-SHA256 executes inside less than 1 KiB of working memory, PBKDF2 maps cleanly onto thousands of SIMD arithmetic lanes with almost zero memory-bandwidth penalty. Scrypt (RFC 7914) improved offline defense by introducing a sequential ROMix lookup table of $128 \cdot N \cdot r$ bytes. However, single-pass ROMix incurs higher verification latency per megabyte than multi-pass Argon2id, and OpenSSL's `EVP_PBE_scrypt` caps memory at 32 MiB unless callers raise `maxmem` explicitly. RFC 9106 standardized Argon2id as the primary password-hashing function, pairing data-independent addressing (Argon2i) in the first half-pass against cache-timing leakage with data-dependent addressing (Argon2d) across subsequent blocks to punish TMTO cracking.

This offline protection carries an immediate online cost. At $m = 65536\text{ KiB}$ (64 MiB), 100 concurrent unthrottled verification threads require $6,400\text{ MiB}$ of transient heap arenas. Even at the OWASP minimum interactive profile (19 MiB), 16 simultaneous worker threads consume 304 MiB solely for KDF scratchpads and trigger severe cache contention and tail-latency spikes. Existing web frameworks treat password verification as an opaque synchronous call inside an unbounded thread or coroutine pool, leaving gateways vulnerable to low-bandwidth OOM crashes.

To close this gap, we build and evaluate **Argon2id-AuthBench** using a dual analytical and defensive design:
1. **Analytical Cost-Asymmetry & Variance Suite (`red_engine`)**: Models area-time cost ($M \cdot T$), TMTO degradation across retained memory fractions $\alpha \in (0, 1]$, and Little's Law concurrent RAM amplification, paired with nonparametric latency dispersion analysis (IQR, CV, $P_{99}/P_{50}$ tail amplification, and Student-$t$ 95% confidence intervals).
2. **Heterogeneous KDF & Bounded-Heap Admission Engine (`blue_engine`)**: Dispatches PHC-formatted `$argon2id$`, `$scrypt$`, and `$pbkdf2-sha256$` credentials through OpenSSL C primitives (`MultiKdfVerifier`), probes host `MemAvailable` and empirical SLA latency (`AdaptiveArgon2Calibrator`), and enforces global heap ceilings with per-client token buckets (`MemoryBudgetAdmissionController`) and anti-starvation multi-tenant priority queuing (`MultiTenantPriorityController`).

---

## 2. Threat Model & Analytical Cost-Asymmetry

### 2.1 Dual Adversary Model
We consider two distinct adversaries targeting the same KDF deployment:
- **Offline TMTO Cracker**: Possesses leaked PHC password digests and attempts to evaluate candidate passwords on memory-constrained hardware (e.g., GPU registers/SRAM or ASIC dies) by retaining only a fraction $\alpha \in (0, 1]$ of the full memory parameter $M$ and recomputing missing blocks on demand.
- **Online Heap-Exhaustion Flooder**: Controls distributed unprivileged client addresses (`198.51.100.x`) or noisy-neighbor `BULK` tenant identities and submits bursts of invalid login attempts targeting high-memory PHC hashes (e.g., 19 MiB Argon2id or 32 MiB Scrypt) to trigger OOM termination or starve `CRITICAL` interactive logins.

### 2.2 Area-Time Cost & Little's Law Amplification
Let $T_d$ denote single-thread verification latency in seconds and $M$ denote active KDF memory footprint in MiB. The defender's single-invocation area-time cost is:
$$C_{\text{AT}} = M \cdot T_d$$

Under Poisson or bursty arrival rate $\lambda$ (requests/s) without admission control, expected concurrent KDF heap occupancy follows Little's Law:
$$M_{\text{concurrent}} = \lambda \cdot T_d \cdot M$$

Note the operational coupling. Raising $M$ to deter offline cracking increases $M_{\text{concurrent}}$ linearly at constant $\lambda$, while simultaneously lengthening $T_d$ and creating a super-linear surge in transient heap pressure when arrivals spike.

When an offline adversary restricts per-instance memory to $M_{\text{att}} = \alpha M$ for $\alpha \in (0, 1]$, the time multiplier $\tau(\alpha)$ and effective attacker area-time cost $C_{\text{att}}(\alpha) = (\alpha M) \cdot (\tau(\alpha) T_d)$ diverge sharply across RFC standards:
- **PBKDF2-HMAC-SHA256 (RFC 8018)**: Working state fits in $M \approx 0.001\text{ MiB}$, so $\tau(\alpha) = 1.0$ and $C_{\text{att}} \approx 0$.
- **Scrypt (RFC 7914)**: Retaining fraction $\alpha$ of the ROMix vector $V$ yields expected lookup recomputation multiplier $\tau(\alpha) \approx 0.5 + 0.5/\alpha$, keeping $C_{\text{att}}(\alpha)$ constant in asymptotic order.
- **Argon2id (RFC 9106)**: Multi-pass data-dependent indexing ($t \ge 2$) produces super-linear recomputation penalties scaling as $\tau(\alpha) \approx (1/\alpha)^2$ for $t \ge 2$ (and $(1/\alpha)^{1.5}$ for $t = 1$), raising $C_{\text{att}}(\alpha)$ as $\alpha$ decreases.

---

## 3. Defensive Architecture & Admission Invariants

### 3.1 Heterogeneous PHC Parsing & OpenSSL C Dispatch
Production gateways frequently migrate users incrementally from legacy PBKDF2 or Scrypt to Argon2id. `MultiKdfVerifier` parses canonical PHC prefixes (`$argon2id$v=19$m=...,t=...,p=...`, `$scrypt$ln=...,r=...,p=...`, and `$pbkdf2-sha256$i=...`) prior to verification, extracts exact memory requirements $m_i$ in KiB, dynamically sizes `maxmem` for Scrypt profiles exceeding OpenSSL's 32 MiB default (such as 64 MiB `N=65536, r=8, p=1`), and completes all tag comparisons via constant-time `hmac.compare_digest`.

### 3.2 Memory-Budget Admission & Multi-Tenant Priority Queuing
Before any OpenSSL KDF arena is allocated, `MemoryBudgetAdmissionController` enforces two guards:
1. **Per-Client Token Bucket**: Each client key refills at rate $r$ tokens/s up to burst capacity $b$. Excess burst requests receive `RATE_LIMITED` in microseconds at zero KDF heap cost.
2. **Global Heap Invariant**: Let $\mathcal{A}(t)$ be the set of active KDF derivations at instant $t$ and $B_{\max}$ be `max_memory_budget_kib`. Admission holds strictly:
$$\sum_{i \in \mathcal{A}(t)} m_i \le B_{\max}$$

`MultiTenantPriorityController` extends this invariant to multi-tenant gateways with service tiers `CRITICAL` ($\tau = 0$), `STANDARD` ($\tau = 1$), and `BULK` ($\tau = 2$). It enforces a per-tenant share cap $\sigma \in [0.1, 1.0]$ such that no single tenant exceeds $\max(m_i, \lfloor \sigma B_{\max} \rfloor)$ KiB, preventing noisy neighbors from monopolizing all memory slots. Queued waiters are ordered by a min-heap score with linear anti-starvation aging at rate $\gamma_{\text{age}}$ ($\text{s}^{-1}$):
$$S(r, t) = 100 \cdot \tau_r - \gamma_{\text{age}} \cdot (t - t_{\text{enqueue}})$$
When an active KDF finishes, the releasing worker immediately reserves memory for the highest-priority eligible waiter under the mutex before signaling its condition event, eliminating priority inversion races against newly arriving `BULK` threads.

### 3.3 Empirical Host Calibration
`AdaptiveArgon2Calibrator` reads Linux `/proc/meminfo` (`MemAvailable`) and benchmarks candidate `(m, t, p)` tuples directly against the host OpenSSL C backend, selecting the profile that maximizes $M \cdot T$ while keeping median verification latency within the operator's SLA ceiling.

---

## 4. Empirical Evaluation & Variance Analysis

### 4.1 Testbed Configuration
All benchmarks executed on Linux kernel `7.0.0-43-generic` (`x86_64`) powered by a 16-core Intel Core Ultra 9 285H processor (1 thread/core, 21,372.6 MiB `MemAvailable`), Python 3.14.4, and `cryptography` 46.0.5 linked against OpenSSL C primitives. Timing used monotonic `time.perf_counter()`.

### 4.2 Single-Thread Latency Distributions & 95% Confidence Intervals (20 Trials)
Table 1 reports 20-trial single-thread latency distributions, nonparametric interquartile ranges (IQR), coefficient of variation (CV), tail-amplification ratios ($P_{99}/P_{50}$), and Student-$t$ 95% confidence intervals across all nine KDF profiles.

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

Two patterns stand out. First, `argon2id_19mib_t2_p1` is 3.62x faster than `pbkdf2_sha256_600k` (31.37 ms vs. 113.49 ms) and 3.72x faster than `scrypt_32mib_n32768` (116.80 ms) while maintaining tight single-lane variance (IQR 0.51 ms, CV 0.025). Second, multi-lane Argon2id (`p=4` at 64 MiB) displays noticeably wider spread (IQR 9.69 ms, CV 0.041) than single-lane Scrypt at 64 MiB (IQR 0.80 ms, CV 0.002) because four concurrent OpenSSL threads contend on shared cache lines and synchronization barriers.

### 4.3 Comparative Area-Time Cost & TMTO Scaling
In an 8-run comparative sweep, `pbkdf2_sha256_600k` delivered 8.84 req/s at $0.0001\text{ MiB}\cdot\text{s}$ area-time cost, whereas `owasp_19mib_t2_p1` delivered 32.51 req/s at $0.5845\text{ MiB}\cdot\text{s}$ and `rfc9106_second_64mib_t3_p4` (169.17 ms) reached $10.8267\text{ MiB}\cdot\text{s}$. Under an 8x attacker memory reduction ($\alpha = 0.125$), analytical TMTO evaluation shows `scrypt_64mib_n65536` drops from $15.694$ to $8.828\text{ MiB}\cdot\text{s}$ ($4.5\times$ time penalty), while `rfc9106_second_64mib_t3_p4` escalates to $86.614\text{ MiB}\cdot\text{s}$ ($64.0\times$ time penalty).

### 4.4 Homogeneous & Heterogeneous 16-Thread Flood Mitigation (60 Requests)
1. **Homogeneous 19 MiB Argon2id Burst** (12 benign + 48 flood): Unprotected 16-thread execution consumed 3,537.4 ms wall time, 215.32 ms mean latency, 664.51 ms P99 latency, and 304.0 MiB peak KDF arena. With `MemoryBudgetAdmissionController` ($B_{\max}=80000\text{ KiB}$), wall time dropped to 1,174.7 ms (3.01x faster), P99 fell to 394.06 ms (-40.7%), peak arena capped at 76.0 MiB (-75.0%), 39 flood requests were rate-limited, 1 was shed on budget timeout, and 12/12 benign logins succeeded.
2. **Heterogeneous Multi-KDF Burst** (12 benign across Argon2id 19 MiB, Scrypt 32 MiB, and PBKDF2 600k + 48 Scrypt 32 MiB flood): Unprotected execution took 1,420.8 ms wall time with 512.0 MiB worst-case arena demand. Under $B_{\max}=98304\text{ KiB}$, the admission guard finished in 1,061.9 ms (-25.3%), capped peak arena at 83.0 MiB (-83.8%), shed 5 requests on budget timeout, rate-limited 39 flood requests, and verified 12/12 benign requests.

### 4.5 Thread-Scaling Contention Sweep ($w \in \{2, 4, 8, 16\}$)
To measure how memory contention scales with server worker concurrency, we evaluated a 64-request multi-tenant burst (8 `CRITICAL`, 16 `STANDARD`, 40 `BULK` flooders targeting 19 MiB Argon2id) under a 64 MiB admission ceiling ($B_{\max}=65536\text{ KiB}$, max 3 concurrent arenas, `max_tenant_share=0.65`, `aging_rate_per_sec=25.0`, `acquire_timeout_s=0.25`).

| Workers ($w$) | Scheduler Mode | Wall (ms) | RPS | Peak Arena (MiB) | Admitted | `CRITICAL` OK | Median (ms) | $P_{99}$ (ms) | CV |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 2 | Unprotected | 3,849.1 | 16.63 | 38.0 | 64/64 | 8/8 | 120.45 | 189.23 | 0.36 |
| 2 | FIFO Guard | 4,005.8 | 15.98 | 38.0 | 64/64 | 8/8 | 126.67 | 188.74 | 0.33 |
| 2 | Priority Guard | 2,981.6 | 21.46 | 38.0 | 64/64 | 8/8 | 84.73 | 194.19 | 0.35 |
| 4 | Unprotected | 3,699.3 | 17.30 | 76.0 | 64/64 | 8/8 | 173.55 | 597.55 | 0.63 |
| 4 | FIFO Guard | 3,453.8 | 18.53 | 57.0 | 60/64 | 7/8 | 142.38 | 575.35 | 0.65 |
| 4 | Priority Guard | 4,130.0 | 15.50 | 57.0 | 64/64 | 8/8 | 243.35 | 384.33 | 0.30 |
| 8 | Unprotected | 4,235.9 | 15.11 | 152.0 | 64/64 | 8/8 | 257.23 | 1,713.72 | 1.04 |
| 8 | FIFO Guard | 3,370.5 | 18.99 | 57.0 | 54/64 | 3/8 | 156.61 | 915.62 | 0.89 |
| 8 | Priority Guard | 3,231.2 | 19.81 | 57.0 | 49/64 | 5/8 | 339.65 | 593.60 | 0.39 |
| 16 | Unprotected | 3,984.2 | 16.06 | 304.0 | 64/64 | 8/8 | 204.26 | 1,167.92 | 0.85 |
| 16 | FIFO Guard | 3,354.4 | 19.08 | 57.0 | 56/64 | 8/8 | 184.35 | 618.54 | 0.63 |
| 16 | Priority Guard | 2,725.7 | 23.48 | 57.0 | 44/64 | 8/8 | 273.37 | 556.63 | 0.53 |

Unprotected throughput saturates around 15.1 to 17.3 req/s regardless of thread count, yet its memory footprint climbs linearly from 38.0 MiB ($w=2$) to 304.0 MiB ($w=16$) and its latency variance explodes (`CV = 1.04`, $P_{99} = 1,713.72\text{ ms}$ at $w=8$). Both guards strictly honor the 64 MiB memory cap (57.0 MiB actual peak). At $w=16$, `Priority Guard` achieves the highest throughput (23.48 req/s), cuts wall time by 31.6% versus unprotected (2,725.7 ms vs. 3,984.2 ms), lowers $P_{99}$ by 52.3% (556.63 ms vs. 1,167.92 ms), and verifies 8/8 `CRITICAL` requests. Note also the $w=8$ bottleneck: when `max_tenant_share=0.65` restricts `tenant-crit` to 2 of the 3 active slots (`int(64*0.65)=41 MiB`) while `BULK` traffic fills the initial queue, `FIFO Guard` drops `CRITICAL` success to 3/8 under a 250 ms timeout, whereas `Priority Guard` preserves tighter dispersion (`CV = 0.39` vs. `0.89`) and raises `CRITICAL` completion to 5/8 (or 8/8 under $w=16$ and the 72-request Stage 3 burst).

### 4.6 Adaptive Calibration & Aging-Rate Sensitivity
On the 21,372.6 MiB `MemAvailable` host, `AdaptiveArgon2Calibrator` selected `19 MiB, t=2, p=1` (45.87 ms, $0.8715\text{ MiB}\cdot\text{s}$) for an SLA $\le 45\text{ ms}$, `32 MiB, t=2, p=1` (80.89 ms, $2.5884\text{ MiB}\cdot\text{s}$) for $\le 100\text{ ms}$, and `64 MiB, t=2, p=1` (174.05 ms, $11.1391\text{ MiB}\cdot\text{s}$) for $\le 180\text{ ms}$.

| Aging Rate ($\gamma_{\text{age}}$) | Wall (ms) | `CRITICAL` OK | `CRIT` Med / $P_{99}$ (ms) | `STANDARD` OK | `STD` Med / $P_{99}$ (ms) | `BULK` Admitted / Shed |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| $0.0\text{ s}^{-1}$ (Strict) | 2,570.7 | 5/8 | 360.2 / 721.3 | 12/16 | 346.6 / 528.0 | 26 / 14 |
| $10.0\text{ s}^{-1}$ | 3,191.6 | 8/8 | 228.0 / 291.8 | 11/16 | 416.6 / 584.2 | 27 / 13 |
| $25.0\text{ s}^{-1}$ | 3,102.9 | 8/8 | 267.7 / 630.4 | 13/16 | 340.0 / 630.7 | 31 / 9 |
| $50.0\text{ s}^{-1}$ | 2,605.8 | 7/8 | 321.9 / 532.0 | 11/16 | 343.0 / 680.4 | 27 / 13 |

Moderate aging ($\gamma_{\text{age}} \in [10, 25]\text{ s}^{-1}$) guarantees 8/8 `CRITICAL` verification while allowing aged `STANDARD` requests to drain within timeout. Setting $\gamma_{\text{age}} = 50.0\text{ s}^{-1}$ accelerates `BULK` priority promotion aggressively enough to re-introduce tail competition against `CRITICAL` arrivals (7/8).

---

## 5. Operational Guidelines, Limitations & Threats to Validity
1. **Heap Accounting vs. Allocator Retention**: `MemoryBudgetAdmissionController` bounds active logical KDF arena allocations (`peak_active_memory_kib`), which prevents concurrent memory spikes. Process resident set size (RSS) reported by Linux depends on `glibc` `ptmalloc2` arena trimming (`M_MMAP_THRESHOLD`); large Argon2id and Scrypt allocations ($\ge 128\text{ KiB}$) normally map via `mmap`/`munmap`, returning pages promptly upon completion.
2. **GIL Release in OpenSSL C Extensions**: `cryptography` and `hashlib.scrypt` release Python's Global Interpreter Lock during `EVP_KDF` derivation, enabling genuine multi-core scaling across threads up to hardware L3 cache bandwidth limits.
3. **Single-Host Scope**: Our token buckets and heap semaphores protect one gateway worker process. Multi-node clusters should pair per-instance `MemoryBudgetAdmissionController` guards with an upstream L7 edge rate limiter so single-host memory isolation remains intact even if upstream routing drifts.

---

## 6. Conclusion
High-memory RFC 9106 Argon2id configurations provide decisive offline TMTO resistance over RFC 8018 PBKDF2 and RFC 7914 Scrypt while executing faster per verification on modern multi-core CPUs. Without concurrency-aware heap admission, however, 16-thread bursts drive transient memory demand past 300 MiB and push P99 latency above 1.1 s. Coupling empirical OpenSSL SLA calibration with bounded-heap, priority-aged multi-tenant admission caps arena usage deterministically, suppresses tail-latency variance, and preserves critical authentication availability under active flood contention.
