# Remediation and Migration Guide

Ranked scheme recommendations per deployment context, with
explicit trade-offs. Recommendations are ANALYSIS grounded in the
pack's MEASURED results (reports/benchmarks.md) and the cited
primary standards (CITATIONS.md). Nothing here is a standard's
own recommendation unless cited as such.

> All timing figures in this guide are pure-Python
> reference-model timing, NOT production performance. Production
> figures are named third-party measurements (SECONDARY-MEASURED)
> and are labelled as such.

## Ranked recommendations

### A. Release signing (sign once per release, verify many times, long-lived keys, signatures travel in manifests/packages)

| rank | scheme | why | trade-off |
|---|---|---|---|
| 1 | **ML-DSA-65** (ML-DSA-87 where category 5 is mandated) | Final standard (FIPS 204); balanced sizes (1,952 B pk / 3,309 B sig); fastest production signing (~126 µs liboqs ref C; ~72 µs production Rust on Graviton4, h33.ai); deterministic-or-hedged choice; easy constant-time implementation; ML-DSA is a CNSA 2.0 algorithm (reported in research; the CNSA 2.0 position was not re-verified in this pack) | 3,309 B signatures are 5x Falcon-512's; signing latency has a geometric tail (budget p99, not median) |
| 2 | **SLH-DSA-128s** (conservative backup) | Smallest public keys (32 B — fits anywhere a trust anchor lives); no lattice assumption, hash-only security; verification is the cheap path (1.2 ms C, 6.1 ms pure Python here) | 7,856 B signatures; signing is slow (58 ms C, 6,319.9 ms pure Python here) — acceptable only because the signer is an offline build server |
| 3 | **Falcon-512** (plan for later, not for production today) | Smallest signatures (666 B) of the three — best for bandwidth-constrained distribution (public keys 897 B spec; SLH-DSA's 32 B public key is smaller) | Pre-standard (FIPS 206 not published as of 2 Dec 2026); floating-point / constant-time hazard; slow keygen (6.7–8.6 ms C; 5,120.1 ms pure Python here, with 28/8 candidate attempts — 27/7 restarts — per keygen) |

Notes for release signing specifically:

- Deterministic ML-DSA signing (`rnd = 0^32`) gives auditability
  (same input, same signature) at the cost of reusing the same
  mask stream for a repeated (key, message) pair. Hedged signing
  is the safer default; deterministic signing is justifiable for a
  release service only with the auditability requirement written
  down. Measured attempt means differ slightly between the modes
  (ML-DSA-65: det 4.15, fixed-rnd 4.70 over 20 messages).
- The draft SP 800-230 capped SLH-DSA sets (at most 2^24
  signatures per key) deserve a forward-looking evaluation for
  release signing specifically, since a release key will never
  approach 16.7M signatures — but they are draft and
  experimental, so this is a watch item, not a recommendation.
- Do not impose a low loop bound on the ML-DSA signing loop: the
  standard's Appendix C gives guidance, and a low bound turns a
  rare slow signature into a signing failure (a denial-of-service
  vector under adversarial message selection). Monitor signing
  latency at p99/max.
- Validate everything the reference code does not: seed lengths
  against n before SLH-DSA keygen (this pack measured silent
  malformed keys from 16-byte seeds for an n=32 set), the Falcon
  header byte and padding bits on verify (this pack measured
  both being ignored by the reference verifier), and catch
  exceptions from verification (this pack measured the ML-DSA
  reference verifier raising `IndexError` on a truncated
  signature instead of returning False).

### B. High-throughput protocol signing (many signs/second, latency-sensitive)

| rank | scheme | why | trade-off |
|---|---|---|---|
| 1 | **ML-DSA-44 / ML-DSA-65** | Fastest signing in production implementations (44: ~80 µs liboqs ref C; 65: ~126 µs liboqs ref C, ~72 µs production Rust on Graviton4); final standards; predictable keygen (14.0–22.4 ms pure Python here, 0.03–0.05 ms C) | Largest signatures of the fast options (2,420–3,309 B); per-signature latency varies with the rejection loop |
| 2 | **Falcon-512** | Second-fastest signer in C (0.220 ms) and fastest in this pack's pure-Python runs (32.5 ms); smallest signatures (666 B) | Pre-standard; floating-point hazard; keygen is the second-slowest of any scheme here (5,120.1 ms pure Python, 6.7–8.6 ms C; Falcon-1024 is slower) — fine if keys are generated rarely, fatal if keys rotate often |
| 3 | **SLH-DSA** (not recommended) | Only if a hash-only assumption is mandated and throughput is not a requirement | 128s signs in 58 ms C (6,319.9 ms pure Python here); 128f in 4 ms C (293.2 ms here). Too slow for interactive signing at any parameter set |

### C. Constrained deployments (small devices, limited bandwidth, limited RAM)

| rank | scheme | why | trade-off |
|---|---|---|---|
| 1 | **ML-DSA-44** | Smallest ML-DSA sizes (1,312 B pk / 2,420 B sig); fastest on constrained hardware (~10 ms keygen, ~24 ms sign median, ~9 ms verify on Cortex-M4 per the pqm4 summary, SECONDARY-MEASURED); 10–17 KB stack | Category 2 only; check the RBG-strength note (category-1-if-RBG<192-bits is UNTESTABLE in this pack — verify against IR 8547 before relying on it) |
| 2 | **Falcon-512** | Smallest signatures (666 B) for bandwidth-constrained links; keygen RAM 14,336 B; verification is integer-only | Floating-point hazard on FP-less or variable-FP platforms (prefer the FPEMU / fixed-point path); pre-standard; NTRUGen restarts make keygen latency variable |
| 3 | **SLH-DSA-128s** (offline backup only) | 32 B public key; no lattice assumption | Signing ~56 s and verification ~9 s on Cortex-M4 (pqm4 summary, SECONDARY-MEASURED) — unusable for interactive paths; only viable where the device verifies rarely and never signs |

## Cross-cutting remediation

1. **Hybrid signatures during transition.** Sign with a classical
   algorithm (Ed25519/ECDSA) AND a post-quantum one until verifiers
   universally accept the PQ scheme. A hybrid is only as strong as
   its verification logic — verify both, and fail closed if either
   fails.
2. **Crypto-agility, not hardcoded schemes.** Carry algorithm
   identifiers in keys, signatures, and manifests; never hardcode a
   scheme name into a format that cannot evolve. Falcon's
   pre-standard status is the concrete reason: code written
   against round-3 Falcon today must survive the FIPS 206 changes.
3. **Key-rotation plan.** SLH-DSA budgets 2^64 signatures per key
   (analysis budget, not a counter); Falcon's leakage bound is
   >2^64 signatures with a true Gaussian sampler. Neither bound
   will be hit by a release key — but write the rotation procedure
   down anyway, because the schemes will be replaced (FIPS 206,
   SP 800-230) before the keys wear out.
4. **Verifier-side hardening (from this pack's measurements).**
   Validate the Falcon header byte and reject non-zero padding
   bits (spec section 3.11.1 MUST rule); catch exceptions from
   ML-DSA verification and treat them as rejection; validate
   SLH-DSA seed lengths against n before keygen; assert generated
   key/signature sizes against FIPS 204 Table 2 / FIPS 205
   Table 2 / Falcon Table 3.3 before use.
5. **Do not hand-roll Falcon.** Use a validated implementation,
   prefer the fixed-point / FPEMU path on FP-less or variable-FP
   platforms, and never deploy the reference C code as-is in
   production (it is not constant-time).
6. **Budget on p99, not on the median.** ML-DSA signing latency
   has a geometric tail (measured max 25 attempts on one
   ML-DSA-65 signature; p99 561.6 ms vs median 102.6 ms in
   pure Python — at n = 20 the nearest-rank p99 is the maximum
   sample, so treat it as a descriptive tail observation, not a
   stable quantile). Falcon keygen latency varies with NTRUGen
   restarts (measured 28/8 candidate attempts — 27/7 restarts —
   per Falcon-512 keygen; 17/4 attempts, 16/3 restarts, for
   Falcon-1024). Size signing services and key ceremonies on the
   tail.
7. **Watch items (not recommendations).** FIPS 206 publication
   (re-check the NIST PQC page); SP 800-230 capped SLH-DSA sets;
   the CNSA 2.0 position on SLH-DSA (reportedly not approved for
   NSS — UNTESTABLE in this pack, re-verify against the NSA
   CNSA 2.0 FAQ v2.2 before acting on it).

## What this guide does NOT recommend

- Production deployment of pre-standard Falcon for release
  signing today. Plan for it; do not ship it.
- SLH-DSA for interactive or high-throughput signing at any
  parameter set.
- Deterministic ML-DSA signing as a default. It is justifiable
  only where auditability is a written requirement.
- Trusting a signature's exact bytes as canonical: in the
  vendored Falcon reference verifier the trailing padding bits
  are unauthenticated (measured: flipping a bit in each of the
  last 3 bytes of a Falcon-512 signature still verifies), so
  never deduplicate or replay-check by byte equality. This is a
  property of the vendored reference verifier, not of the Falcon
  scheme.
