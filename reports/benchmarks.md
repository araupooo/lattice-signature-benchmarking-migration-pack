# Benchmarks

Methodology, machine, and measured results. Every timing in this
document is a **pure-Python reference-model timing, NOT production
performance**. The three vendored implementations are reference /
learning code — not constant-time, not FIPS-validated, not for
production — and their pure-Python speed is 73–759x slower than
production C (computed from full-precision medians in section 5).
What the pack can honestly compare is RATIOS and ORDERINGS within
the pack, on one machine, under one methodology.
Published C numbers appear only in a separate SECONDARY-MEASURED
table (section 5) and are never compared against a pure-Python
number as if they were the same kind of measurement.

## 1. Methodology

- Harness: `model/run.py` (entry point), `model/parameters.py`
  (pinned tables), vendored implementations in `model/vendor/`
  (see each `VENDORING.md`). Standard library only; nothing is
  pip-installed at reproduce time.
- Machine: AMD EPYC 9D25, 4 vCPUs, ~8 GB RAM (this VM).
  Python: CPython 3.12.3. OpenSSL 3.0.13 (no post-quantum
  algorithms; PQ arrived in OpenSSL 3.5). This is the record of
  the original run (2 Dec 2026); the live-collected environment
  of any run is recorded in `outputs/provenance.json`, never in
  `outputs/results.json` — a fresh runner must not be
  misidentified as this machine.
- Messages: 32-byte messages for the main table; 1 KB and 16 KB
  messages for one parameter set per scheme (ML-DSA-65,
  SLH-DSA-SHA2-128f, Falcon-512) as workload probes.
- Repetitions: fixed counts per operation, never derived from a
  wall-clock probe (a timing-derived count would make the timing
  structure itself non-reproducible). ML-DSA keygen 100 reps;
  signing 20; verification 20. SLH-DSA keygen 3 reps for the `f`
  sets / 1 for the `s` sets; signing 1–10 by parameter set;
  verification 5. Falcon keygen 2; signing 20; verification 20.
  Message-length probes: 5 reps (ML-DSA, Falcon), 3 (SLH-DSA).
  Every reported figure states its n. Median, p90, p99, max and
  the full sample list are recorded in `outputs/timings.json`.
  Percentiles are nearest-rank empirical quantiles: p90 is the
  sample at index ceil(0.9·n) − 1, p99 at ceil(0.99·n) − 1 of
  the sorted samples. At n = 1 or 2 a percentile is descriptive
  only — it equals the maximum sample — and no tight statistical
  validation is claimed for any sampled quantity.
- Determinism: all randomness in the measured runs comes from a
  seeded deterministic stream (SHAKE-256 counter stream, seed
  `lattice-signature-benchmark-v1`), installed as `os.urandom`
  before the vendored modules are imported. ML-DSA and SLH-DSA
  take explicit seeds; Falcon's urandom sources draw from the
  stream. The deterministic outputs (`outputs/results.json`,
  `outputs/sizes_table.txt`) reproduce byte-for-byte — verified by
  `scripts/clean_reproduce.sh`. Wall-clock values do not reproduce
  and live only in `outputs/timings.json` and
  `outputs/benchmark.log`.
- ML-DSA signing is measured in two modes: deterministic
  (`rnd = 0^32`) and fixed-rnd (the randomized path driven by a
  fixed `rnd` value, so the two paths are compared on identical
  inputs). Signing-attempt counts are recorded per signature by
  instrumenting the signing loop (see section 4).
- SLH-DSA signing uses `addrnd=None`, which the implementation
  resolves deterministically to `pk_seed`.

## 2. Sizes (MEASURED — live generation, all 17 parameter sets)

Full table in `outputs/sizes_table.txt`. Every measured size
matches the cited standard exactly, with the two documented
Falcon exceptions below.

| scheme | set | pk (B) | sk (B) | sig (B) |
|---|---|---|---|---|
| ML-DSA | 44 | 1,312 | 2,560 (seed 32) | 2,420 |
| ML-DSA | 65 | 1,952 | 4,032 (seed 32) | 3,309 |
| ML-DSA | 87 | 2,592 | 4,896 (seed 32) | 4,627 |
| SLH-DSA | SHA2/SHAKE-128s | 32 | 64 | 7,856 |
| SLH-DSA | SHA2/SHAKE-128f | 32 | 64 | 17,088 |
| SLH-DSA | SHA2/SHAKE-192s | 48 | 96 | 16,224 |
| SLH-DSA | SHA2/SHAKE-192f | 48 | 96 | 35,664 |
| SLH-DSA | SHA2/SHAKE-256s | 64 | 128 | 29,792 |
| SLH-DSA | SHA2/SHAKE-256f | 64 | 128 | 49,856 |
| Falcon | 512 | 897 spec / 896 measured | 1,281 spec | 666 |
| Falcon | 1024 | 1,793 spec / 1,792 measured | 2,305 spec | 1,280 |

Falcon notes (both measured, both asserted by the harness):

- The vendored code serialises the public key WITHOUT the spec
  section 3.11.4 header byte: measured 896 / 1,792 B vs spec
  897 / 1,793 B. The harness asserts measured == spec − 1
  exactly. Signature sizes match the spec exactly (666 / 1,280).
- The spec private-key sizes (1,281 / 2,305 B) are COMPUTED from
  the section 3.11.5 encoding rules (1 header byte + f, g at
  6/5 bits each + F at 8 bits each) and re-verified against the
  spec text at build time; `falcon.py`'s `pack_sk()` (3,584 /
  7,168 B) is a different, implementation-internal format and is
  recorded separately, not as the spec size.

## 3. Timings (MEASURED — pure-Python reference-model timings)

Medians in milliseconds, 32-byte messages unless noted.
Full samples (median/p90/p99/max/n) in `outputs/timings.json`.

### 3.1 ML-DSA (FIPS 204)

| set | keygen | sign det | sign fixed-rnd | verify |
|---|---|---|---|---|
| ML-DSA-44 | 14.0 (n=100) | 60.7 (n=20) | 80.6 (n=20) | 16.5 (n=20) |
| ML-DSA-65 | 22.4 (n=100) | 93.8 (n=20) | 102.6 (n=20) | 24.3 (n=20) |
| ML-DSA-87 | 32.8 (n=100) | 102.5 (n=20) | 134.4 (n=20) | 37.7 (n=20) |

Message-length probes (ML-DSA-65, deterministic signing, 5 repeats
of one deterministic message per size; attempt counts recorded per
probe in `outputs/timings.json`): 32 B → 93.8 ms; 1 KB → 133.5 ms;
16 KB → 641.2 ms. The 1 KB probe took 5 attempts on every repeat; the 16 KB probe took 28 attempts on every repeat (see `outputs/timings.json`). This is a workload observation, not a length
effect: the probes confound message content and rejection counts
with length (each size repeats one deterministic message, so its
attempt counts differ), and no causal hashing claim is made. In
production implementations the same hashing is negligible next to
the lattice arithmetic, so this slope is a property of the
reference implementation, not of the scheme.

### 3.2 SLH-DSA (FIPS 205)

| set | keygen | sign | verify |
|---|---|---|---|
| SHA2-128s | 749.5 (n=1) | 6,319.9 (n=2) | 6.1 (n=5) |
| SHA2-128f | 11.9 (n=3) | 293.2 (n=10) | 17.6 (n=5) |
| SHA2-192s | 1,134.0 (n=1) | 11,526.1 (n=1) | 9.0 (n=5) |
| SHA2-256s | 719.0 (n=1) | 10,393.8 (n=1) | 12.8 (n=5) |
| SHA2-256f | 45.2 (n=3) | 1,005.9 (n=3) | 26.3 (n=5) |
| SHAKE-128s | 856.4 (n=1) | 6,954.0 (n=2) | 6.9 (n=5) |

Message-length probes (SLH-DSA-SHA2-128f, 3 repeats of one
deterministic message per size): 32 B → 293.2 ms; 1 KB → 286.3 ms;
16 KB → 297.8 ms. No message-length effect observed across the
three probed sizes: the hypertree traversal dominates, and the
message is hashed once.

The `s` vs `f` trade is the story of this table: 128s signs in
6,319.9 ms with a 7,856-byte signature; 128f signs in 293.2 ms
(21.6x faster) with a 17,088-byte signature (2.2x larger). 256s
signs in 10,393.8 ms; 256f in 1,005.9 ms (10.3x faster) at 1.7x
the signature size. Verification is cheap everywhere (6–27 ms),
which is what a release-distribution verifier wants.

### 3.3 Falcon (spec v1.2)

| set | keygen | sign | verify |
|---|---|---|---|
| Falcon-512 | 5,120.1 (n=2) | 32.5 (n=20) | 5.0 (n=20) |
| Falcon-1024 | 12,695.5 (n=2) | 67.0 (n=20) | 10.9 (n=20) |

Message-length probes (Falcon-512, 5 repeats of one deterministic
message per size): 32 B → 32.5 ms; 1 KB → 32.3 ms; 16 KB → 32.5 ms.
No message-length effect observed across the three probed sizes:
hash-then-sign.

Keygen is dominated by NTRUGen restarts. Candidate attempts per
keygen (ntru_gen calls gen_poly twice per candidate iteration, f
and g, so attempts = gen_poly calls // 2): Falcon-512 [28, 8]
(restarts 27 and 7; gen_poly calls [56, 16]); Falcon-1024 [17, 4]
(restarts 16 and 3; gen_poly calls [34, 8]) across the two
measured keygens each (see section 4). Signing never restarted
in 40 measured signs (1 sample-preimage call each).

## 4. Rejection and restart behaviour (MEASURED)

### ML-DSA signing attempts (20 fixed messages per set)

| set | det mean | fixed-rnd mean | errata expectation | printed FIPS 204 Table 1 |
|---|---|---|---|---|
| ML-DSA-44 | 3.45 | 4.15 | 4.36 | 4.25 |
| ML-DSA-65 | 4.15 | 4.70 | 5.14 | 5.09 |
| ML-DSA-87 | 3.75 | 3.15 | 3.91 | 3.85 |

The six means are a coarse fixed-sample sanity check against the
errata expectations (n = 20 messages, one key per set; the
harness asserts each mean is within 35% of its errata figure).
No tight statistical validation is claimed. Fixed-rnd lands
closer than det for ML-DSA-44 and ML-DSA-65, but farther for
ML-DSA-87 (fixed-rnd 3.15 vs errata 3.91; det 3.75 is closer).
The longest single signing run observed was 25 attempts
(ML-DSA-65, fixed-rnd). The geometric tail shows up directly in
signing latency: ML-DSA-65 sign-det median 93.8 ms, p99 262.6 ms;
sign-fixed-rnd median 102.6 ms, p99 561.6 ms. ML-DSA-87 sign-det
median 102.5 ms, p99 497.6 ms. (At n = 20 the nearest-rank p99
is the maximum sample, so treat these p99 figures as descriptive
tail observations, not stable quantiles.) A release-signing
service must budget on p99/max, not on the median. Full
per-signature attempt lists are in `outputs/results.json`
(`attempts`).

### Falcon restarts

- NTRUGen candidate attempts per keygen: Falcon-512 [28, 8]
  (restarts 27 and 7); Falcon-1024 [17, 4] (restarts 16 and 3).
  The underlying gen_poly call counts are [56, 16] and [34, 8];
  ntru_gen calls gen_poly twice per candidate iteration (f and g),
  so attempts = calls // 2. Restarts are common in this Python
  implementation, not rare.
- Sample-preimage calls per sign: 1 for all 40 measured signs.

## 5. Published C numbers (SECONDARY-MEASURED — comparison only)

Production implementations, named source and dated. These are
NOT pack measurements. The pure-Python-to-C slowdown is
73–759x (computed from full-precision medians below), which is
why the pack never compares the two kinds of number directly.

| algorithm | source | keygen | sign | verify |
|---|---|---|---|---|
| ML-DSA-44 | liboqs ref C, x86-64 (Calculation journal 2026) | 0.031 ms | 0.080 ms | 0.028 ms |
| ML-DSA-65 | liboqs ref C, x86-64 (Calculation journal 2026) | 0.050 ms | 0.126 ms | 0.047 ms |
| Falcon-512 | liboqs ref C, x86-64 (Calculation journal 2026) | 6.75 ms | 0.220 ms | 0.048 ms |
| Falcon-512 | Falcon team, i5-8259U (falcon-sign.info) | 8.64 ms | 0.168 ms | 0.036 ms |
| Falcon-1024 | Falcon team, i5-8259U (falcon-sign.info) | 27.45 ms | 0.343 ms | 0.073 ms |
| ML-DSA-65 | production Rust, Graviton4 (h33.ai) | 0.028 ms | 0.072 ms | 0.024 ms |
| SLH-DSA-128s | PQCLEAN/liboqs 0.10 (cyberseq.io) | — | 58 ms | 1.2 ms |
| SLH-DSA-128f | PQCLEAN/liboqs 0.10 (cyberseq.io) | — | 4 ms | 0.43 ms |

Slowdown of this pack's pure-Python timings vs the C figures
(same operation, same parameter set, full-precision medians):
ML-DSA-44 sign 60.701 / 0.08019 ≈ 757x; Falcon-512 sign 32.505 /
0.22014 ≈ 148x; Falcon-512 keygen 5,120.070 / 6.74992 ≈ 759x;
SLH-DSA-128s sign 6,319.929 / 58 ≈ 109x; SLH-DSA-128f sign 293.181 /
4 ≈ 73x. Range 73–759x.
The ORDERINGS do NOT agree between the two worlds for signing:
in pure Python Falcon-512 signs faster than ML-DSA-44 (32.5 ms
vs 60.7 ms), but in the cited C table ML-DSA-44 signs faster
(0.080 ms vs 0.220 ms) — the ordering reverses. The one ordering
that does agree is the slowest signer: SLH-DSA-128s is the slowest
signer in both worlds. The reversal is expected: the Python
implementations have different per-operation overheads, so
cross-implementation orderings are not portable — only the
within-pack orderings in section 6 are this pack's own claim.

Constrained hardware (SECONDARY-MEASURED, pqm4 summary):
ML-DSA-44 sign ~4M cycles median (~24 ms at 168 MHz);
SLH-DSA-128s sign ~9.5B cycles (~56 s). On a Cortex-M4,
SLH-DSA signing is unusable for interactive paths.

## 6. Ratios within the pack (SIMULATED — from measured medians)

All ratios use the pack's own pure-Python medians on one
machine, 32-byte messages. The complete rankings below are
generated from the data by `model/run.py` (`compute_rankings`,
recorded in `outputs/timings.json` under `rankings`); sign uses
each set's primary sign operation (ML-DSA sign-det, SLH-DSA
sign, Falcon sign), probes excluded. The narrative is checked
against the committed snapshot by `scripts/check_narrative.py`.

- Fastest signer: Falcon-512 (32.5 ms). Complete sign ranking
  (primary sign op per set): Falcon-512 32.5 ms; ML-DSA-44 det
  60.7 ms; Falcon-1024 67.0 ms; ML-DSA-65 det 93.8 ms;
  ML-DSA-87 det 102.5 ms; SLH-DSA-SHA2-128f 293.2 ms;
  SLH-DSA-SHA2-256f 1,005.9 ms; SLH-DSA-SHA2-128s 6,319.9 ms;
  SLH-DSA-SHAKE-128s 6,954.0 ms; SLH-DSA-SHA2-256s 10,393.8 ms;
  SLH-DSA-SHA2-192s 11,526.1 ms (slowest).
- Fastest verifier: Falcon-512 (5.0 ms). Complete verify
  ranking: Falcon-512 5.0 ms; SLH-DSA-SHA2-128s 6.1 ms;
  SLH-DSA-SHAKE-128s 6.9 ms; SLH-DSA-SHA2-192s 9.0 ms; Falcon-1024
  10.9 ms; SLH-DSA-SHA2-256s 12.8 ms; ML-DSA-44 16.5 ms;
  SLH-DSA-SHA2-128f 17.6 ms; ML-DSA-65 24.3 ms; SLH-DSA-SHA2-256f
  26.3 ms; ML-DSA-87 37.7 ms (slowest).
- Fastest keygen: SLH-DSA-SHA2-128f (11.9 ms). Complete keygen
  ranking: SLH-DSA-SHA2-128f 11.9 ms; ML-DSA-44 14.0 ms; ML-DSA-65
  22.4 ms; ML-DSA-87 32.8 ms; SLH-DSA-SHA2-256f 45.2 ms;
  SLH-DSA-SHA2-256s 719.0 ms; SLH-DSA-SHA2-128s 749.5 ms;
  SLH-DSA-SHAKE-128s 856.4 ms; SLH-DSA-SHA2-192s 1,134.0 ms;
  Falcon-512 5,120.1 ms; Falcon-1024 12,695.5 ms (slowest).
- Smallest signature: Falcon-512 (666 B). ML-DSA-44 (2,420 B)
  is 3.6x larger; SLH-DSA-128s (7,856 B) 11.8x larger;
  SLH-DSA-256f (49,856 B) 74.8x larger.
- Smallest public key: SLH-DSA (32 B at category 1). ML-DSA-44
  (1,312 B) is 41x larger; Falcon-512 (897 B, spec size) 28x
  larger.

## 7. What was NOT measured (UNTESTABLE here)

Seven claims remain UNTESTABLE in this pack (C22, C24, C25, C41,
C42, C52, C53 — see reports/claim-index.md):

- Production (C/Rust) timings on this VM: not measurable under
  the stdlib-only rule; cited as SECONDARY-MEASURED above.
- FIPS 206 publication date; Falcon behaviour under the final
  FIPS 206 (the draft may change the sampler and permit
  fixed-point arithmetic).
- SLH-DSA fault-attack leakage; the Falcon NTRU "collapse
  regime"; the ML-DSA-44 category-1-if-RBG<192-bits note; the
  CNSA 2.0 SLH-DSA exclusion; and the draft SP 800-230 capped
  SLH-DSA sets (not re-read in this pack). See CITATIONS.md and
  reports/claim-index.md.
