# Claim-to-Evidence Index

Every claim in this pack, with its label, the script or scenario
that produces it, the exact output that contains it, and its
source. Labels: **MEASURED** (measured by this pack's harness),
**SPEC-DERIVED** (derived from a cited standard), **SECONDARY-MEASURED**
(measured by a named third party), **SIMULATED** (computed from
measured values), **UNTESTABLE** (could not be tested here).

> All timing figures in this index are pure-Python reference-model
> timing, NOT production performance. They are the medians of the run
> that produced the committed `outputs/timings.json`. A fresh re-run
> produces slightly different wall clocks; the deterministic outputs
> (`outputs/results.json`, `outputs/sizes_table.txt`) reproduce
> byte-for-byte.

Percentiles are nearest-rank empirical quantiles: p90 is the
sample at index ceil(0.9·n) − 1, p99 at ceil(0.99·n) − 1 of the
sorted samples. At n = 1 or 2 a percentile is descriptive only
(it equals the maximum). No tight statistical validation is
claimed for any sampled quantity: the attempt means are a coarse
fixed-sample (n = 20 messages, one key) sanity check against the
errata expectations, not a statistical proof.

Output pointers use JSON Pointer form for JSON files
(`/timings/ML-DSA/ML-DSA-65/sign-det/median_ms`) or dotted key
paths (`sizes.ML-DSA-*`); `*` matches exactly one key level and
must match at least one key, and a trailing `*` on a key prefix
(`sizes.ML-DSA-*`) matches all keys with that prefix. A bare word is a key that must exist
somewhere in the JSON document. In text files a backticked token
is a literal substring (`*` is a `.*` wildcard). "section X.Y"
after a `.md` file token is a heading in that file. Rows whose
Output cell says "No output" are UNTESTABLE by design. Every
pointer is machine-checked by `scripts/check_claims.py`.

## ML-DSA (FIPS 204)

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C1 | ML-DSA-44/65/87 sizes: pk 1,312/1,952/2,592 B; expanded sk 2,560/4,032/4,896 B (seed 32 B); sig 2,420/3,309/4,627 B — measured sizes match the standard exactly | MEASURED | `model/run.py` `bench_mldsa` | `outputs/results.json` `sizes.ML-DSA-*`; `outputs/sizes_table.txt` ML-DSA section | FIPS 204 Tables 1–2 |
| C2 | ML-DSA security categories: 44 = 2, 65 = 3, 87 = 5 | SPEC-DERIVED | `model/parameters.py` `ML_DSA` table | `outputs/sizes_table.txt` ML-DSA section, `cat` column | FIPS 204 Table 1 |
| C3 | Expected signing attempts, errata-corrected: 44 = 4.36, 65 = 5.14, 87 = 3.91 | SPEC-DERIVED | `model/parameters.py` `ML_DSA_ATTEMPTS_ERRATA` | `outputs/results.json` `attempts.*.*.errata_expected` | NIST FIPS 204 errata, 31 Jul 2026 (via Kwiatkowski) |
| C4 | Printed FIPS 204 Table 1 values (4.25/5.09/3.85) are wrong: they omit the c·t0 and hint rejection points | SPEC-DERIVED | `model/parameters.py` `ML_DSA_ATTEMPTS_PRINTED_TABLE1` | `outputs/results.json` `attempts.*.*.printed_table1` | NIST FIPS 204 errata, 31 Jul 2026 (via Kwiatkowski) |
| C5 | Measured attempt means over 20 fixed messages (one key per set): det 3.45/4.15/3.75; fixed-rnd 4.15/4.70/3.15 — a coarse fixed-sample sanity check against the errata expectations; no tight statistical validation claimed. Fixed-rnd lands closer than det for ML-DSA-44 and -65, but farther for ML-DSA-87 (3.15 vs errata 3.91, det 3.75 is closer) | MEASURED | `model/run.py` `bench_mldsa` | `outputs/results.json` `attempts.*.*.mean`; `outputs/benchmark.log` `sign-det` / `sign-fixed-rnd` lines | This pack |
| C6 | Longest single signing run observed: 25 attempts (ML-DSA-65, fixed-rnd); 87 det max 15, 65 det max 11, 44 max 9 | MEASURED | `model/run.py` `bench_mldsa` | `outputs/results.json` `attempts.*.*.max` | This pack |
| C7 | Signing latency has a geometric tail: ML-DSA-65 sign-det median 93.8 ms, p99 262.6 ms; sign-fixed-rnd median 102.6 ms, p99 561.6 ms; ML-DSA-87 sign-det median 102.5 ms, p99 497.6 ms | MEASURED | `model/run.py` `bench_mldsa` | `outputs/timings.json` `/timings/ML-DSA/ML-DSA-65/sign-det/median_ms`, `/timings/ML-DSA/ML-DSA-65/sign-det/p99_ms`, `/timings/ML-DSA/ML-DSA-65/sign-fixed-rnd/median_ms`, `/timings/ML-DSA/ML-DSA-65/sign-fixed-rnd/p99_ms`, `/timings/ML-DSA/ML-DSA-87/sign-det/median_ms`, `/timings/ML-DSA/ML-DSA-87/sign-det/p99_ms` | This pack |
| C8 | ML-DSA-65 workload observations (pure Python, 5 repeats of one deterministic message per size; attempt counts recorded per probe — see the `attempts` arrays in the output pointers): 32 B 93.8 ms; 1 KB 133.5 ms (attempts [5, 5, 5, 5, 5]); 16 KB 641.2 ms (attempts [28, 28, 28, 28, 28]). The probes confound message content and rejection counts with length, so no causal hashing claim is made — this is a workload observation, not a length effect | MEASURED | `model/run.py` `bench_mldsa` (message-length probes) | `outputs/timings.json` `/timings/ML-DSA/ML-DSA-65/sign-det-1024B/median_ms`, `/timings/ML-DSA/ML-DSA-65/sign-det-1024B/attempts`, `/timings/ML-DSA/ML-DSA-65/sign-det-16384B/median_ms`, `/timings/ML-DSA/ML-DSA-65/sign-det-16384B/attempts` | This pack |
| C9 | ML-DSA medians (32 B messages, pure Python): 44 keygen 14.0 ms / sign-det 60.7 ms / sign-fixed-rnd 80.6 ms / verify 16.5 ms; 65 keygen 22.4 / 93.8 / 102.6 / 24.3 ms; 87 keygen 32.8 / 102.5 / 134.4 / 37.7 ms | MEASURED | `model/run.py` `bench_mldsa` | `outputs/timings.json` `/timings/ML-DSA`; `outputs/benchmark.log` | This pack |
| C10 | ML-DSA deterministic signing (`rnd = 0^32`) is defined by the standard; hedged signing is the randomised mode | SPEC-DERIVED | `model/run.py` `bench_mldsa` (both modes run) | `outputs/timings.json` `/timings/ML-DSA/*/sign-det` vs `/timings/ML-DSA/*/sign-fixed-rnd` | FIPS 204, section 5.2 / Algorithm 8 |
| C11 | Wrong-message verification fails; a truncated signature makes the vendored verifier raise `IndexError` instead of returning False | MEASURED | `model/run.py` `edge_cases` | `outputs/results.json` `edge_cases.mldsa_wrong_message_verifies` (false), `edge_cases.mldsa_truncated_sig_verifies` ("raises IndexError") | This pack; vendored `fips204.py` |
| C12 | ML-DSA is designed for straightforward constant-time implementation (NTT arithmetic, no Gaussian sampling over floats); the remaining timing side channel is the rejection-sampling loop — the attempt count is message-dependent and observable in signing latency. Side-channel resistance was NOT measured in this pack; no claim is made that the observable attempt count is harmless | SPEC-DERIVED | `reports/failure-modes.md` section 1.4 | `reports/failure-modes.md` section 1.4 | FIPS 204 design rationale; lattices.io (PQC constant-time guidance) |
| C13 | ML-DSA KAT self-tests pass: 6 keygen / 6 siggen / 6 sigver (6 SKIP, non-deterministic siggen vectors) | MEASURED | `model/kat_selftest.py` `test_mldsa` | `outputs/kat_selftest.log` ML-DSA section | FIPS 204 KAT vectors (py-acvp-pqc) |

## SLH-DSA (FIPS 205)

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C14 | All 12 SLH-DSA parameter sets sized; measured sizes match FIPS 205 Table 2 exactly (pk 32/48/64 B, sk 64/96/128 B, sig 7,856–49,856 B) | MEASURED | `model/run.py` `bench_slhdsa` | `outputs/results.json` `sizes.SLH-DSA-*`; `outputs/sizes_table.txt` SLH-DSA section | FIPS 205 Table 2 |
| C15 | SLH-DSA public key is 2n bytes, private key 4n bytes (n = 16/24/32) | SPEC-DERIVED | `model/run.py` `tables` (asserted per set) | `outputs/benchmark.log` `tables/slhdsa-pk-2n-*` / `tables/slhdsa-sk-4n-*` PASS lines | FIPS 205, section 6 |
| C16 | SLH-DSA is stateless, hash-only, and a key can produce up to 2^64 signatures (the 2^64 figure is the security analysis budget, not a hard limit) | SPEC-DERIVED | `model/parameters.py` `SLH_DSA` table | `CITATIONS.md` `stateless hash-based`, `2^64` | FIPS 205, sections 1–2 |
| C17 | SLH-DSA-128s sign/verify asymmetry: sign 6,319.9 ms, verify 6.1 ms (pure Python) — ~1,040x | MEASURED | `model/run.py` `bench_slhdsa` | `outputs/timings.json` `/timings/SLH-DSA/SLH-DSA-SHA2-128s/sign/median_ms`, `/timings/SLH-DSA/SLH-DSA-SHA2-128s/verify/median_ms` | This pack |
| C18 | `s` vs `f` trade: 128s signs in 6,319.9 ms with a 7,856 B signature; 128f signs in 293.2 ms (21.6x faster) with a 17,088 B signature (2.2x larger). 256s 10,393.8 ms vs 256f 1,005.9 ms (10.3x faster) at 1.7x the size | SIMULATED | `model/run.py` `bench_slhdsa` (medians compared) | `outputs/timings.json` `/timings/SLH-DSA/*/sign/median_ms`; `outputs/sizes_table.txt` | This pack (computed from measured medians) |
| C19 | SLH-DSA keygen is slow for the `s` sets: 128s 749.5 ms, 192s 1,134.0 ms, 256s 719.0 ms; the `f` sets are far cheaper (128f 11.9 ms, 256f 45.2 ms) | MEASURED | `model/run.py` `bench_slhdsa` | `outputs/timings.json` `/timings/SLH-DSA/*/keygen/median_ms` | This pack |
| C20 | SLH-DSA signing shows no message-length effect observed across the three probed sizes: 128f 32 B 293.2 ms; 1 KB 286.3 ms; 16 KB 297.8 ms (3 repeats of one deterministic message per size) | MEASURED | `model/run.py` `bench_slhdsa` (message-length probes) | `outputs/timings.json` `/timings/SLH-DSA/SLH-DSA-SHA2-128f/sign/median_ms`, `/timings/SLH-DSA/SLH-DSA-SHA2-128f/sign-1024B/median_ms`, `/timings/SLH-DSA/SLH-DSA-SHA2-128f/sign-16384B/median_ms` | This pack |
| C21 | A 16-byte seed for an n=32 set silently yields malformed keys (pk 48 B, sk 80 B vs spec 64/128 B) and verification returns False — the implementation does not validate seed length | MEASURED | `model/run.py` `edge_cases` | `outputs/results.json` `edge_cases.slhdsa_short_seed_pk_len` (48), `slhdsa_short_seed_sk_len` (80), `slhdsa_short_seed_verify` (false) | This pack; vendored `fips205.py` |
| C22 | Draft SP 800-230 (Apr 2026) reportedly adds six capped SLH-DSA sets (at most 2^24 signatures per key) — experimental, not final; the draft was NOT re-read in this pack, so this is an open question, not a verified claim | UNTESTABLE | — | No output — open question (see `CITATIONS.md`) | NIST SP 800-230 (draft, not re-read; reported in research) |
| C23 | SLH-DSA KAT self-tests pass: 8 keygen / 20 siggen / 10 sigver | MEASURED | `model/kat_selftest.py` `test_slhdsa` | `outputs/kat_selftest.log` SLH-DSA section | FIPS 205 KAT vectors (py-acvp-pqc) |
| C24 | CNSA 2.0 reportedly excludes SLH-DSA for national security systems | UNTESTABLE | — | No output — open question (see `CITATIONS.md`) | NSA CNSA 2.0 FAQ v2.2 (reported in research; not verified here) |
| C25 | SLH-DSA fault-attack leakage behaviour | UNTESTABLE | — | No output — open question (see `CITATIONS.md`) | Research report (fault-attack literature) |

## Falcon / FN-DSA (spec v1.2)

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C26 | Falcon sizes: pk 897/1,793 B, sig 666/1,280 B, sk 1,281/2,305 B (spec). Measured sig matches exactly (666/1,280); measured pk is 896/1,792 B — the vendored code serialises the public key WITHOUT the spec section 3.11.4 header byte. Ratios in C46 use the spec pk (897 B), not the measured 896 B | MEASURED | `model/run.py` `bench_falcon` | `outputs/results.json` `sizes.Falcon-*` (`pk_measured`, `pk_spec`, `sig`); `outputs/sizes_table.txt` Falcon section | Falcon spec v1.2, Table 3.3 and section 3.11.4 |
| C27 | Falcon private-key sizes 1,281/2,305 B are computed from the section 3.11.5 encoding rules (1 header byte + f, g at 6/5 bits each + F at 8 bits each) and re-verified against the spec text at build time | SPEC-DERIVED | `model/run.py` `tables` (asserted per set) | `outputs/benchmark.log` `tables/falcon-sk-size-Falcon-512` / `-1024` PASS lines | Falcon spec v1.2, section 3.11.5 |
| C28 | `falcon.py`'s `pack_sk()` (3,584/7,168 B) is a different, implementation-internal format — not the spec size | MEASURED | `model/run.py` `bench_falcon` | `outputs/results.json` `sizes.Falcon-*.sk_pack` | This pack; vendored `falcon.py` |
| C29 | FN-DSA (FIPS 206) was NOT published as of 2 Dec 2026: the NIST PQC page still says Falcon "was selected for ongoing standardization; that process is underway" (re-checked 2 Dec 2026) | MEASURED | Live re-check at build time | `outputs/results.json` `status.Falcon`; `CITATIONS.md` | NIST PQC page, crawled 1 Dec 2026 18:26 UTC, re-checked 2 Dec 2026 |
| C30 | Falcon keygen is dominated by NTRUGen restarts: measured candidate attempts Falcon-512 [28, 8], Falcon-1024 [17, 4] across the two measured keygens each (restarts 27/7 and 16/3); the underlying gen_poly call counts are [56, 16] and [34, 8] — ntru_gen calls gen_poly twice per candidate iteration (f and g), so attempts = calls // 2 | MEASURED | `model/run.py` `bench_falcon` | `outputs/results.json` `falcon_restarts.*.keygen_attempts`, `falcon_restarts.*.keygen_restarts`, `falcon_restarts.*.gen_poly_calls`; `outputs/benchmark.log` `keygen:` lines | This pack; Falcon spec v1.2, section 3.8.2 |
| C31 | Falcon signing never restarted in 40 measured signs (1 sample-preimage call each) | MEASURED | `model/run.py` `bench_falcon` | `outputs/results.json` `falcon_restarts.*.sign_attempts` (all 1) | This pack |
| C32 | Falcon medians (pure Python): 512 keygen 5,120.1 ms / sign 32.5 ms / verify 5.0 ms; 1024 keygen 12,695.5 ms / sign 67.0 ms / verify 10.9 ms | MEASURED | `model/run.py` `bench_falcon` | `outputs/timings.json` `/timings/Falcon/*/keygen/median_ms`, `/timings/Falcon/*/sign/median_ms`, `/timings/Falcon/*/verify/median_ms`; `outputs/benchmark.log` | This pack |
| C33 | Falcon signing shows no message-length effect observed across the three probed sizes: 512 32 B 32.5 ms; 1 KB 32.3 ms; 16 KB 32.5 ms (5 repeats of one deterministic message per size) | MEASURED | `model/run.py` `bench_falcon` (message-length probes) | `outputs/timings.json` `/timings/Falcon/Falcon-512/sign/median_ms`, `/timings/Falcon/Falcon-512/sign-1024B/median_ms`, `/timings/Falcon/Falcon-512/sign-16384B/median_ms` | This pack |
| C34 | The vendored Falcon reference verifier (falcon.py @ pinned commit 5145a818) never reads the signature's first byte: a header-byte tamper still verifies. This is a property of the vendored reference verifier only — NOT a property of the Falcon scheme and NOT a demonstrated forgery or production-verifier defect | MEASURED | `model/run.py` `edge_cases` | `outputs/results.json` `edge_cases.falcon_header_byte_tamper_verifies` (true) | This pack; vendored `falcon.py` `verify()` |
| C35 | Trailing padding bits are unauthenticated in the vendored Falcon reference verifier (falcon.py @ pinned commit 5145a818): flipping one bit in EACH of the last 3 bytes of the same Falcon-512 signature still verifies in all three trials (spec section 3.11.1 requires padding bits to be zero). This is a property of the vendored reference verifier only — NOT a property of the Falcon scheme and NOT a demonstrated forgery or production-verifier defect | MEASURED | `model/run.py` `edge_cases` | `outputs/results.json` `edge_cases.falcon_last_byte_tamper_verifies` (true), `edge_cases.falcon_second_last_byte_tamper_verifies` (true), `edge_cases.falcon_third_last_byte_tamper_verifies` (true) | This pack; Falcon spec v1.2, section 3.11.1 |
| C36 | Middle-byte, salt, and message tampers are all rejected by the Falcon verifier | MEASURED | `model/run.py` `edge_cases` | `outputs/results.json` `edge_cases.falcon_middle_byte_tamper_verifies` / `falcon_salt_tamper_verifies` / `falcon_message_tamper_verifies` (all false) | This pack |
| C37 | Falcon's sampling uses binary64 floating-point (`ffsampling_fft` in the vendored code; `ffSampling` in the spec); verification is integer-only | SPEC-DERIVED | `reports/failure-modes.md` section 3.3 | `model/vendor/falcon/falcon.py` (`ffsampling_fft`); `model/vendor/falcon/ffsampling.py` (`ffsampling_fft`); `reports/failure-modes.md` section 3.3 | Falcon spec v1.2, sections 3.10.2 / 4.1 |
| C38 | Falcon security estimates (spec Table 3.3): 512 key-recovery 133 classical / 121 quantum bits, forgery 120 / 108; 1024 key-recovery 273 / 248, forgery 277 / 252 | SPEC-DERIVED | `model/parameters.py` `FALCON_CORE_SVP` | `model/parameters.py` `FALCON_CORE_SVP` (pinned table) | Falcon spec v1.2, Table 3.3 |
| C39 | Falcon-512 is approximately equivalent in classical security to RSA-2048 | SPEC-DERIVED | — | `CITATIONS.md` `roughly equivalent, in classical security terms, to RSA-2048` | falcon-sign.info (Falcon team) |
| C40 | Falcon KAT self-tests pass: "Test Sig KATs: OK" and "Test SamplerZ KATs: OK" (functions `test_unpack_and_sign_KAT` and `test_samplerz_KAT` in `model/kat_selftest.py`) | MEASURED | `model/kat_selftest.py` `test_falcon` | `outputs/kat_selftest.log` Falcon section | Falcon KAT data (tprest/falcon.py upstream) |
| C41 | FIPS 206 publication date | UNTESTABLE | — | No output — open question (see `CITATIONS.md`) | NIST PQC page (no date given) |
| C42 | The Falcon NTRU "collapse regime" (whether random NTRU polynomials with large q collapse to insecure parameters) | UNTESTABLE | — | No output — open question (see `CITATIONS.md`) | Research report (Falcon spec analysis) |

## Cross-scheme comparisons

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C43 | Fastest signer (pure Python, this pack) — complete ranking, primary sign op per set: Falcon-512 32.5 ms; ML-DSA-44 det 60.7 ms (1.9x); Falcon-1024 67.0 ms (2.1x); ML-DSA-65 det 93.8 ms (2.9x); ML-DSA-87 det 102.5 ms (3.2x); SLH-DSA-SHA2-128f 293.2 ms (9.0x); SLH-DSA-SHA2-256f 1,005.9 ms (30.9x); SLH-DSA-SHA2-128s 6,319.9 ms (194.4x); SLH-DSA-SHAKE-128s 6,954.0 ms (213.9x); SLH-DSA-SHA2-256s 10,393.8 ms (319.8x); SLH-DSA-SHA2-192s 11,526.1 ms (354.6x, slowest) | SIMULATED | `model/run.py` (medians compared) | `outputs/timings.json` `/rankings/sign/order`, `/rankings/sign/fastest`, `/rankings/sign/slowest`; `reports/benchmarks.md` section 6 | This pack (computed from measured medians) |
| C44 | Fastest verifier (pure Python, this pack) — complete ranking: Falcon-512 5.0 ms; SLH-DSA-SHA2-128s 6.1 ms; SLH-DSA-SHAKE-128s 6.9 ms; SLH-DSA-SHA2-192s 9.0 ms; Falcon-1024 10.9 ms; SLH-DSA-SHA2-256s 12.8 ms; ML-DSA-44 16.5 ms; SLH-DSA-SHA2-128f 17.6 ms; ML-DSA-65 24.3 ms; SLH-DSA-SHA2-256f 26.3 ms; ML-DSA-87 37.7 ms (slowest) | SIMULATED | `model/run.py` (medians compared) | `outputs/timings.json` `/rankings/verify/order`, `/rankings/verify/fastest`, `/rankings/verify/slowest`; `reports/benchmarks.md` section 6 | This pack (computed from measured medians) |
| C45 | Fastest keygen (pure Python, this pack): SLH-DSA-SHA2-128f 11.9 ms; then ML-DSA-44 14.0 ms; ML-DSA-65 22.4 ms; ML-DSA-87 32.8 ms; SLH-DSA-SHA2-256f 45.2 ms; SLH-DSA-SHA2-256s 719.0 ms; SLH-DSA-SHA2-128s 749.5 ms; SLH-DSA-SHAKE-128s 856.4 ms; SLH-DSA-SHA2-192s 1,134.0 ms; Falcon-512 5,120.1 ms; Falcon-1024 12,695.5 ms (slowest) | SIMULATED | `model/run.py` (medians compared) | `outputs/timings.json` `/rankings/keygen/order`, `/rankings/keygen/fastest`, `/rankings/keygen/slowest`; `reports/benchmarks.md` section 6 | This pack (computed from measured medians) |
| C46 | Smallest signature: Falcon-512 666 B; ML-DSA-44 2,420 B (3.6x larger); SLH-DSA-128s 7,856 B (11.8x); SLH-DSA-256f 49,856 B (74.8x). Smallest public key: SLH-DSA 32 B (category 1); ML-DSA-44 1,312 B (41x); Falcon-512 897 B (28x). Ratios use the spec public-key sizes (Falcon-512 pk 897 B, not measured 896 B) | SIMULATED | `model/run.py` (sizes compared) | `outputs/results.json` `sizes.Falcon-*`; `outputs/sizes_table.txt`; `reports/benchmarks.md` section 6 | This pack (computed from measured sizes) |
| C47 | Published C numbers (comparison only): liboqs ref C ML-DSA-44 sign 0.080 ms, Falcon-512 keygen 6.75 ms / sign 0.220 ms; PQCLEAN SLH-DSA-128s sign 58 ms, 128f 4 ms; production Rust ML-DSA-65 (Graviton4, h33.ai) keygen 0.028 ms / sign 0.072 ms / verify 0.024 ms | SECONDARY-MEASURED | — (named third-party measurements) | `model/parameters.py` `PUBLISHED_C`; `outputs/results.json` `published_c_comparison`; `reports/benchmarks.md` section 5 | liboqs ref C (Calculation journal 2026); PQCLEAN / liboqs 0.10 (cyberseq.io); Falcon team (falcon-sign.info); h33.ai benchmarks |
| C48 | Pure-Python slowdown vs the published C figures: ML-DSA-44 sign ≈ 757x; Falcon-512 sign ≈ 148x; Falcon-512 keygen ≈ 759x; SLH-DSA-128s sign ≈ 109x; SLH-DSA-128f sign ≈ 73x (range 73–759x, computed from full-precision medians) | SIMULATED | `model/run.py` (medians) vs `PUBLISHED_C` | `outputs/timings.json` `/rankings`; `reports/benchmarks.md` section 5 | This pack (computed from measured medians and C47) |
| C49 | On constrained hardware (pqm4): ML-DSA-44 sign ~4M cycles median (~24 ms at 168 MHz); SLH-DSA-128s sign ~9.5B cycles (~56 s) | SECONDARY-MEASURED | — (named third-party measurement) | `reports/benchmarks.md` section 5 | pqm4 summary (via research report) |
| C50 | Rankings per deployment context (release signing: ML-DSA-65 > SLH-DSA-128s > Falcon-512; high-throughput: ML-DSA-44/65 > Falcon-512 > SLH-DSA; constrained: ML-DSA-44 > Falcon-512 > SLH-DSA) | SIMULATED | `model/run.py` + `reports/migration-guide.md` | `reports/migration-guide.md`; `outputs/timings.json`; `outputs/sizes_table.txt` | This pack (ranked recommendations derived from measured inputs) |
| C51 | Harness self-checks: 90 checks PASSED, 0 failed (sizes, attempts, edge cases, timing label, cross-checks) | MEASURED | `model/run.py` `cross_check` + `edge_cases` | `outputs/benchmark.log` `RESULT: all 90 checks PASSED` | This pack |
| C52 | Production (C/Rust) timings on this VM are not measurable under the stdlib-only rule | UNTESTABLE | — | No output — stated limit (see `README.md`) | This pack (methodology constraint) |
| C53 | The ML-DSA-44 category-1-if-RBG<192-bits note | UNTESTABLE | — | No output — open question (see `CITATIONS.md`) | NIST IR 8547 (reported in research; not verified here) |

## How to verify a claim

1. `bash scripts/verify_digests.sh` — every manifest entry must
   verify (exit 0).
2. `python3 scripts/check_claims.py` — every claim-index output
   pointer must resolve (exit 0).
3. `python3 scripts/check_narrative.py` — the committed narrative
   must match the committed timings (exit 0).
4. `bash scripts/clean_reproduce.sh` — fresh temp copy, re-run,
   byte-compare the deterministic outputs (`outputs/results.json`,
   `outputs/sizes_table.txt`) (exit 0).
5. `python3 scripts/mutation_tests.py` — all 8 mutations must be
   DETECTED (exit 0).
6. Look up the claim's output pointer above and read the exact
   key/value or line it names.
