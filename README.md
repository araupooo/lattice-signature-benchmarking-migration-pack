# Lattice Signature Benchmarking and Migration Evidence Pack

A public, commit-pinned comparison of ML-DSA, SLH-DSA, and Falcon
for release signing, high-throughput protocol signing, and
constrained deployments.

## What this pack contains

- **Measured benchmarks** (pure-Python reference-model timings,
  NOT production performance) for all 3 ML-DSA parameter sets,
  6 SLH-DSA parameter sets timed live (12 sized), and both Falcon
  parameter sets, with sizes for all 17 parameter sets.
- **Source-cited failure-mode and side-channel analysis** for each
  scheme, including edge cases measured against the vendored
  reference implementations (Falcon header/padding handling,
  ML-DSA truncated-signature behaviour, SLH-DSA short-seed
  behaviour).
- **A ranked migration guide** per deployment context, with
  explicit trade-offs.
- **A claim-to-evidence index** (`reports/claim-index.md`) in
  which every claim carries a label — MEASURED, SPEC-DERIVED,
  SECONDARY-MEASURED, SIMULATED, or UNTESTABLE — and a pointer
  to the output that actually contains it.
- **SHA-256 manifests** (three: deterministic root + per-outputs
  + snapshot manifest for the committed non-deterministic
  artifacts — see `MANIFESTS.md`) and a **reproduction script**;
  a fresh clone re-runs the whole pack in GitHub Actions
  (`.github/workflows/reproduce.yml`).

## Method

The harness is standard-library-only Python (`python3`, no
pip installs at reproduce time). The three vendored
implementations are the upstream pure-Python reference code at
pinned commits (see each `model/vendor/*/VENDORING.md`), ported
mechanically to `hashlib` where the upstream used
`Crypto.Hash`. The port is validated against the included reduced
KAT subsets (`model/kat_selftest.py`, log in
`outputs/kat_selftest.log`): ML-DSA 6 keygen / 6 siggen /
6 sigver checks (6 SKIP, non-deterministic siggen vectors);
SLH-DSA 8 keygen / 20 siggen / 10 sigver checks; Falcon "Test Sig
KATs: OK" and "Test SamplerZ KATs: OK" (functions
`test_unpack_and_sign_KAT` and `test_samplerz_KAT`, adapted from
the upstream tests — see `model/kat_selftest.py`). Reused
upstream tests are the ML-DSA/SLH-DSA KAT vectors from
py-acvp-pqc; the Falcon checks are adapted/reimplemented
harness checks around the upstream KAT data.

All randomness in the measured runs comes from a seeded
deterministic stream (SHAKE-256 counter stream, seed
`lattice-signature-benchmark-v1`), so the deterministic
outputs reproduce byte-for-byte. Wall-clock values do not
reproduce and are recorded in `outputs/timings.json`.

## Reproduce

```bash
bash scripts/run_all.sh        # KAT self-tests, benchmarks, manifests, mutation tests
bash scripts/verify_digests.sh # verify every manifest entry
bash scripts/clean_reproduce.sh # fresh temp copy, re-run, byte-compare deterministic outputs
python3 scripts/mutation_tests.py # expect all mutations detected
```

## Contents

- `model/` — harness (`run.py`), pinned tables (`parameters.py`),
  KAT self-tests (`kat_selftest.py`), vendored implementations
  (`vendor/`).
- `outputs/` — unedited logs, `results.json`, `sizes_table.txt`,
  `timings.json`, SHA-256 manifests.
- `reports/` — `benchmarks.md`, `failure-modes.md`,
  `migration-guide.md`, `claim-index.md`.
- `scripts/` — reproduction and verification tooling.
- `CITATIONS.md` — every source, with status and verification
  date.
- `index.html` — rendered findings page.

## Limits (read before relying on this pack)

- All timings are pure-Python reference-model timings. Production
  (C/Rust) timings are cited as SECONDARY-MEASURED from named
  sources, never measured here.
- Falcon is pre-standard: FIPS 206 was not published as of
  2 Dec 2026. The pack benchmarks the Falcon v1.2 spec code,
  not a final standard.
- The vendored implementations are reference code — not
  constant-time, not FIPS-validated, not for production.
  Treat every measured finding as a property of the reference
  code, not of a production implementation.
- A fresh-clone CI re-run re-measures wall clocks; the timing
  figures in `reports/benchmarks.md` are those of the run that
  produced the committed `outputs/timings.json`.

## Licences

- Pack code (harness, scripts, reports): MIT (`LICENSE`).
- Vendored `model/vendor/mldsa` and `model/vendor/slhdsa`
  (py-acvp-pqc): Unlicense — see their `LICENSE` files.
- Vendored `model/vendor/falcon` (tprest/falcon.py): MIT — see
  its `LICENSE` file.
