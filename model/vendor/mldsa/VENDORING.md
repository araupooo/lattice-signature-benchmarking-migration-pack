# Vendoring — ML-DSA (FIPS 204)

- Upstream: https://github.com/mlindgren/py-acvp-pqc
- Pinned commit: 9eddd2eae84a8e08053101d0afd1bdc833720b5c (HEAD, cloned 2 Dec 2026)
- Licence: Unlicense (public domain) — see LICENSE
- Files vendored: fips204.py, test_mldsa.py, kat/ (reduced KAT sets)

## Pre-port SHA-256 (upstream files, before the port)

- fips204.py: 0b7d3ba452b52f65853f46bf6f937843c2fa6554f1d5d22cc4a2c3f3942480ff
- test_mldsa.py: 5662ee4d2c268fd517c3baaa800b506eaf91155e4269084001d333827051c98f

## Port changes (mechanical, semantics-preserving)

- fips204.py: `from Crypto.Hash import ...` replaced by a stdlib
  hashlib adapter (see the PORT NOTE header in the file). The
  adapter reproduces the PyCryptodome call surface this file uses:
  X.new(data).read(n) for XOFs (streaming, doubling buffer) and
  X.new(data).digest() for fixed hashes. No other code changed.
- test_mldsa.py: module-level `json_path` now resolves relative
  to the file itself and points at the vendored kat/ directory
  instead of the working directory.

## KAT reduction (full upstream json-copy/ is 25 MB; not vendored)

Each testGroup keeps its first 2 tests; expectedResults.json and
internalProjection.json are sliced to the same tcIds. All
parameter sets stay covered (3 ML-DSA sets x keygen/siggen/sigver).

### ML-DSA-keyGen-FIPS204
prompt.json: 3 groups, 6 tests kept
expectedResults.json: 6 tests kept
internalProjection.json: 6 tests kept
### ML-DSA-sigGen-FIPS204
prompt.json: 6 groups, 12 tests kept
expectedResults.json: 12 tests kept
internalProjection.json: 12 tests kept
### ML-DSA-sigVer-FIPS204
prompt.json: 3 groups, 6 tests kept
expectedResults.json: 6 tests kept
internalProjection.json: 6 tests kept

## Correctness evidence for the port

Run `python3 model/kat_selftest.py`: the vendored test_mldsa
module runs its KAT vectors against the ported fips204.py and
must report 0 FAIL. The KAT pass IS the port-equivalence proof.
