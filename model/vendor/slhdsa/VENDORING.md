# Vendoring — SLH-DSA (FIPS 205)

- Upstream: https://github.com/mlindgren/py-acvp-pqc
- Pinned commit: 9eddd2eae84a8e08053101d0afd1bdc833720b5c (HEAD, cloned 2 Dec 2026)
- Licence: Unlicense (public domain) — see LICENSE
- Files vendored: fips205.py, test_slhdsa.py, kat/ (reduced KAT sets)

## Pre-port SHA-256 (upstream files, before the port)

- fips205.py: e08f664270b574c2a94fe7190f60b5c24ff690b27923ece3f03bdc21bf203821
- test_slhdsa.py: 8bf4327124c78f40fe2c686c9f949341a54d7861521f27a4f4070992188c2893

## Port changes (mechanical, semantics-preserving)

- fips205.py: `from Crypto.Hash import ...` replaced by a stdlib
  hashlib adapter (see the PORT NOTE header in the file). Same
  adapter as fips204.py. No other code changed.
- test_slhdsa.py: module-level `json_path` now resolves relative
  to the file itself and points at the vendored kat/ directory
  instead of the working directory.

## KAT reduction (full upstream json-copy/ is 25 MB; not vendored)

Each testGroup keeps its first 2 tests; expectedResults.json and
internalProjection.json are sliced to the same tcIds. Parameter
sets covered: SLH-DSA-SHA2-128s, SLH-DSA-SHA2-192f,
SLH-DSA-SHAKE-192s, SLH-DSA-SHAKE-256f (keygen); plus 128f, 192s,
256f (siggen/sigver). Sets not covered by KAT vectors are covered
by size assertions in the harness (see reports/benchmarks.md).

### SLH-DSA-keyGen-FIPS205
prompt.json: 4 groups, 8 tests kept
expectedResults.json: 8 tests kept
internalProjection.json: 8 tests kept
### SLH-DSA-sigGen-FIPS205
prompt.json: 10 groups, 20 tests kept
expectedResults.json: 20 tests kept
internalProjection.json: 20 tests kept
### SLH-DSA-sigVer-FIPS205
prompt.json: 5 groups, 10 tests kept
expectedResults.json: 10 tests kept
internalProjection.json: 10 tests kept

## Correctness evidence for the port

Run `python3 model/kat_selftest.py`: the vendored test_slhdsa
module runs its KAT vectors against the ported fips205.py and
must report 0 FAIL. The KAT pass IS the port-equivalence proof.
