# Vendoring — Falcon (round-3 spec v1.2, pre-standard)

- Upstream: https://github.com/tprest/falcon.py
- Pinned commit: 5145a818c9512b4a443507d3375e75dae3076af6 (HEAD, cloned 2 Dec 2026)
- Licence: MIT — see LICENSE
- Files vendored: falcon.py, common.py, encoding.py,
  ffsampling.py, fft.py, fft_constants.py, ntt.py,
  ntt_constants.py, ntrugen.py, rng.py, samplerz.py,
  scripts/{__init__,sign_KAT,samplerz_KAT512,samplerz_KAT1024}.py,
  README.md (upstream). NOT vendored: test.py (imports scipy /
  pandas / matplotlib via scripts/saga.py — not stdlib-only),
  scripts/saga.py, scripts/parameters.py, scripts/generate_constants.sage,
  makefile, profile_action.py.

## Pre-port SHA-256 (upstream files, before the port)

- common.py: 88cef87540313a81bdcafdc1b2dae66035cd9990e42ef59d327bdf4119bb6b29
- encoding.py: 9a772c39b7b91ebd551c2540a88800c04a81e78dfba2d6a4f4b058b4f13cef7a
- falcon.py: cb5d47cbf1f95e4f0dbecc6833e7205c7df9c138a6c2e4bff96fed0def78576b
- ffsampling.py: b06cb7e1a53d7453561e799ff3604b9d6e45c50cc25d15f16a79ba4ce06f17c6
- fft.py: 7b317d91b039b6d377be6095854a9238a621e728b6e644d84cc6160322c85122
- fft_constants.py: 901fca2b32f2479a1b5ae35f11b33f6ca1d433171c211eccbda9bf3d854a5450
- ntrugen.py: 9eb741de89b388524bbbe0c3d4eb9de9de0a10472ecb16a9a64b3df59b7d3c38
- ntt.py: 0bfdf2c99f4fc7cba1a1cad2c38705251c5a238ec818c89d771e1e8b039ac868
- ntt_constants.py: b050a6bc8df3f7f228f604b9bfc6376c1d1f7f60be8ec0fa5d69c1da9d85dfcc
- rng.py: 4cb4149642871b74c6d643fb4d7f842e20c31e33785fd8c211bc694ed4fecf22
- samplerz.py: a2faafcfa937abbe9143539010449438dbfd29452b5ba2930d317d7f6c6d38e5
- scripts/sign_KAT.py: cbfc06b67b95b82b465541052cbf909ef33c830a4b1d2fe9282829ba0aa608bd

## Port changes (mechanical, semantics-preserving)

- falcon.py: `from numpy import set_printoptions` and its call
  removed (debug printing only; no numpy array is used anywhere
  in the package).
- falcon.py: `from Crypto.Hash import SHAKE256` replaced by the
  stdlib hashlib adapter (see the PORT NOTE header in the file).
- falcon.py: `from beartype import beartype` replaced by a no-op
  identity decorator (see the PORT NOTE comment in the file).
- No other file changed.

## Correctness evidence for the port

Run `python3 model/kat_selftest.py`: it reimplements the two KAT
checks from upstream test.py (test_unpack_and_sign_KAT and
test_samplerz_KAT) against the ported package using the vendored
KAT data in scripts/. Both must report PASS. The KAT pass IS the
port-equivalence proof. Upstream test.py itself is not vendored
because it imports scipy/pandas/matplotlib; the check logic is
copied from test.py with attribution in kat_selftest.py.
