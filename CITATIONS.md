# Citations

Every substantive claim in this pack rests on one of the sources
below, or on a measurement recorded in outputs/. Labels used in
reports/claim-index.md:

- **MEASURED** — timed, generated, or read live by this pack on this
  machine (2 Dec 2026), recorded in outputs/.
- **SPEC-DERIVED** — computed directly from a cited primary standard
  (sizes, parameter sets, categories, encoding rules).
- **SECONDARY-MEASURED** — an independent party's published
  measurement, named source and dated.
- **SIMULATED** — model output from pinned inputs under stated
  assumptions.
- **UNTESTABLE** — could not be verified; stated as an open question,
  never as fact.

## Primary standards (fetched 1–2 Dec 2026)

- FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA),
  final, 13 Aug 2024.
  https://csrc.nist.gov/pubs/fips/204/final
  DOI: https://doi.org/10.6028/NIST.FIPS.204
  Used for: ML-DSA parameter sets, sizes (Tables 1–2), categories,
  deterministic vs randomized signing, rejection sampling, RBG
  strength requirements (section 5.4). Errata note on the same page
  (31 Jul 2026): a spreadsheet lists minor issues to be corrected in
  a future revision — the corrected expected signing-attempt figures
  (4.36 / 5.14 / 3.91) come from that errata via Kwiatkowski (below),
  not from printed Table 1 (4.25 / 5.09 / 3.85).
- FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA),
  final, 13 Aug 2024.
  https://csrc.nist.gov/pubs/fips/205/final
  DOI: https://doi.org/10.6028/NIST.FIPS.205
  Used for: SLH-DSA parameter sets and sizes (Table 2, section 11),
  stateless design, FORS / hypertree / WOTS+ structure (sections 5–8),
  the at-most-2^64-signatures-per-key analysis budget.
  The stateless / hash-only properties are the standard's own words:
  the NIST publication page abstract states "This standard specifies
  the stateless hash-based digital signature algorithm (SLH-DSA)"
  (crawled 1 Dec 2026 20:07 UTC). Section 1 (Introduction) describes
  SLH-DSA as a stateless hash-based signature scheme whose security
  rests only on the security of the underlying hash functions; section
  2 (Glossary) defines the scheme's stateless operation (no key state
  is updated between signatures). The 2^64 figure is the analysis
  budget, not a hard limit: the security claims assume at most 2^64
  messages signed per key pair (research report §2.2).
- Falcon specification v1.2, 01 Oct 2020.
  https://falcon-sign.info/falcon.pdf
  Project page: https://falcon-sign.info/
  Used for: Falcon parameter sets and sizes (Table 3.3, section 3.13),
  private-key encoding rules (section 3.11.5), key-generation restart
  conditions (sections 3.8.2, 4.4.2), signing restart (section 2),
  floating-point use (section 4.1), verification algorithm
  (Algorithm 16, section 3.10.2), padding-bits rule (section 3.11.1:
  "the extra padding bits MUST have value zero"), compression
  (section 3.11.2), Core-SVP hardness (Table 3.3). Re-read at build
  time (2 Dec 2026): Table 3.3 values and the section 3.11.5
  encoding rules were verified against the downloaded PDF text.
  The Falcon team (falcon-sign.info) states Falcon-512 is "roughly equivalent, in classical security terms, to RSA-2048" (research report §2.3) — the basis for claim C39.
- NIST Post-Quantum Cryptography project page (FN-DSA status).
  https://csrc.nist.gov/projects/post-quantum-cryptography
  Re-checked at build time, 2 Dec 2026 (page crawled 1 Dec 2026
  18:26 UTC): Falcon "was selected for ongoing standardization;
  that process is underway". No FIPS 206 published as of that date.
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards,
  final, 27 Oct 2026.
  https://csrc.nist.gov/pubs/ir/8547/final
  Used for: FN-DSA status ("NIST is developing a FIPS for a signature
  algorithm derived from Falcon") and the transition timeline context.
- RFC 9964, ML-DSA for JOSE and COSE, May 2026.
  https://datatracker.ietf.org/doc/rfc9964/
  Used for: ML-DSA size cross-check (section 5), the 32-byte
  private-key seed.
- RFC 9909, SLH-DSA for X.509 (cross-check of SLH-DSA sizes).
  https://datatracker.ietf.org/doc/rfc9909/

## Errata / corrections

- Kwiatkowski, "On the Expected Number of Iterations in ML-DSA
  Signing" — corrected expected signing attempts 4.36 / 5.14 / 3.91
  (ML-DSA-44 / -65 / -87), matching an end-to-end measurement to
  within 0.14%; earlier independent computation by Saarinen:
  4.358 / 5.137 / 3.905.
  https://imap.amongbytes.com/posts/rejection-rate-of-mldsa-signing/index.pdf
  Companion benchmarking note:
  https://hdc.amongbytes.com/posts/20260223-mldsa-benchmarking/20260223-mldsa-benchmarking.html
  The printed FIPS 204 Table 1 figures (4.25 / 5.09 / 3.85) account
  for only one of the two rejection points and omit the c.t0 / hint
  checks; the NIST errata spreadsheet (31 Jul 2026) corrects them.

## Vendored implementations (pinned commits, 2 Dec 2026)

- py-acvp-pqc (Markku-Juhani Saarinen), Unlicense.
  https://github.com/mlindgren/py-acvp-pqc
  Pinned commit: 9eddd2eae84a8e08053101d0afd1bdc833720b5c
  Files: fips204.py, fips205.py, test_mldsa.py, test_slhdsa.py,
  json-copy/ KAT vectors (reduced subsets vendored; see
  model/vendor/mldsa/VENDORING.md and
  model/vendor/slhdsa/VENDORING.md).
- tprest/falcon.py (Thomas Prest), MIT.
  https://github.com/tprest/falcon.py
  Pinned commit: 5145a818c9512b4a443507d3375e75dae3076af6
  Files: falcon.py, common.py, encoding.py, ffsampling.py, fft.py,
  fft_constants.py, ntt.py, ntt_constants.py, ntrugen.py, rng.py,
  samplerz.py, scripts/ KAT data. Upstream test.py NOT vendored
  (imports scipy/pandas/matplotlib); its two KAT checks are
  reimplemented in model/kat_selftest.py.

## Secondary measurements (published C timings — comparison only)

- liboqs reference C, x86-64, 32-byte messages, 5,000 iterations.
  Calculation journal 2026.
  https://simadp.com/calculation/article/download/calcv2i1-3/160/4531
  ML-DSA-44 sign 0.08019 ms; ML-DSA-65 sign 0.12638 ms;
  Falcon-512 keygen 6.74992 ms, sign 0.22014 ms.
- Falcon team's reference implementation, Intel i5-8259U 2.3 GHz.
  https://falcon-sign.info/ (performance table)
  Falcon-512: keygen 8.64 ms, ~5,948 signs/s, ~27,933 verifies/s.
  Falcon-1024: keygen 27.45 ms, ~2,913 signs/s, ~13,650 verifies/s.
- PQCLEAN / liboqs 0.10 reference, x86-64.
  https://www.cyberseq.io/academy/pqc-algorithm-benchmarks
  ML-DSA-44 sign 150 µs, verify 87 µs; SLH-DSA-SHA2-128s sign
  58,000 µs, verify 1,200 µs; SLH-DSA-SHA2-128f sign 4,000 µs,
  verify 430 µs.
- ML-DSA-65, production Rust, AWS Graviton4.
  https://h33.ai/benchmarks/dilithium/
  Keygen 28 µs, sign 72 µs, verify 24 µs (median, 32-byte message).
- pqm4, Cortex-M4 (STM32F407 @ 168 MHz), via summary.
  https://quantumsequrity.com/blog/pqc-on-arm-cortex-m
  ML-DSA-44 sign ~4M cycles median; SLH-DSA-128s sign ~9.5B cycles.
- SLH-DSA C implementation benchmarks (independent).
  https://conduition.io/code/fast-slh-dsa/
  SLH-DSA-SHA2-128s keygen 35–65 ms, sign 251–494 ms.

## Secondary analysis (cited where used, labelled as secondary)

- Falcon without floating point (PQShield, CRYPTO 2026 fixed-point work).
  https://pqshield.com/falcon-without-floating-point/
- Falcon and floating point (FPEMU, Algorand deterministic variant).
  https://www.conor.computer/blog/falcon-and-floating-point
- FN-DSA status review, Nov 2026.
  https://www.quantumsecuritydefence.com/insights/fips-206-fn-dsa/
- FIPS 206 field guide.
  https://fieldguide.lamarrlabs.com/FIPS-206-(FN-DSA)
- Falcon / FN-DSA overview; ML-DSA overview.
  https://www.lattices.io/dev/falcon ;
  https://www.lattices.io/dev/dilithium
  ("Dilithium is designed for straightforward constant-time
  implementation.")
- SLH-DSA sizes / SP 800-230 note.
  https://fieldguide.lamarrlabs.com/SLH-DSA-parameter-sets ;
  https://www.cryptagion.io/resources/slh-dsa-fips-205-explained
- SLH-DSA pure-Python timing (128s approx. 6 s).
  https://mojoauth.com/security-guides/generate-keypair-using-sphincs-with-python
- PyCryptodome ML-DSA / SLH-DSA docs (size cross-checks; SP 800-230 note).
  https://www.pycryptodome.org/src/signature/mldsa ;
  https://www.pycryptodome.org/src/public_key/slhdsa
- Size survey (all schemes, with standard/section per figure).
  https://guptadeepak.com/post-quantum-key-and-signature-sizes/
- MDPI ledger performance paper (adaptive repetition method).
  https://www.mdpi.com/2413-4155/8/11/340

## Sources NOT verified in this pack (UNTESTABLE)

- Draft SP 800-230 (Apr 2026), six capped (at most 2^24 signatures)
  SLH-DSA parameter sets: cited from the PyCryptodome SLH-DSA docs
  and NIST CSRC listings; the draft itself was not re-read line by
  line in this pack. Labelled experimental / not final wherever it
  appears.
- NSA CNSA 2.0 FAQ v2.2 (Oct 2026) on SLH-DSA ("not part of CNSA and
  not approved for any use in NSS"): reported via a secondary summary
  (pqctoday.com); the FAQ itself was not re-read in this pack.
- Falcon NTRU "collapse regime": a secondary claim (paragmali.com)
  whose cited paper was not located in this pack.
- SLH-DSA fault-attack leakage during signing: needs a primary
  citation (FIPS 205 or SPHINCS+ fault-attack literature) before
  assertion.
- ML-DSA-44 dropping to category 1 if the RBG offers less than 192
  bits of security: a secondary summary of NIST IR 8547; not
  re-checked against IR 8547 itself in this pack.
