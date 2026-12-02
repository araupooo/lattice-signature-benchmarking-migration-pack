"""Pinned parameter tables for the lattice signature benchmark pack.

Every number here is either read from a cited primary standard
(FIPS 204, FIPS 205, Falcon specification v1.2) or a published
secondary benchmark (labelled as such in reports/benchmarks.md).
The harness asserts the measured values against these tables; a
mismatch fails the run. Nothing here is a live price or a guess.

Sources (full citations in CITATIONS.md):
  ML-DSA sizes/categories: FIPS 204 Tables 1-2 (final, 13 Aug 2024),
    cross-checked against RFC 9964 section 5.
  ML-DSA expected signing attempts: NIST FIPS 204 errata (31 Jul 2026
    spreadsheet) as analysed by Kwiatkowski — 4.36 / 5.14 / 3.91.
    The PRINTED FIPS 204 Table 1 values (4.25 / 5.09 / 3.85) are
    wrong: they account for only one of the two rejection points
    (they omit the c.t0 / hint checks). This pack uses the corrected
    figures and says so everywhere they appear.
  SLH-DSA sizes: FIPS 205 Table 2 (section 11), cross-checked against
    PyCryptodome SLH-DSA docs and RFC 9909.
  Falcon sizes: Falcon specification v1.2, Table 3.3 (section 3.13)
    for public-key and signature bytelengths; private-key bytelengths
    COMPUTED from the section 3.11.5 encoding rules (see
    falcon_spec_sk_size() below) and re-verified against the spec
    text on 2 Dec 2026.
  Published C timings: SECONDARY-MEASURED, see PUBLISHED_C.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# ML-DSA (FIPS 204)
# ---------------------------------------------------------------------------
# param set -> (NIST category, pk bytes, expanded sk bytes, sig bytes)
# Private-key SEED is 32 bytes for every set (RFC 9964); the expanded
# private key sizes below are what keygen_internal returns.
ML_DSA = {
    "ML-DSA-44": {"category": 2, "pk": 1312, "sk_expanded": 2560,
                  "sk_seed": 32, "sig": 2420},
    "ML-DSA-65": {"category": 3, "pk": 1952, "sk_expanded": 4032,
                  "sk_seed": 32, "sig": 3309},
    "ML-DSA-87": {"category": 5, "pk": 2592, "sk_expanded": 4896,
                  "sk_seed": 32, "sig": 4627},
}

# Expected signing attempts (Fiat-Shamir with Aborts rejection loop).
# Errata-corrected values; printed FIPS 204 Table 1 values shown for
# contrast so a verifier checking Table 1 alone can see the difference
# is deliberate and cited, not an error.
ML_DSA_ATTEMPTS_ERRATA = {
    "ML-DSA-44": 4.36,
    "ML-DSA-65": 5.14,
    "ML-DSA-87": 3.91,
}
ML_DSA_ATTEMPTS_PRINTED_TABLE1 = {
    "ML-DSA-44": 4.25,
    "ML-DSA-65": 5.09,
    "ML-DSA-87": 3.85,
}
# Acceptance probabilities printed in FIPS 204 Table 1 (1 / attempts,
# printed values): 23.50% / 19.63% / 25.96%.
ML_DSA_ACCEPTANCE_PRINTED = {
    "ML-DSA-44": 0.2350,
    "ML-DSA-65": 0.1963,
    "ML-DSA-87": 0.2596,
}

# ---------------------------------------------------------------------------
# SLH-DSA (FIPS 205)
# ---------------------------------------------------------------------------
# param set -> (NIST category, n, pk bytes, sk bytes, sig bytes)
# pk = 2n bytes (PK.seed, PK.root); sk = 4n bytes (SK.seed, SK.prf,
# PK.seed, PK.root). SHA2 and SHAKE variants of a set have identical
# sizes (FIPS 205 Table 2).
SLH_DSA = {
    "SLH-DSA-SHA2-128s":   {"category": 1, "n": 16, "pk": 32, "sk": 64,
                            "sig": 7856},
    "SLH-DSA-SHAKE-128s":  {"category": 1, "n": 16, "pk": 32, "sk": 64,
                            "sig": 7856},
    "SLH-DSA-SHA2-128f":   {"category": 1, "n": 16, "pk": 32, "sk": 64,
                            "sig": 17088},
    "SLH-DSA-SHAKE-128f":  {"category": 1, "n": 16, "pk": 32, "sk": 64,
                            "sig": 17088},
    "SLH-DSA-SHA2-192s":   {"category": 3, "n": 24, "pk": 48, "sk": 96,
                            "sig": 16224},
    "SLH-DSA-SHAKE-192s":  {"category": 3, "n": 24, "pk": 48, "sk": 96,
                            "sig": 16224},
    "SLH-DSA-SHA2-192f":   {"category": 3, "n": 24, "pk": 48, "sk": 96,
                            "sig": 35664},
    "SLH-DSA-SHAKE-192f":  {"category": 3, "n": 24, "pk": 48, "sk": 96,
                            "sig": 35664},
    "SLH-DSA-SHA2-256s":   {"category": 5, "n": 32, "pk": 64, "sk": 128,
                            "sig": 29792},
    "SLH-DSA-SHAKE-256s":  {"category": 5, "n": 32, "pk": 64, "sk": 128,
                            "sig": 29792},
    "SLH-DSA-SHA2-256f":   {"category": 5, "n": 32, "pk": 64, "sk": 128,
                            "sig": 49856},
    "SLH-DSA-SHAKE-256f":  {"category": 5, "n": 32, "pk": 64, "sk": 128,
                            "sig": 49856},
}
# NOTE on naming: the parameter-set names above are exactly the names
# used by the vendored fips205.py (SLH_DSA_PARAMS). The FIPS 205 names
# are the same strings. The two hash families of a set have identical
# sizes, so the table lists both spellings.
SLH_DSA_TIMED = ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
                 "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s",
                 "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s"]

# ---------------------------------------------------------------------------
# Falcon (specification v1.2, round 3; FIPS 206 NOT published as of
# 2 Dec 2026 — re-checked on the NIST PQC project page at build time)
# ---------------------------------------------------------------------------
# param set -> (NIST level, n, q, sigma, floor(beta^2), pk bytes,
#               sig bytes, sk bytes)
# pk/sig from spec Table 3.3 (section 3.13). sk bytes COMPUTED from the
# section 3.11.5 encoding (see falcon_spec_sk_size); the spec text does
# not print the totals as numbers.
FALCON = {
    "Falcon-512":  {"level": 1, "n": 512, "q": 12289,
                    "sigma": 165.736617183, "beta2_floor": 34034726,
                    "pk": 897, "sig": 666, "sk": 1281},
    "Falcon-1024": {"level": 5, "n": 1024, "q": 12289,
                    "sigma": 168.388571447, "beta2_floor": 70265242,
                    "pk": 1793, "sig": 1280, "sk": 2305},
}


def falcon_spec_sk_size(n: int) -> int:
    """Private-key bytelength from Falcon spec section 3.11.5.

    Encoding: 1 header byte, then f, g, F in that order (G is
    recomputed on load from the NTRU equation, so it is not stored).
    Coefficient bit-widths: f and g use 6 bits each at n=512 and
    5 bits each at n=1024; F uses 8 bits each at every degree.
    n=512:  1 + (512*6 + 512*6 + 512*8) / 8 = 1 + 1280 = 1281.
    n=1024: 1 + (1024*5 + 1024*5 + 1024*8) / 8 = 1 + 2304 = 2305.
    """
    if n == 512:
        fg_bits = 6
    elif n == 1024:
        fg_bits = 5
    else:
        raise ValueError(f"no spec bit-width rule for n={n}")
    bits = n * fg_bits + n * fg_bits + n * 8
    assert bits % 8 == 0
    return 1 + bits // 8


# Falcon-512 is "roughly equivalent, in classical security terms, to
# RSA-2048" (falcon-sign.info). Core-SVP hardness (spec Table 3.3):
# 512: key-recovery 133 classical / 121 quantum; forgery 120 / 108.
# 1024: key-recovery 273 / 248; forgery 277 / 252.
FALCON_CORE_SVP = {
    "Falcon-512":  {"key_recovery": (133, 121), "forgery": (120, 108)},
    "Falcon-1024": {"key_recovery": (273, 248), "forgery": (277, 252)},
}

# ---------------------------------------------------------------------------
# Published C timings (SECONDARY-MEASURED — named source, dated).
# These are NOT pack measurements. They exist only as comparison
# context in a separate table; the pack never compares a pure-Python
# number against a C number as if they were the same kind of
# measurement. All figures in milliseconds.
# ---------------------------------------------------------------------------
PUBLISHED_C = {
    # liboqs reference C, x86-64, 32-byte messages, 5,000 iterations.
    # Calculation journal 2026 (simadp.com).
    "liboqs_ref_2026": {
        "ML-DSA-44":  {"keygen_ms": 0.03075, "sign_ms": 0.08019,
                       "verify_ms": 0.02803},
        "ML-DSA-65":  {"keygen_ms": 0.04961, "sign_ms": 0.12638,
                       "verify_ms": 0.04743},
        "Falcon-512": {"keygen_ms": 6.74992, "sign_ms": 0.22014,
                       "verify_ms": 0.04794},
    },
    # Falcon team's reference implementation, Intel i5-8259U 2.3 GHz,
    # falcon-sign.info performance table.
    "falcon_team_i5_8259u": {
        "Falcon-512":  {"keygen_ms": 8.64, "sign_ms": 0.168,
                        "verify_ms": 0.036},
        "Falcon-1024": {"keygen_ms": 27.45, "sign_ms": 0.343,
                        "verify_ms": 0.073},
    },
    # PQCLEAN / liboqs 0.10 reference, x86-64, via cyberseq.io.
    "pqclean_liboqs_0_10": {
        "ML-DSA-44":       {"sign_ms": 0.150, "verify_ms": 0.087},
        "ML-DSA-65":       {"sign_ms": 0.200, "verify_ms": 0.120},
        "ML-DSA-87":       {"sign_ms": 0.280, "verify_ms": 0.178},
        "SLH-DSA-SHA2-128s": {"sign_ms": 58.0, "verify_ms": 1.2},
        "SLH-DSA-SHA2-128f": {"sign_ms": 4.0, "verify_ms": 0.43},
    },
    # Production Rust ML-DSA-65, AWS Graviton4, 32-byte messages,
    # 1M samples, median. h33.ai/benchmarks/dilithium/.
    "production_rust_graviton4_h33": {
        "ML-DSA-65": {"keygen_ms": 0.028, "sign_ms": 0.072,
                      "verify_ms": 0.024},
    },
}

# ---------------------------------------------------------------------------
# Standardization status (checked live at build time, 2 Dec 2026)
# ---------------------------------------------------------------------------
STATUS = {
    "ML-DSA":  "Final — FIPS 204, 13 Aug 2024",
    "SLH-DSA": "Final — FIPS 205, 13 Aug 2024",
    "Falcon":  "Draft — FIPS 206 (FN-DSA) NOT published as of 2 Dec 2026; "
               "NIST PQC project page: Falcon 'was selected for ongoing "
               "standardization; that process is underway'.",
}

# ---------------------------------------------------------------------------
# Benchmark methodology (stated up front; see reports/benchmarks.md)
# ---------------------------------------------------------------------------
METHOD = {
    # NOTE: the label below is the VALUE being checked. The required
    # literal lives independently in model/run.py
    # (REQUIRED_TIMING_LABEL); model/run.py cross-checks this value
    # against it, so a change here cannot silently redefine what the
    # label means.
    "timing_label": "pure-Python reference-model timing, NOT production performance",
    "message_sizes": [32, 1024, 16384],
    # Repetition counts are FIXED per operation (see
    # reports/benchmarks.md section 1), never derived from a
    # wall-clock probe: ML-DSA keygen 100, signing 20, verification
    # 20; SLH-DSA keygen 3 (`f` sets) / 1 (`s` sets), signing 1-10
    # by set, verification 5; Falcon keygen 2, signing 20,
    # verification 20; message-length probes 5 (ML-DSA, Falcon)
    # / 3 (SLH-DSA).
    "repetitions": "fixed per operation (see reports/benchmarks.md)",
    "deterministic_seed": "lattice-signature-benchmark-v1",
    "determinism_note": "All randomness in the measured runs comes from "
        "a seeded deterministic stream (SHAKE-256 counter stream), so "
        "results reproduce byte-for-byte. ML-DSA and SLH-DSA take "
        "explicit seeds; Falcon's urandom sources are replaced by the "
        "seeded stream before the vendored modules are imported.",
}

# Environment of the ORIGINAL committed run (2 Dec 2026), for the
# record only. These strings describe the machine that produced the
# committed outputs/; they are documentation, NOT live values, and
# must never be copied into a fresh run's outputs — a fresh run
# collects its own live environment into outputs/provenance.json
# (see model/run.py collect_provenance). Copying these constants
# into regenerated outputs would misidentify the new machine.
ORIGINAL_RUN = {
    "machine": "AMD EPYC 9D25, 4 vCPUs, ~8 GB RAM (this VM)",
    "python": "CPython 3.12.3",
    "openssl": "3.0.13 (no post-quantum algorithms; PQ arrived in 3.5)",
}
