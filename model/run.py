"""Run the lattice signature benchmarks and write outputs.

Usage: python3 model/run.py <output-dir>
  Writes <output-dir>/results.json (deterministic facts only),
  <output-dir>/sizes_table.txt, <output-dir>/timings.json
  (wall-clock measurements + rankings derived from them — NOT
  deterministic, integrity-pinned only by the snapshot manifest;
  see MANIFESTS.md) and <output-dir>/provenance.json (live-collected
  environment of the run that produced these outputs — never
  byte-compared across runs).
  Prints the full benchmark log to stdout (captured unedited by
  scripts/run_all.sh into outputs/benchmark.log).

Exit code: 0 iff every benchmark ran and every fail-closed check
passed; 1 otherwise. A passing exit means the checks passed, not
merely that the script ran.

Standard library only. Deterministic except for wall-clock timings:
all randomness in the measured runs comes from a seeded deterministic
stream (SHAKE-256 counter stream) installed as os.urandom BEFORE the
vendored modules are imported, so ML-DSA/SLH-DSA seeds and Falcon's
urandom sources all draw from it in a fixed order. Timings are the
only non-deterministic values and live only in timings.json and the
printed log — never in results.json.

Timing label (on every timing reported): pure-Python reference-model
timing, NOT production performance.

Percentile estimator: _stats uses nearest-rank empirical quantiles
(p90 = sample[ceil(0.9*n)-1], p99 = sample[ceil(0.99*n)-1]). At the
n used here the p99 is the sample maximum for n<100 and the
second-largest sample at n=100; p90/p99
are DESCRIPTIVE ONLY — they describe the observed samples, they are
not population percentile estimates and must never be quoted as a
production tail budget. See reports/benchmarks.md section 1.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import ssl
import statistics
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True

# ---------------------------------------------------------------------------
# Deterministic randomness FIRST: patch os.urandom before importing any
# vendored module, so their `from os import urandom` bindings and
# default arguments capture this stream, not the OS RNG.
# ---------------------------------------------------------------------------
_DET_SEED = b"lattice-signature-benchmark-v1"


class _DeterministicUrandom:
    """SHAKE-256 counter stream; deterministic in call order."""

    def __init__(self, seed: bytes):
        self._seed = seed
        self._counter = 0

    def __call__(self, n: int) -> bytes:
        out = hashlib.shake_256(
            self._seed + self._counter.to_bytes(8, "big")).digest(n)
        self._counter += 1
        return out


os.urandom = _DeterministicUrandom(_DET_SEED)  # type: ignore[assignment]

PACK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PACK))
sys.path.insert(0, str(PACK / "model" / "vendor" / "mldsa"))
sys.path.insert(0, str(PACK / "model" / "vendor" / "slhdsa"))
sys.path.insert(0, str(PACK / "model" / "vendor" / "falcon"))

from model import parameters as P  # noqa: E402
from fips204 import ML_DSA  # noqa: E402
from fips205 import (  # noqa: E402
    SLH_DSA_PARAMS,
    param_keygen as slh_keygen,
    param_sign as slh_sign,
    param_verify as slh_verify,
)
import ntrugen  # noqa: E402
from falcon import Falcon  # noqa: E402

TIMING_LABEL = P.METHOD["timing_label"]
# The required label literal, defined HERE in the checker — never
# imported from parameters.py. The METHOD table is the data being
# checked; if the required literal lived in the same file, a mutated
# parameter source could redefine the literal and agree with itself.
# cross_check asserts BOTH the committed results and the METHOD table
# against this literal, so neither a flipped parameter nor a flipped
# recorded label can pass silently.
REQUIRED_TIMING_LABEL = ("pure-Python reference-model timing, NOT "
                         "production performance")
MSG_32 = b"benchmark message 32 bytes......"  # exactly 32 bytes


def msg_of_size(n: int) -> bytes:
    base = b"benchmark-message:"
    return (base * (n // len(base) + 1))[:n]


# ---------------------------------------------------------------------------
# Fail-closed check plumbing
# ---------------------------------------------------------------------------
CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append((name, bool(ok), detail))
    print(f"  {'PASS' if ok else 'FAIL'} {name}"
          + (f": {detail}" if detail else ""))
    return bool(ok)


def check_parameter_tables() -> bool:
    """Pure checks on the pinned tables (no crypto operations)."""
    ok = True
    for name, row in sorted(P.FALCON.items()):
        computed = P.falcon_spec_sk_size(row["n"])
        ok &= check(f"tables/falcon-sk-size-{name}",
                    computed == row["sk"],
                    f"spec 3.11.5 computation gives {computed} B, "
                    f"table says {row['sk']} B")
    for name, row in sorted(P.SLH_DSA.items()):
        ok &= check(f"tables/slhdsa-pk-2n-{name}",
                    row["pk"] == 2 * row["n"],
                    f"pk {row['pk']} B == 2n")
        ok &= check(f"tables/slhdsa-sk-4n-{name}",
                    row["sk"] == 4 * row["n"],
                    f"sk {row['sk']} B == 4n")
    for name, row in sorted(P.ML_DSA.items()):
        ok &= check(f"tables/mldsa-seed-32-{name}",
                    row["sk_seed"] == 32, "seed is 32 bytes (RFC 9964)")
    return ok


# ---------------------------------------------------------------------------
# Timing helpers
# ---------------------------------------------------------------------------
def _stats(samples_ms: list[float]) -> dict:
    """Nearest-rank empirical quantiles of the samples.

    p90 = sample[ceil(0.9*n)-1], p99 = sample[ceil(0.99*n)-1]
    (0-based). The p99 is the sample maximum for n<100 and the
    second-largest sample at n=100;
    p90/p99 are DESCRIPTIVE ONLY — observed-sample summaries, not
    population percentile estimates. See the module docstring.
    """
    samples = sorted(samples_ms)
    n = len(samples)
    return {
        "reps": n,
        "median_ms": round(statistics.median(samples), 3),
        "p90_ms": round(samples[max(0, math.ceil(0.9 * n) - 1)], 3),
        "p99_ms": round(samples[max(0, math.ceil(0.99 * n) - 1)], 3),
        "max_ms": round(samples[-1], 3),
        "min_ms": round(samples[0], 3),
        "samples_ms": [round(s, 3) for s in samples],
    }


def collect_provenance() -> dict:
    """Live-collected environment of THIS run. Nothing here is a
    pinned constant: a fresh run on another machine records its own
    values. This file is snapshot-hashed, never byte-compared."""
    try:
        mem_bytes = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
        mem_gb = round(mem_bytes / (1024 ** 3), 1)
    except (ValueError, OSError, AttributeError):
        mem_gb = None
    return {
        "python": sys.version.split()[0],
        "python_full": sys.version,
        "platform": platform.platform(),
        "machine_arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "memory_gb": mem_gb,
        "openssl": ssl.OPENSSL_VERSION,
        "original_run": dict(P.ORIGINAL_RUN),
        "note": "Live values describe the run that produced this "
                "provenance file. 'original_run' records the machine "
                "that produced the committed 2 Dec 2026 snapshot, "
                "for the record only.",
    }


def timed(fn, reps: int) -> list[float]:
    """Run fn() `reps` times; return per-rep seconds."""
    out = []
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t0)
    return out


# Repetition counts are FIXED per operation (see reports/benchmarks.md
# section 1). They must never be derived from a wall-clock probe:
# a timing-derived count makes the timing structure itself
# non-reproducible, which the clean-room check (exact rep counts)
# would rightly fail. ML-DSA keygen: 100 reps (~1.5-3.5 s total).
MLDSA_KEYGEN_REPS = 100


# ---------------------------------------------------------------------------
# Attempt / restart counting (monkeypatched wrappers; vendored code
# itself is not modified)
# ---------------------------------------------------------------------------
class _Counter:
    def __init__(self):
        self.n = 0

    def reset(self):
        self.n = 0


_MLDSA_ATTEMPTS = _Counter()
_FALCON_NTRUGEN = _Counter()
_FALCON_SAMPLE = _Counter()

_orig_expand_mask = ML_DSA.expand_mask


def _counting_expand_mask(self, rho, mu):
    _MLDSA_ATTEMPTS.n += 1
    return _orig_expand_mask(self, rho, mu)


ML_DSA.expand_mask = _counting_expand_mask

_orig_gen_poly = ntrugen.gen_poly


def _counting_gen_poly(n):
    _FALCON_NTRUGEN.n += 1
    return _orig_gen_poly(n)


ntrugen.gen_poly = _counting_gen_poly

_orig_sample_preimage = Falcon.__sample_preimage__


def _counting_sample_preimage(self, *args, **kwargs):
    _FALCON_SAMPLE.n += 1
    return _orig_sample_preimage(self, *args, **kwargs)


Falcon.__sample_preimage__ = _counting_sample_preimage


# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------
def bench_mldsa(timings: dict, sizes: dict) -> dict:
    print("--- ML-DSA (FIPS 204) ---")
    attempts: dict[str, dict] = {}
    for name in sorted(P.ML_DSA):
        m = ML_DSA(name)
        xi = bytes(range(32))
        reps = MLDSA_KEYGEN_REPS
        samples = timed(lambda: m.keygen_internal(xi, name), reps)
        pk, sk = m.keygen_internal(xi, name)
        timings.setdefault("ML-DSA", {})[name] = {}
        timings["ML-DSA"][name]["keygen"] = _stats(
            [s * 1000 for s in samples])
        print(f"  {name} keygen: median "
              f"{timings['ML-DSA'][name]['keygen']['median_ms']} ms "
              f"(n={reps}, {TIMING_LABEL})")
        sizes[name] = {"pk": len(pk), "sk": len(sk)}
        # Signing: 20 fixed messages, deterministic + fixed-rnd, with
        # attempt counts. One fresh signature kept for verify timing.
        sig = None
        attempts[name] = {}
        for mode, rnd in (("det", b"\x00" * 32),
                          ("fixed-rnd", b"\x01" * 32)):
            att: list[int] = []
            sign_samples = []
            for i in range(20):
                msg = b"bench-msg-%02d" % i + b"." * 20  # 32 bytes
                _MLDSA_ATTEMPTS.reset()
                t0 = time.perf_counter()
                s = m.sign_internal(sk, msg, rnd, name)
                sign_samples.append((time.perf_counter() - t0) * 1000)
                att.append(_MLDSA_ATTEMPTS.n)
                if mode == "det" and i == 0:
                    sig = s
            timings["ML-DSA"][name][f"sign-{mode}"] = _stats(sign_samples)
            attempts[name][mode] = {
                "n": 20,
                "attempts": att,
                "mean": round(statistics.mean(att), 2),
                "min": min(att),
                "max": max(att),
                "errata_expected": P.ML_DSA_ATTEMPTS_ERRATA[name],
                "printed_table1": P.ML_DSA_ATTEMPTS_PRINTED_TABLE1[name],
            }
            print(f"  {name} sign-{mode}: median "
                  f"{timings['ML-DSA'][name][f'sign-{mode}']['median_ms']} ms, "
                  f"attempts mean {attempts[name][mode]['mean']} "
                  f"(errata {P.ML_DSA_ATTEMPTS_ERRATA[name]}, "
                  f"printed Table 1 "
                  f"{P.ML_DSA_ATTEMPTS_PRINTED_TABLE1[name]}, "
                  f"{TIMING_LABEL})")
        assert sig is not None
        sizes[name]["sig"] = len(sig)
        # Message-length effect (ML-DSA-65 only). One fixed message
        # per size, 5 reps each: a workload observation, NOT an
        # isolated hashing-cost measurement — the attempt count per
        # probe sign is recorded alongside, because signing latency
        # also varies with the rejection count of that message.
        if name == "ML-DSA-65":
            for size in (1024, 16384):
                msg = msg_of_size(size)
                probe_attempts: list[int] = []
                probe_samples = []
                for _ in range(5):
                    _MLDSA_ATTEMPTS.reset()
                    t0 = time.perf_counter()
                    m.sign_internal(sk, msg, b"\x00" * 32, name)
                    probe_samples.append((time.perf_counter() - t0) * 1000)
                    probe_attempts.append(_MLDSA_ATTEMPTS.n)
                timings["ML-DSA"][name][f"sign-det-{size}B"] = _stats(
                    probe_samples)
                timings["ML-DSA"][name][f"sign-det-{size}B"]["attempts"] = \
                    probe_attempts
                print(f"  {name} sign-det {size}B message: median "
                      f"{timings['ML-DSA'][name][f'sign-det-{size}B']['median_ms']} ms "
                      f"(n=5, attempts per sign {probe_attempts}, "
                      f"{TIMING_LABEL})")
        # Verify timing (20 reps, one signature).
        msg0 = b"bench-msg-00" + b"." * 20
        samples = timed(
            lambda: m.verify_internal(pk, msg0, sig, name), 20)
        timings["ML-DSA"][name]["verify"] = _stats(
            [s * 1000 for s in samples])
        print(f"  {name} verify: median "
              f"{timings['ML-DSA'][name]['verify']['median_ms']} ms "
              f"({TIMING_LABEL})")
        ok = m.verify_internal(pk, msg0, sig, name)
        check(f"mldsa/verify-roundtrip-{name}", ok is True,
              "sign then verify accepts")
    return attempts


def bench_slhdsa(timings: dict, sizes: dict) -> None:
    print("--- SLH-DSA (FIPS 205) ---")
    timings.setdefault("SLH-DSA", {})
    # Full size assertions for ALL 12 sets (keygen + sign + verify
    # once each). Timed sets get the fuller treatment below.
    for name in sorted(P.SLH_DSA):
        n = P.SLH_DSA[name]["n"]
        seed = bytes([i % 256 for i in range(n)])
        pk, sk = slh_keygen(seed, seed, seed, name)
        sig = slh_sign(MSG_32, sk, None, name)
        ok = slh_verify(MSG_32, sig, pk, name)
        sizes[name] = {"pk": len(pk), "sk": len(sk), "sig": len(sig)}
        check(f"slhdsa/size-assert-{name}",
              len(pk) == P.SLH_DSA[name]["pk"]
              and len(sk) == P.SLH_DSA[name]["sk"]
              and len(sig) == P.SLH_DSA[name]["sig"]
              and ok is True,
              f"pk {len(pk)} sk {len(sk)} sig {len(sig)} "
              f"(table {P.SLH_DSA[name]['pk']}/{P.SLH_DSA[name]['sk']}/"
              f"{P.SLH_DSA[name]['sig']}), verify {ok}")
    # Timed sets.
    sign_reps = {"SLH-DSA-SHA2-128s": 2, "SLH-DSA-SHA2-128f": 10,
                 "SLH-DSA-SHA2-192s": 1, "SLH-DSA-SHA2-256s": 1,
                 "SLH-DSA-SHA2-256f": 3, "SLH-DSA-SHAKE-128s": 2}
    for name in P.SLH_DSA_TIMED:
        n = P.SLH_DSA[name]["n"]
        seed = bytes([i % 256 for i in range(n)])
        # Fixed by parameter set, NOT by a wall-clock probe: the `f`
        # sets have fast keygen (3 reps), the `s` sets slow keygen
        # (1 rep). A timing-derived count would make the timing
        # structure non-reproducible.
        reps = 3 if name.endswith("f") else 1
        samples = timed(lambda: slh_keygen(seed, seed, seed, name), reps)
        pk, sk = slh_keygen(seed, seed, seed, name)
        timings["SLH-DSA"][name] = {}
        timings["SLH-DSA"][name]["keygen"] = _stats(
            [s * 1000 for s in samples])
        print(f"  {name} keygen: median "
              f"{timings['SLH-DSA'][name]['keygen']['median_ms']} ms "
              f"(n={reps}, {TIMING_LABEL})")
        reps = sign_reps[name]
        sign_samples = []
        sig = None
        last_msg = None
        for i in range(reps):
            msg = b"bench-msg-%02d" % i + b"." * 20
            last_msg = msg
            t0 = time.perf_counter()
            sig = slh_sign(msg, sk, None, name)
            sign_samples.append((time.perf_counter() - t0) * 1000)
        assert sig is not None and last_msg is not None
        timings["SLH-DSA"][name]["sign"] = _stats(sign_samples)
        print(f"  {name} sign: median "
              f"{timings['SLH-DSA'][name]['sign']['median_ms']} ms "
              f"(n={reps}, {TIMING_LABEL})")
        samples = timed(lambda: slh_verify(last_msg, sig, pk, name), 5)
        timings["SLH-DSA"][name]["verify"] = _stats(
            [s * 1000 for s in samples])
        print(f"  {name} verify: median "
              f"{timings['SLH-DSA'][name]['verify']['median_ms']} ms "
              f"({TIMING_LABEL})")
        # Message-length effect (128f only).
        if name == "SLH-DSA-SHA2-128f":
            for size in (1024, 16384):
                msg = msg_of_size(size)
                samples = timed(lambda: slh_sign(msg, sk, None, name), 3)
                timings["SLH-DSA"][name][f"sign-{size}B"] = _stats(
                    [s * 1000 for s in samples])
                print(f"  {name} sign {size}B message: median "
                      f"{timings['SLH-DSA'][name][f'sign-{size}B']['median_ms']} ms "
                      f"(n=3, {TIMING_LABEL})")


def bench_falcon(timings: dict, sizes: dict) -> dict:
    print("--- Falcon (spec v1.2, pre-standard) ---")
    timings.setdefault("Falcon", {})
    restarts: dict[str, dict] = {}
    for n in (512, 1024):
        name = f"Falcon-{n}"
        f = Falcon(n)
        # NTRUGen candidate attempts: ntru_gen() calls gen_poly()
        # EXACTLY twice per candidate iteration (f and g; see
        # model/vendor/falcon/ntrugen.py ntru_gen loop), so
        # keygen_attempts = gen_poly_calls // 2, and the evenness
        # assertion below fails closed if that mapping ever breaks.
        # Restarts = attempts - 1 (the final attempt succeeds).
        keygen_attempts = []
        keygen_restarts = []
        gen_poly_calls = []
        keygen_samples = []
        for _ in range(2):
            _FALCON_NTRUGEN.reset()
            t0 = time.perf_counter()
            sk, vk = f.keygen()
            keygen_samples.append((time.perf_counter() - t0) * 1000)
            calls = _FALCON_NTRUGEN.n
            assert calls % 2 == 0, (
                f"gen_poly calls per keygen must be even (2 per NTRUGen "
                f"candidate iteration), got {calls}")
            gen_poly_calls.append(calls)
            keygen_attempts.append(calls // 2)
            keygen_restarts.append(calls // 2 - 1)
        timings.setdefault("Falcon", {}).setdefault(name, {})["keygen"] = \
            _stats(keygen_samples)
        # vk from falcon.py is the raw polynomial serialisation WITHOUT
        # the spec section 3.11.4 header byte: 896 B, not the spec's 897.
        sizes[name] = {"pk_measured": len(vk),
                       "pk_spec": P.FALCON[name]["pk"],
                       "sk_pack": len(f.pack_sk(sk)),
                       "sk_spec": P.FALCON[name]["sk"]}
        print(f"  {name} keygen: median "
              f"{timings['Falcon'][name]['keygen']['median_ms']} ms "
              f"(2 runs, NTRUGen candidate attempts {keygen_attempts}, "
              f"restarts {keygen_restarts}, gen_poly calls "
              f"{gen_poly_calls}, {TIMING_LABEL})")
        sign_attempts = []
        sign_samples = []
        sig = None
        sig0 = None
        for i in range(20):
            msg = b"bench-msg-%02d" % i + b"." * 20
            _FALCON_SAMPLE.reset()
            t0 = time.perf_counter()
            s = f.sign(sk, msg)
            sign_samples.append((time.perf_counter() - t0) * 1000)
            sign_attempts.append(_FALCON_SAMPLE.n)
            if i == 0:
                sig0 = s
            sig = s
        assert sig is not None and sig0 is not None
        sizes[name]["sig"] = len(sig)
        timings["Falcon"][name]["sign"] = _stats(sign_samples)
        print(f"  {name} sign: median "
              f"{timings['Falcon'][name]['sign']['median_ms']} ms "
              f"(n=20, sample-preimage calls per sign "
              f"{sorted(set(sign_attempts))}, {TIMING_LABEL})")
        if name == "Falcon-512":
            for size in (1024, 16384):
                msg = msg_of_size(size)
                samples = timed(lambda: f.sign(sk, msg), 5)
                timings["Falcon"][name][f"sign-{size}B"] = _stats(
                    [s * 1000 for s in samples])
                print(f"  {name} sign {size}B message: median "
                      f"{timings['Falcon'][name][f'sign-{size}B']['median_ms']} ms "
                      f"(n=5, {TIMING_LABEL})")
        msg0 = b"bench-msg-00" + b"." * 20
        samples = timed(lambda: f.verify(vk, msg0, sig0), 20)
        timings["Falcon"][name]["verify"] = _stats(
            [s * 1000 for s in samples])
        print(f"  {name} verify: median "
              f"{timings['Falcon'][name]['verify']['median_ms']} ms "
              f"({TIMING_LABEL})")
        ok = f.verify(vk, msg0, sig0)
        check(f"falcon/verify-roundtrip-{name}", ok is True,
              "sign then verify accepts")
        restarts[name] = {"keygen_attempts": keygen_attempts,
                          "keygen_restarts": keygen_restarts,
                          "gen_poly_calls": gen_poly_calls,
                          "sign_attempts": sign_attempts}
    return restarts


def edge_cases() -> dict:
    """Measured edge cases (all deterministic)."""
    print("--- edge cases ---")
    out: dict[str, object] = {}
    # Falcon tamper matrix (one key, one signature, Falcon-512).
    f = Falcon(512)
    sk, vk = f.keygen()
    msg = MSG_32
    sig = f.sign(sk, msg)
    out["falcon_baseline_verifies"] = f.verify(vk, msg, sig)
    print("  falcon baseline sign-then-verify: "
          f"{out['falcon_baseline_verifies']}")

    def tam(b: bytes, i: int) -> bytes:
        bb = bytearray(b)
        bb[i] ^= 1
        return bytes(bb)

    out["falcon_header_byte_tamper_verifies"] = f.verify(
        vk, msg, tam(sig, 0))
    # Trailing-padding matrix: flip bit 0 of EACH of the last three
    # bytes separately (three trials, one key/signature). The claim
    # "the last 3 bytes" is only made if all three verify — the
    # cross-check below asserts the recorded outcomes exactly.
    out["falcon_last_byte_tamper_verifies"] = f.verify(
        vk, msg, tam(sig, len(sig) - 1))
    out["falcon_second_last_byte_tamper_verifies"] = f.verify(
        vk, msg, tam(sig, len(sig) - 2))
    out["falcon_third_last_byte_tamper_verifies"] = f.verify(
        vk, msg, tam(sig, len(sig) - 3))
    out["falcon_middle_byte_tamper_verifies"] = f.verify(
        vk, msg, tam(sig, 100))
    out["falcon_salt_tamper_verifies"] = f.verify(vk, msg, tam(sig, 1))
    out["falcon_message_tamper_verifies"] = f.verify(vk, msg + b"x", sig)
    print("  falcon header-byte tamper verifies: "
          f"{out['falcon_header_byte_tamper_verifies']} "
          "(verify() never reads signature[0])")
    print("  falcon last-byte (padding) tamper verifies: "
          f"{out['falcon_last_byte_tamper_verifies']} "
          "(trailing bits are unauthenticated padding)")
    print("  falcon second-last-byte tamper verifies: "
          f"{out['falcon_second_last_byte_tamper_verifies']}")
    print("  falcon third-last-byte tamper verifies: "
          f"{out['falcon_third_last_byte_tamper_verifies']}")
    print("  falcon middle-byte tamper verifies: "
          f"{out['falcon_middle_byte_tamper_verifies']}")
    print("  falcon salt tamper verifies: "
          f"{out['falcon_salt_tamper_verifies']}")
    print("  falcon message tamper verifies: "
          f"{out['falcon_message_tamper_verifies']}")
    # SLH-DSA wrong-length seed: 16-byte seeds for an n=32 set.
    pk, sk2 = slh_keygen(bytes(16), bytes(16), bytes(16),
                         "SLH-DSA-SHA2-256s")
    sig2 = slh_sign(MSG_32, sk2, None, "SLH-DSA-SHA2-256s")
    out["slhdsa_short_seed_pk_len"] = len(pk)
    out["slhdsa_short_seed_sk_len"] = len(sk2)
    out["slhdsa_short_seed_verify"] = slh_verify(
        MSG_32, sig2, pk, "SLH-DSA-SHA2-256s")
    print(f"  slh-dsa 16-byte seeds for n=32 set: pk {len(pk)} B, "
          f"sk {len(sk2)} B (spec 64/128), verify "
          f"{out['slhdsa_short_seed_verify']}")
    # ML-DSA: truncated signature and wrong message. Note the
    # vendored fips204.py does NOT return False on a truncated
    # signature: verify_internal raises IndexError inside sig_decode
    # (hint_bit_unpack indexes past the end of the shortened buffer).
    # That behaviour is recorded exactly as measured, not smoothed
    # into a False.
    m = ML_DSA("ML-DSA-65")
    pk3, sk3 = m.keygen_internal(bytes(range(32)), "ML-DSA-65")
    sig3 = m.sign_internal(sk3, MSG_32, b"\x00" * 32, "ML-DSA-65")
    try:
        out["mldsa_truncated_sig_verifies"] = m.verify_internal(
            pk3, MSG_32, sig3[:-1], "ML-DSA-65")
    except IndexError:
        out["mldsa_truncated_sig_verifies"] = "raises IndexError"
    out["mldsa_wrong_message_verifies"] = m.verify_internal(
        pk3, MSG_32 + b"x", sig3, "ML-DSA-65")
    print("  mldsa truncated-signature verifies: "
          f"{out['mldsa_truncated_sig_verifies']}")
    print("  mldsa wrong-message verifies: "
          f"{out['mldsa_wrong_message_verifies']}")
    return out


def compute_rankings(timings: dict) -> dict:
    """Rankings derived from the measured medians in `timings`.

    Sign uses each set's PRIMARY sign operation (ML-DSA sign-det,
    SLH-DSA sign, Falcon sign); keygen/verify have one operation
    per set. Message-length probes (sign-det-1024B etc.) are NOT
    ranked — they are workload observations, not the 32-byte table.
    The result is written into timings.json ("rankings") so the
    reports' ordering claims have exact output pointers; it is NOT
    byte-compared across runs (wall clocks vary). The narrative
    consistency of these rankings against reports/benchmarks.md,
    reports/claim-index.md and index.html is checked by
    scripts/check_narrative.py against the COMMITTED snapshot —
    never against a fresh run's timings, whose medians legitimately
    differ.
    """
    def primary_sign_op(scheme: str, ops: dict) -> str | None:
        if scheme == "ML-DSA":
            return "sign-det" if "sign-det" in ops else None
        return "sign" if "sign" in ops else None

    rankings: dict[str, dict] = {}
    for op, key in (("sign", "sign"), ("verify", "verify"),
                    ("keygen", "keygen")):
        entries = []
        for scheme, sets in sorted(timings.items()):
            for name, ops in sorted(sets.items()):
                op_name = (primary_sign_op(scheme, ops)
                           if op == "sign" else op)
                if op_name is not None and op_name in ops:
                    entries.append({
                        "scheme": scheme, "set": name, "op": op_name,
                        "median_ms": ops[op_name]["median_ms"],
                        "reps": ops[op_name]["reps"],
                    })
        entries.sort(key=lambda e: e["median_ms"])
        rankings[key] = {
            "fastest": entries[0],
            "slowest": entries[-1],
            "order": entries,
        }
    return rankings


def cross_check(results: dict) -> bool:
    """Fail-closed cross-checks of measured results against the pinned
    tables. Pure function of `results` + parameters.py, so the mutation
    tests can run it against the committed results without re-running
    the slow benchmarks."""
    ok = True
    sizes = results["sizes"]
    for name, row in sorted(P.ML_DSA.items()):
        s = sizes[name]
        ok &= check(f"xcheck/mldsa-sizes-{name}",
                    s["pk"] == row["pk"] and s["sk"] == row["sk_expanded"]
                    and s["sig"] == row["sig"],
                    f"measured pk {s['pk']} sk {s['sk']} sig {s['sig']} "
                    f"== FIPS 204 table")
    for name, row in sorted(P.SLH_DSA.items()):
        s = sizes[name]
        ok &= check(f"xcheck/slhdsa-sizes-{name}",
                    s["pk"] == row["pk"] and s["sk"] == row["sk"]
                    and s["sig"] == row["sig"],
                    f"measured pk {s['pk']} sk {s['sk']} sig {s['sig']} "
                    f"== FIPS 205 Table 2")
    for name, row in sorted(P.FALCON.items()):
        s = sizes[name]
        # falcon.py serialises the public key WITHOUT the spec 3.11.4
        # header byte: measured pk is spec pk minus exactly one byte.
        ok &= check(f"xcheck/falcon-pk-{name}",
                    s["pk_measured"] == row["pk"] - 1,
                    f"measured pk {s['pk_measured']} B == spec "
                    f"{row['pk']} B minus the 1-byte header")
        ok &= check(f"xcheck/falcon-sig-{name}",
                    s["sig"] == row["sig"],
                    f"measured sig {s['sig']} B == spec Table 3.3")
        ok &= check(f"xcheck/falcon-sk-spec-{name}",
                    P.falcon_spec_sk_size(row["n"]) == row["sk"],
                    f"spec 3.11.5 computation gives {row['sk']} B")
    for name, modes in sorted(results["attempts"].items()):
        errata = P.ML_DSA_ATTEMPTS_ERRATA[name]
        for mode, att in sorted(modes.items()):
            within = abs(att["mean"] - errata) / errata <= 0.35
            ok &= check(f"xcheck/mldsa-attempts-{name}-{mode}", within,
                        f"measured mean {att['mean']} vs errata {errata} "
                        f"(n={att['n']}, tolerance 35%)")
    for name, rst in sorted(results["falcon_restarts"].items()):
        # Candidate attempts = gen_poly calls // 2 (ntru_gen calls
        # gen_poly exactly twice per candidate iteration — f and g).
        # The evenness assertion in bench_falcon already fails closed
        # if that structural mapping ever breaks; here the recorded
        # relationship is re-checked against the stored values.
        attempts = rst["keygen_attempts"]
        restarts = rst["keygen_restarts"]
        calls = rst["gen_poly_calls"]
        ok &= check(f"xcheck/falcon-keygen-attempts-{name}",
                    len(attempts) == 2 and max(attempts) <= 50
                    and all(a >= 1 for a in attempts),
                    f"NTRUGen candidate attempts per keygen "
                    f"{attempts} (bound 50)")
        ok &= check(f"xcheck/falcon-keygen-mapping-{name}",
                    all(c == 2 * a for c, a in zip(calls, attempts))
                    and all(r == a - 1 for r, a in zip(restarts, attempts)),
                    f"gen_poly calls {calls} == 2 x attempts {attempts}; "
                    f"restarts {restarts} == attempts - 1")
        ok &= check(f"xcheck/falcon-sign-attempts-{name}",
                    max(rst["sign_attempts"]) <= 5,
                    f"sample-preimage calls per sign "
                    f"{sorted(set(rst['sign_attempts']))} (bound 5)")
    edge = results["edge_cases"]
    ok &= check("xcheck/edge-falcon-baseline",
                edge["falcon_baseline_verifies"] is True,
                "fresh Falcon sign-then-verify accepts")
    # The timing label must be the REQUIRED literal, checked against
    # the literal itself — NOT against the METHOD table, which is the
    # same source the label came from. A second check pins the METHOD
    # table to the same literal, so a flipped parameter source fails
    # even though a fresh run's own label would agree with itself.
    ok &= check("xcheck/timing-label",
                results["timing_label"] == REQUIRED_TIMING_LABEL,
                f"results carry the exact required label "
                f"'{REQUIRED_TIMING_LABEL}'")
    ok &= check("xcheck/timing-label-source",
                P.METHOD["timing_label"] == REQUIRED_TIMING_LABEL,
                "METHOD table carries the exact required label literal")
    ok &= check("xcheck/edge-falcon-header-tamper",
                edge["falcon_header_byte_tamper_verifies"] is True,
                "verify() ignores the header byte (measured)")
    ok &= check("xcheck/edge-falcon-padding-tamper",
                edge["falcon_last_byte_tamper_verifies"] is True
                and edge["falcon_second_last_byte_tamper_verifies"] is True
                and edge["falcon_third_last_byte_tamper_verifies"] is True,
                "trailing padding bits unauthenticated (measured: "
                "bit flips in each of the last 3 bytes still verify)")
    ok &= check("xcheck/edge-falcon-middle-tamper",
                edge["falcon_middle_byte_tamper_verifies"] is False,
                "middle-byte tamper rejected")
    ok &= check("xcheck/edge-falcon-salt-tamper",
                edge["falcon_salt_tamper_verifies"] is False,
                "salt tamper rejected")
    ok &= check("xcheck/edge-falcon-message-tamper",
                edge["falcon_message_tamper_verifies"] is False,
                "message tamper rejected")
    ok &= check("xcheck/edge-slhdsa-short-seed",
                edge["slhdsa_short_seed_pk_len"] != 64
                and edge["slhdsa_short_seed_verify"] is False,
                f"16-byte seeds for n=32 give malformed pk "
                f"{edge['slhdsa_short_seed_pk_len']} B, verify False")
    ok &= check("xcheck/edge-mldsa-truncated-sig",
                edge["mldsa_truncated_sig_verifies"] == "raises IndexError",
                "truncated signature raises IndexError in the vendored "
                "verifier (recorded as measured, not as False)")
    ok &= check("xcheck/edge-mldsa-wrong-message",
                edge["mldsa_wrong_message_verifies"] is False,
                "wrong message rejected")
    return ok


def sizes_table_text(results: dict) -> str:
    lines = []
    lines.append("LATTICE SIGNATURE SIZES — SPEC TABLE VS MEASURED")
    lines.append("================================================")
    lines.append("Measured = len() of keys/signatures produced by the "
                 "vendored pure-Python reference implementations on this")
    lines.append("machine. Falcon pk: the vendored code serialises the "
                 "public key WITHOUT the spec 3.11.4 header byte, so the")
    lines.append("measured pk is the spec pk minus 1 byte (see note). "
                 "Falcon sk: the spec 3.11.5 encoding size, computed from")
    lines.append("the encoding rules; falcon.py's pack_sk() is a different,")
    lines.append("implementation-internal format (3584/7168 B) and is "
                 "recorded separately, not as the spec size.")
    lines.append("")
    lines.append("ML-DSA (FIPS 204, Tables 1-2):")
    lines.append("set        cat   pk(spec/meas)  sk-exp(spec/meas)  "
                 "sig(spec/meas)")
    for name in sorted(P.ML_DSA):
        r, s = P.ML_DSA[name], results["sizes"][name]
        lines.append(f"{name:11s} {r['category']:<4d} {r['pk']:>5d}/{s['pk']:<5d} "
                     f"{r['sk_expanded']:>6d}/{s['sk']:<6d} "
                     f"{r['sig']:>5d}/{s['sig']:<5d}")
    lines.append("")
    lines.append("SLH-DSA (FIPS 205, Table 2):")
    lines.append("set                   cat   pk(spec/meas)  sk(spec/meas)  "
                 "sig(spec/meas)")
    for name in sorted(P.SLH_DSA):
        r, s = P.SLH_DSA[name], results["sizes"][name]
        lines.append(f"{name:22s} {r['category']:<4d} {r['pk']:>4d}/{s['pk']:<4d} "
                     f"{r['sk']:>4d}/{s['sk']:<4d} "
                     f"{r['sig']:>6d}/{s['sig']:<6d}")
    lines.append("")
    lines.append("Falcon (spec v1.2, Table 3.3 + section 3.11.5):")
    lines.append("set          lvl   pk(spec/meas)  sk(spec/computed)  "
                 "sig(spec/meas)  sk-pack_sk(impl)")
    for name in sorted(P.FALCON):
        r, s = P.FALCON[name], results["sizes"][name]
        lines.append(f"{name:13s} {r['level']:<4d} {r['pk']:>5d}/{s['pk_measured']:<5d} "
                     f"{r['sk']:>6d}/{P.falcon_spec_sk_size(r['n']):<6d} "
                     f"{r['sig']:>5d}/{s['sig']:<5d}  {s['sk_pack']:<6d}")
    lines.append("")
    lines.append("ML-DSA expected signing attempts (rejection sampling):")
    for name in sorted(P.ML_DSA):
        for mode in ("det", "fixed-rnd"):
            a = results["attempts"][name][mode]
            lines.append(f"{name} {mode}: measured mean {a['mean']} over "
                         f"n={a['n']} (min {a['min']}, max {a['max']}); "
                         f"errata-corrected {a['errata_expected']}; "
                         f"printed FIPS 204 Table 1 {a['printed_table1']}")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python3 model/run.py <output-dir>", file=sys.stderr)
        return 2
    outdir = Path(argv[1])
    outdir.mkdir(parents=True, exist_ok=True)

    print("=== lattice signature benchmarking and migration pack ===")
    print("pack: . (relative path; absolute paths are never printed)")
    provenance = collect_provenance()
    print(f"python: {provenance['python']}")
    print(f"platform: {provenance['platform']}")
    print(f"machine: {provenance['machine_arch']}, "
          f"{provenance['cpu_count']} vCPUs, "
          f"{provenance['memory_gb']} GB RAM (live-collected)")
    print(f"openssl: {provenance['openssl']}")
    print(f"timing label: {TIMING_LABEL}")
    print("deterministic seed: " + P.METHOD["deterministic_seed"])
    print("original committed run: "
          + P.ORIGINAL_RUN["machine"] + "; "
          + P.ORIGINAL_RUN["python"] + "; OpenSSL "
          + P.ORIGINAL_RUN["openssl"])
    print("")

    print("--- 0. parameter-table checks ---")
    ok_tables = check_parameter_tables()
    print("")

    timings: dict = {}
    sizes: dict = {}
    attempts = bench_mldsa(timings, sizes)
    print("")
    bench_slhdsa(timings, sizes)
    print("")
    restarts = bench_falcon(timings, sizes)
    print("")
    edge = edge_cases()
    print("")

    results = {
        # Deterministic facts only. Environment metadata lives in
        # provenance.json (live-collected, snapshot-hashed, never
        # byte-compared): baking it into results.json would make a
        # deterministic file change on every machine.
        "timing_label": TIMING_LABEL,
        "deterministic_seed": P.METHOD["deterministic_seed"],
        "status": P.STATUS,
        "sizes": sizes,
        "attempts": attempts,
        "falcon_restarts": restarts,
        "edge_cases": edge,
        "published_c_comparison": P.PUBLISHED_C,
    }
    print("--- 4. fail-closed cross-checks (measured vs pinned tables) ---")
    ok_xcheck = cross_check(results)
    print("")

    rankings = compute_rankings(timings)
    print("--- 5. rankings derived from measured medians ---")
    for op in ("sign", "verify", "keygen"):
        fast, slow = rankings[op]["fastest"], rankings[op]["slowest"]
        print(f"  {op}: fastest {fast['set']} "
              f"{fast['median_ms']} ms; slowest {slow['set']} "
              f"{slow['median_ms']} ms ({TIMING_LABEL})")
    print("")

    (outdir / "results.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n")
    (outdir / "sizes_table.txt").write_text(sizes_table_text(results))
    (outdir / "timings.json").write_text(
        json.dumps({"timing_label": TIMING_LABEL, "timings": timings,
                    "rankings": rankings},
                   indent=2, sort_keys=True) + "\n")
    (outdir / "provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n")

    failed = [name for name, passed, _ in CHECKS if not passed]
    if failed:
        print(f"RESULT: FAIL — {len(failed)} check(s) failed: "
              + ", ".join(failed))
        return 1
    print(f"RESULT: all {len(CHECKS)} checks PASSED; "
          f"17 parameter sets sized, 3 schemes benchmarked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
