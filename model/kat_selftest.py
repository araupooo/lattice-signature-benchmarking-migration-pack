"""Run the known-answer-test (KAT) self-tests for the three vendored
pure-Python reference implementations and report PASS/FAIL.

Usage: python3 model/kat_selftest.py
  Prints the unedited KAT log to stdout (captured by scripts/run_all.sh
  into outputs/kat_selftest.log). Exit 0 iff every KAT vector passes
  and both Falcon KAT checks pass; exit 1 otherwise.

What runs:
  * ML-DSA: the vendored test_mldsa module against the ported
    fips204.py, on the vendored reduced KAT set (6 keygen, 12 siggen,
    6 sigver vectors; non-deterministic siggen vectors are SKIPped
    by the upstream test code, as upstream documents).
  * SLH-DSA: the vendored test_slhdsa module against the ported
    fips205.py (8 keygen, 20 siggen, 10 sigver vectors).
  * Falcon: the two KAT checks from upstream test.py,
    reimplemented here because test.py itself is not vendored (it
    imports scipy/pandas/matplotlib via scripts/saga.py):
    test_unpack_and_sign_KAT and test_samplerz_KAT, against the
    vendored KAT data in model/vendor/falcon/scripts/.
    The check logic is copied from upstream test.py with attribution;
    the KAT DATA is upstream's.

The KAT pass IS the port-equivalence proof for the hashlib port in
fips204.py/fips205.py and the numpy/beartype/Crypto port in
falcon.py: the vendored code reproduces the published test vectors
bit-for-bit. Standard library only.
"""

from __future__ import annotations

import contextlib
import io
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PACK))
sys.path.insert(0, str(PACK / "model" / "vendor" / "mldsa"))
sys.path.insert(0, str(PACK / "model" / "vendor" / "slhdsa"))
sys.path.insert(0, str(PACK / "model" / "vendor" / "falcon"))

from fips204 import ML_DSA  # noqa: E402
from fips205 import (  # noqa: E402
    param_keygen as slh_keygen,
    param_sign as slh_sign,
    param_verify as slh_verify,
)
from test_mldsa import test_mldsa  # noqa: E402
from test_slhdsa import test_slhdsa  # noqa: E402
from falcon import Falcon, SHAKE256  # noqa: E402
from samplerz import samplerz  # noqa: E402
from scripts.sign_KAT import sign_KAT  # noqa: E402
from scripts.samplerz_KAT512 import sampler_KAT512  # noqa: E402
from scripts.samplerz_KAT1024 import sampler_KAT1024  # noqa: E402

# ---------------------------------------------------------------------------
# Falcon KAT checks — logic copied from upstream falcon.py test.py
# (https://github.com/tprest/falcon.py, pinned commit in
# model/vendor/falcon/VENDORING.md), adapted only in that the KAT
# data comes from the vendored scripts/ modules.
# ---------------------------------------------------------------------------
octets = b""


def KAT_randbytes(k):
    """Use a fixed bytestring 'octets' as a source of random bytes."""
    global octets
    oc = octets[:(2 * k)]
    if len(oc) != (2 * k):
        raise IndexError("Randomness string out of bounds")
    octets = octets[(2 * k):]
    return bytes.fromhex(oc)[::-1]


def test_unpack_and_sign_KAT():
    """Test signing against test vectors from the Round 3 C code.

    Starting from the same private key, same message, and same SHAKE256
    context, check that the same signatures are obtained.
    """
    message = b"data1"
    shake = SHAKE256.new(b"external")
    for n in sign_KAT:
        sign_KAT_n = sign_KAT[n]
        for D in sign_KAT_n:
            f = D["f"]
            g = D["g"]
            F = D["F"]
            G = D["G"]
            falcon = Falcon(n)
            sk, vk = falcon.keygen([f, g, F, G])
            sk_bytes = falcon.pack_sk(sk)
            sk2 = falcon.unpack_sk(sk_bytes)
            if sk != sk2:
                return False
            _ = shake.read(8 * D["read_bytes"])
            sig = falcon.sign(sk, message, shake.read)
            if sig != bytes.fromhex(D["sig"]):
                return False
    return True


def test_samplerz_KAT(unused, unused2):
    global octets
    for D in sampler_KAT512 + sampler_KAT1024:
        mu = D["mu"]
        sigma = D["sigma"]
        sigmin = D["sigmin"]
        octets = D["octets"][:]
        exp_z = D["z"]
        try:
            z = samplerz(mu, sigma, sigmin, randombytes=KAT_randbytes)
        except IndexError:
            return False
        if exp_z != z:
            print("SamplerZ does not match KATs")
            return False
    return True


def _run_and_count(fn) -> int:
    """Run an upstream test function, echo its output, and return the
    fail count parsed from its printed 'Total FAIL= N' line. The
    upstream test_mldsa/test_slhdsa functions return None, so the
    printed total is the only fail count available."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn()
    text = buf.getvalue()
    sys.stdout.write(text)
    match = re.search(r"Total FAIL=\s*(\d+)", text)
    if match is None:
        print("KAT runner: could not parse a 'Total FAIL=' line")
        return 1
    return int(match.group(1))


def main() -> int:
    print("=== KAT self-tests (vendored reference implementations) ===")
    print("ML-DSA KAT set: reduced, 6 keygen / 12 siggen / 6 sigver "
          "vectors (first 2 tests per testGroup)")
    print("SLH-DSA KAT set: reduced, 8 keygen / 20 siggen / 10 sigver "
          "vectors (first 2 tests per testGroup)")
    print("Falcon KAT set: upstream sign_KAT + samplerz KATs, full")
    print("")
    fail = 0

    print("--- ML-DSA (fips204.py) ---")
    ml_dsa = ML_DSA()
    fail += _run_and_count(
        lambda: test_mldsa(ml_dsa.keygen_internal,
                           ml_dsa.sign_internal,
                           ml_dsa.verify_internal,
                           "(fips204.py)"))
    print("")

    print("--- SLH-DSA (fips205.py) ---")
    fail += _run_and_count(
        lambda: test_slhdsa(slh_keygen, slh_sign, slh_verify,
                            "(fips205.py)"))
    print("")

    print("--- Falcon (falcon.py) ---")
    ok_sign = test_unpack_and_sign_KAT()
    print(f"Test Sig KATs: {'OK' if ok_sign else 'Not OK'}")
    if not ok_sign:
        fail += 1
    ok_samplerz = test_samplerz_KAT(None, None)
    print(f"Test SamplerZ KATs: {'OK' if ok_samplerz else 'Not OK'}")
    if not ok_samplerz:
        fail += 1
    print("")

    if fail == 0:
        print("RESULT: all KAT self-tests PASSED (total FAIL= 0)")
        return 0
    print(f"RESULT: FAIL — total FAIL= {fail}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
