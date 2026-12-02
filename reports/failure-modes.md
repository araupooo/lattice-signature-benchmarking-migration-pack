# Failure Modes and Side-Channel Surface

Source-cited analysis of how each scheme can fail, what its
side-channel surface is, and what the pack measured about it. Every
measured statement below points at `outputs/results.json`
(`edge_cases`, `attempts`, `falcon_restarts`) or
`outputs/benchmark.log`; every specification statement cites the
primary source in CITATIONS.md. Labels: MEASURED / SPEC-DERIVED /
SECONDARY-MEASURED / UNTESTABLE (see reports/claim-index.md).

> All timing figures in this document are pure-Python
> reference-model timing, NOT production performance.

## 1. ML-DSA (FIPS 204)

### 1.1 Rejection sampling: signing latency is inherently variable

ML-DSA is Fiat–Shamir with Aborts. Each signing attempt is accepted
only if the infinity norms of z and r0 and the hint weight pass;
otherwise the attempt is discarded and signing restarts with fresh
randomness (FIPS 204, signing algorithm). Signing latency is
therefore inherently variable, unlike RSA/ECDSA, and follows a
geometric distribution over the number of attempts.

Measured (this pack, 20 fixed messages per parameter set, one fixed
key; `outputs/results.json`, `attempts` — full per-signature attempt
lists are recorded there):

| set | deterministic mean (n=20) | fixed-rnd mean (n=20) | errata-corrected expectation |
|---|---|---|---|
| ML-DSA-44 | 3.45 | 4.15 | 4.36 |
| ML-DSA-65 | 4.15 | 4.70 | 5.14 |
| ML-DSA-87 | 3.75 | 3.15 | 3.91 |

The six means are a coarse fixed-sample sanity check against the
errata expectations (n = 20 messages, one key per set; the
harness asserts each mean is within 35% of its errata figure).
No tight statistical validation is claimed. The deterministic
means run below the errata values in this 20-message sample;
with n=20 the standard error of the mean is roughly 0.8–1.0
attempts, so a deviation of this size is consistent with sampling
noise. Fixed-rnd lands closer than det for ML-DSA-44 and -65,
but farther for ML-DSA-87 (fixed-rnd 3.15 vs errata 3.91; det
3.75 is closer). The longest single signing run observed was 25
attempts (ML-DSA-65, fixed-rnd) — the geometric tail is real,
and it is why the pack reports p99/max signing latency alongside
the median: ML-DSA-65 sign-det median 93.8 ms, p99 262.6 ms;
sign-fixed-rnd median 102.6 ms, p99 561.6 ms (see
outputs/timings.json). At n = 20 the nearest-rank p99 is the
maximum sample, so treat these p99 figures as descriptive tail
observations, not stable quantiles.

The pack uses the errata-corrected expectations (NIST FIPS 204
errata, 31 Jul 2026, via Kwiatkowski), NOT the printed FIPS 204
Table 1 values (4.25 / 5.09 / 3.85), which account for only one of
the two rejection points and omit the c·t0 / hint checks. A verifier
checking Table 1 alone will see a mismatch; the errata citation is
the reason. The harness asserts each measured mean is within 35%
of the errata value (n=20; see model/run.py `cross_check`).

Failure consequence: signing never "fails" permanently — the loop
retries until acceptance. The standard gives a loop bound in
Appendix C for implementations that choose to impose one. Imposing
a low loop bound turns a rare slow signature into a signing failure,
which is a denial-of-service vector for a release-signing service
under adversarial message selection (message-dependent acceptance
probability). Recommendation: do not impose a loop bound below the
Appendix C guidance on a signing service; monitor signing latency
(p99/max), not just the median. The pack reports median, p90, p99
and max for every timed signing operation for exactly this reason.

### 1.2 Deterministic vs hedged signing

ML-DSA.Sign takes a 32-byte `rnd`. Deterministic signing sets
`rnd = 0^32` (rho' derived pseudorandomly from the private key and
the message); the randomized / hedged variant feeds fresh randomness
(FIPS 204). The pack measures both: deterministic signing and the
randomized path driven by a fixed `rnd` value (labelled
"fixed-rnd" in outputs/timings.json), so the two paths are compared
on identical inputs.

Analysis: deterministic signing reuses the same mask stream for a
repeated (key, message) pair, which is safe by design but gives an
attacker identical signatures to compare; hedged signing removes
that oracle and costs one RBG call. Hedged signing is the deployment
default to recommend. Deterministic signing is what a release-signing
service wants for auditability (same input, same signature), which
is a genuine trade-off, not a free choice — see
reports/migration-guide.md.

### 1.3 Verification failures

Verification is deterministic and fast; it fails only on malformed
or forged input — with one caveat measured below. Measured edge
cases (outputs/results.json, `edge_cases`):

- A signature verified against a different message does not verify.
- A truncated ML-DSA-65 signature does NOT return False: the
  vendored `verify_internal` raises `IndexError` inside `sig_decode`
  (`hint_bit_unpack` indexes past the end of the shortened buffer).
  A production wrapper must catch exceptions from verification and
  treat them as rejection; treating "verify raised" as "verify
  passed" — or letting it crash a verification service — are both
  live failure modes this reference code does not protect against.

### 1.4 Side-channel surface

Low by design. ML-DSA uses NTT arithmetic over Z_q and no Gaussian
sampling over floats; it is designed for straightforward
constant-time implementation (lattices.io ML-DSA overview). The
timing side channel that remains is the rejection-sampling loop
itself: the number of attempts is message-dependent and observable
in signing latency. Side-channel resistance was NOT measured in
this pack — no timing analysis, no constant-time audit, and no
claim is made about what the observable attempt count does or
does not leak. For a protocol signer handling adversarial
messages, latency monitoring is still warranted.

## 2. SLH-DSA (FIPS 205)

### 2.1 No rejection loop — a different failure surface

There is no ML-DSA-style rejection loop: signing does not "fail and
retry" with measurable probability. Signing time is dominated by
hypertree traversal and has low variance. The failure surface is
different:

- Whether a faulted hash computation during signing can leak a
  WOTS+ signature on a wrong value and enable forgery is an open
  question in this pack: it is reported in the SPHINCS+ fault-attack
  literature, not verified here, and no fault injection was
  performed. It is UNTESTABLE in this pack until a primary citation
  (FIPS 205 or the fault-attack literature) is re-read and a
  fault-injection experiment is run.
- Key generation computes the hypertree root, so keygen is slow
  for the `s` sets (measured: SLH-DSA-SHA2-128s keygen 749.5 ms,
  192s 1,134.0 ms, 256s 719.0 ms in pure Python; the `f` sets are far
  cheaper — 128f 11.9 ms, 256f 45.2 ms; see outputs/timings.json). A
  release-signing key ceremony must budget for this; it is a
  one-time cost, not a per-signature cost.

### 2.2 Seed-length handling: the implementation does not validate

Measured edge case (outputs/results.json, `edge_cases`): passing
16-byte seeds to `param_keygen` for an n=32 parameter set
(SLH-DSA-SHA2-256s) silently produces a malformed 48-byte public
key and 80-byte private key (spec: 64/128) whose signatures do not
verify. The vendored reference implementation does not validate
seed lengths. This is a property of the reference code, not of the
standard — but it is exactly the kind of silent failure that a
production wrapper must guard against: validate every seed length
against n before calling keygen, and assert the returned key sizes
against FIPS 205 Table 2 before use.

### 2.3 Signing cost asymmetry

Measured (outputs/timings.json): SLH-DSA-SHA2-128s signs in 6,319.9 ms
and verifies in 6.1 ms in pure Python — a ~1,040x asymmetry. The `f`
variants trade roughly 2x signature size for ~22x faster signing
(128f signs in 293.2 ms, verifies in 17.6 ms; 256f signs in 1,005.9 ms).
Verification is the cheap path, which is what a release-distribution
verifier wants; signing is the expensive path, which is what rules
SLH-DSA out for interactive signing. On constrained hardware the
picture is worse (SECONDARY-MEASURED, pqm4 summary: SLH-DSA-128s
sign ~9.5B cycles, ~56 s at 168 MHz — see reports/benchmarks.md).

### 2.4 Key lifetime

Stateless; the security claims assume at most 2^64 messages signed
per key pair (FIPS 205). This is an analysis budget, not a counter
that must be stored (unlike stateful LMS/XMSS). A release key will
never approach it. The draft SP 800-230 capped sets (at most 2^24
signatures per key) are a separate, experimental matter — see
reports/migration-guide.md.

### 2.5 Side-channel surface

Low: the scheme is hash calls only. The residual concern is the
fault-attack surface above (UNTESTABLE here). Deterministic signing
is available; randomized signing uses opt_rand (FIPS 205).

## 3. Falcon (specification v1.2, pre-standard)

### 3.1 Key-generation restarts (measured)

Falcon key generation is rejection-based (spec sections 3.8.2,
4.4.2). NTRUGen restarts when: (1) NTT(f) contains a zero
coefficient (f not invertible mod q); (2) the Gram–Schmidt norm
exceeds 1.17·sqrt(q); (3) the NTRU equation solve fails; the
reference implementation additionally requires Res(f, phi) and
Res(g, phi) both odd. Measured (outputs/results.json,
`falcon_restarts`): the harness counts candidate attempts per
keygen by instrumenting the generator boundary — ntru_gen calls
gen_poly twice per candidate iteration (f and g), so attempts =
gen_poly calls // 2, with a fail-closed evenness assertion (see
model/run.py). Falcon-512 keygen took 28 and 8 candidate attempts
across its two measured runs (restarts 27 and 7; gen_poly calls
56 and 16); Falcon-1024 took 17 and 4 (restarts 16 and 3;
gen_poly calls 34 and 8). Keygen latency is therefore variable
and slow — measured median keygen Falcon-512 5,120.1 ms,
Falcon-1024 12,695.5 ms in pure Python (NTRUGen dominates) — and a
release-signing key ceremony must budget retries. Restarts are
common in this Python implementation (tens of attempts per
keygen), not rare: the upstream tprest/falcon.py README reports
an ~3.6 s NTRUGen figure for Falcon-512, consistent with tens of
attempts at ~90 ms each. This is the operation to benchmark with
distributions, not single samples; the pack reports both keygen
runs.

### 3.2 Signing restarts (measured)

Signing restarts when the sampled signature's squared norm exceeds
floor(beta^2) (spec section 2). The restart probability is small by
design. Measured: the harness counts sample-preimage calls per
sign (outputs/results.json, `falcon_restarts`); every one of the
40 measured signs (20 per parameter set) completed on the first
attempt. Signing restarts are rare in practice here; keygen
restarts are the ones that dominate Falcon's variable latency.

### 3.3 Floating point — the defining hazard

Signature generation and part of key generation use complex
numbers, approximated with IEEE 754 binary64 ("double precision")
(spec section 4.1). The sampler's values depend on the secret key,
so signing time can leak key information if the floating-point
path is not constant-time, and different engines/platforms can
return slightly different results for the same input. The reference
implementation has an integer-only emulation path (FPEMU,
compile-time flag); emulated floating point is ~20x slower than
native when done in constant time (PQShield, secondary). A
CRYPTO 2026 paper (PQShield / Univ. Rennes) proposes fixed-point
arithmetic; the FIPS 206 draft is expected to allow fixed-point
as an option (secondary). Verification uses only integer
arithmetic (NTT mod q = 12289) — no floating point at all.

The vendored falcon.py uses Python `float` (binary64) for
`ffsampling_fft` (the spec's `ffSampling`) — the same floating-point
hazard as the C reference, in a form the pack can demonstrate:
identical inputs produce identical outputs on this CPython build,
and the cross-engine variability risk is noted, not hidden.

Deployment consequence (analysis): for release signing (offline
signer, online verifier) this asymmetry is favourable — the risky
floating-point code runs only on the signer's controlled machine,
while verifiers (the broad attack surface) run integer-only code.

### 3.4 Measured verification gaps in the reference implementation

Two measured properties of the vendored falcon.py `verify()` (NOT
properties of the Falcon scheme; the specification's verification
algorithm, Algorithm 16, operates on already-parsed components,
and the encoding rules in section 3.11 govern the byte format):

1. **The header byte is never read.** `verify()` slices the salt
   and the compressed signature from fixed offsets and never
   validates `signature[0]`. Measured: flipping the header byte
   of a valid Falcon-512 signature still verifies
   (outputs/results.json, `edge_cases`,
   `falcon_header_byte_tamper_verifies: true`). The header carries
   the degree; ignoring it means a signature for the wrong degree
   could be fed to a verifier without a header check (the public
   key length check still constrains n). A production verifier
   must validate the header byte against the expected degree.
2. **Trailing padding bits are unauthenticated in the vendored
   reference verifier.** `compress()` pads the variable-length
   encoding with zero bits to a fixed width, and `decompress()`
   strips trailing bits after the n-th coefficient without
   enforcing that they were zero. Spec section 3.11.1 requires
   that "the extra padding bits MUST have value zero". Measured:
   flipping one bit in EACH of the last three bytes of the same
   666-byte Falcon-512 signature still verifies in all three
   trials (outputs/results.json, `edge_cases`,
   `falcon_last_byte_tamper_verifies: true`,
   `falcon_second_last_byte_tamper_verifies: true`,
   `falcon_third_last_byte_tamper_verifies: true`). The decoded
   signature is unchanged, so this is malleability of
   unauthenticated padding bits in the vendored reference
   verifier, not forgery and not a property of the Falcon scheme:
   a tampered middle byte, salt, or message all fail verification
   (measured: false in each case). But a strict verifier should
   reject non-zero padding per section 3.11.1, and signature
   uniqueness must not be assumed anywhere downstream (no signature
   deduplication by exact bytes, no byte-equality replay check
   that assumes canonical encodings).

### 3.5 Public-key serialisation differs from the spec by one byte

Measured: `falcon.py`'s keygen returns a 896-byte public key for
Falcon-512 (1792 for Falcon-1024), while spec Table 3.3 says 897
(1793). The difference is exactly the 1-byte header of the spec
section 3.11.4 public-key encoding; `serialize_poly` emits the
raw polynomial without the header. The harness asserts this
exact relationship (measured == spec − 1) rather than asserting
equality, so a change in either side is caught. Likewise
`pack_sk()` (3584 / 7168 bytes) is an implementation-internal
format, not the spec section 3.11.5 private-key encoding
(1281 / 2305 bytes, computed from the encoding rules and
verified in this pack). Anyone wiring falcon.py keys into a
spec-conformant format must add the header byte and must not
treat `pack_sk()` output as a spec private key.

### 3.6 Constant-time difficulty

Discrete Gaussian sampling over the integers in constant time is
the hard core (spec section 3.9.3 SamplerZ, Algorithms 12–15).
The reference implementation was not constant-time as of round 2;
constant-time sampling is possible with modest efficiency loss
(Howe et al., secondary). The spec itself lists "unclear
side-channel resistance" as a limitation in v1.2 section 2.7.2.
This is the pack's strongest remediation finding for Falcon: do
not hand-roll; use a validated implementation, prefer the
fixed-point / FPEMU path on floating-point-less or variable-FP
platforms, and never deploy the reference C code as-is in
production.

### 3.7 Standardization status

Falcon is pre-standard. FN-DSA (FIPS 206) is NOT published as of
2 Dec 2026 (re-checked on the NIST PQC project page at build
time; NIST IR 8547, Oct 2026: NIST "is developing a FIPS for a
signature algorithm derived from Falcon"). The draft is expected
to adjust the Gaussian sampler, allow fixed-point arithmetic as
an option, and permit only randomized (salted) signing
(secondary, lattices.io). Every Falcon figure in this pack is
labelled "Falcon (round-3 spec v1.2), pre-standard; FIPS 206 may
differ".
