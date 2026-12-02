#!/usr/bin/env python3
"""Validate the reports against the COMMITTED timings snapshot.

Recomputes the rankings, slowdown ratios, attempt means, p99 values
and restart counts from outputs/timings.json + outputs/results.json
and asserts the committed reports state those same values. Every
comparison is built from the computed data, never from hardcoded
medians, so the check catches prose drifting from numbers.

Run this against the COMMITTED snapshot (CI pre-pipeline step,
scripts/clean_reproduce.sh phase 1b, or standalone). It must NOT be
run to validate a fresh run's reports: fresh wall clocks legitimately
differ, so the committed medians are the snapshot of record.

If a report's wording changes, update the expected strings here in
tandem (the assertions below name the exact sentence each one pins).

Usage: python3 scripts/check_narrative.py   (run from the pack directory)
Writes nothing. Exit 0 iff every narrative assertion holds.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PACK / "model"))
sys.path.insert(0, str(PACK / "model" / "vendor" / "mldsa"))
sys.path.insert(0, str(PACK / "model" / "vendor" / "slhdsa"))
sys.path.insert(0, str(PACK / "model" / "vendor" / "falcon"))
import run as runner  # noqa: E402  (reuse compute_rankings)
import parameters as P  # noqa: E402

FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    print(f"  {status} {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def fmt1(x: float) -> str:
    return f"{x:.1f}"


def main() -> int:
    timings = json.loads((PACK / "outputs" / "timings.json").read_text())
    results = json.loads((PACK / "outputs" / "results.json").read_text())
    bench = (PACK / "reports" / "benchmarks.md").read_text()
    failmodes = (PACK / "reports" / "failure-modes.md").read_text()
    guide = (PACK / "reports" / "migration-guide.md").read_text()
    index = (PACK / "reports" / "claim-index.md").read_text()
    html = (PACK / "index.html").read_text()
    log = (PACK / "outputs" / "benchmark.log").read_text()

    rankings = runner.compute_rankings(timings["timings"])
    print("=== check_narrative.py: committed narrative vs committed timings ===")

    # --- 1. Rankings: fastest/slowest signer, verifier, keygen ---
    for op, label in (("sign", "signer"), ("verify", "verifier"),
                      ("keygen", "keygen")):
        fast = rankings[op]["fastest"]
        slow = rankings[op]["slowest"]
        medians = [e["median_ms"] for e in rankings[op]["order"]]
        check(f"rankings {op}: order is sorted by median "
              f"({fmt1(fast['median_ms'])} … {fmt1(slow['median_ms'])} ms)",
              medians == sorted(medians))
        # The reports must name the computed fastest/slowest IN THE
        # RANKING ROLE: the set name must share a line with the role
        # word, so a passing mention elsewhere cannot satisfy the guard.
        def in_role(doc, role, name):
            return any(role in line.lower() and name in line
                       for line in doc.splitlines())
        for doc, docname in ((bench, "benchmarks.md"),
                             (index, "claim-index.md"),
                             (html, "index.html")):
            check(f"{docname} names fastest {label} {fast['set']} in role",
                  in_role(doc, "fastest", fast["set"]))
            check(f"{docname} names slowest {label} {slow['set']} in role",
                  in_role(doc, "slowest", slow["set"]))

    # --- 1b. Guide's Falcon-512 sign median and C20 probe repeat count ---
    falcon_sign = timings["timings"]["Falcon"]["Falcon-512"]["sign"]["median_ms"]
    check("migration-guide.md states Falcon-512 sign median",
          any("pure-Python runs" in line and fmt1(falcon_sign) in line
              for line in guide.splitlines()),
          f"median {falcon_sign:.3f} ms")
    c20 = [ln for ln in index.splitlines() if ln.startswith("| C20 |")]
    check("claim-index.md C20 states 3 probe repeats",
          len(c20) == 1 and "3 repeats" in c20[0])
    probe = timings["timings"]["SLH-DSA"]["SLH-DSA-SHA2-128f"]["sign-1024B"]
    check("SLH-DSA-128f message probe has 3 samples",
          len(probe.get("samples_ms", [])) == 3)

    # --- 2. Python sign ordering REVERSES in published C ---
    py_falcon = timings["timings"]["Falcon"]["Falcon-512"]["sign"]["median_ms"]
    py_mldsa = timings["timings"]["ML-DSA"]["ML-DSA-44"]["sign-det"]["median_ms"]
    c_falcon = P.PUBLISHED_C["liboqs_ref_2026"]["Falcon-512"]["sign_ms"]
    c_mldsa = P.PUBLISHED_C["liboqs_ref_2026"]["ML-DSA-44"]["sign_ms"]
    check("Python: Falcon-512 signs faster than ML-DSA-44",
          py_falcon < py_mldsa, f"{py_falcon:.3f} < {py_mldsa:.3f} ms")
    check("Published C: ML-DSA-44 signs faster than Falcon-512",
          c_mldsa < c_falcon, f"{c_mldsa:.5f} < {c_falcon:.5f} ms")
    check("benchmarks.md states the ordering reverses",
          "reverses" in bench.lower() and "Falcon-512" in bench)
    check("index.html states the ordering reverses",
          "reverses" in html.lower() and "Falcon-512" in html)
    check("benchmarks.md: SLH-DSA-128s slowest signer in both",
          "128s" in bench and "slowest signer" in bench)

    # --- 3. Pure-Python slowdown ratios (full-precision medians) ---
    ratios = {
        "ML-DSA-44 sign": py_mldsa / c_mldsa,
        "Falcon-512 sign": py_falcon / c_falcon,
        "Falcon-512 keygen": (timings["timings"]["Falcon"]["Falcon-512"]["keygen"]["median_ms"]
                              / P.PUBLISHED_C["liboqs_ref_2026"]["Falcon-512"]["keygen_ms"]),
        "SLH-DSA-128s sign": (timings["timings"]["SLH-DSA"]["SLH-DSA-SHA2-128s"]["sign"]["median_ms"]
                              / P.PUBLISHED_C["pqclean_liboqs_0_10"]["SLH-DSA-SHA2-128s"]["sign_ms"]),
        "SLH-DSA-128f sign": (timings["timings"]["SLH-DSA"]["SLH-DSA-SHA2-128f"]["sign"]["median_ms"]
                              / P.PUBLISHED_C["pqclean_liboqs_0_10"]["SLH-DSA-SHA2-128f"]["sign_ms"]),
    }
    for name, ratio in ratios.items():
        rounded = f"≈ {ratio:.0f}x"
        check(f"benchmarks.md states {name} slowdown {rounded}",
              rounded in bench, f"computed {ratio:.2f}x")
        check(f"index.html states {name} slowdown {rounded}",
              rounded in html, f"computed {ratio:.2f}x")
    lo, hi = int(round(min(ratios.values()))), int(round(max(ratios.values())))
    check(f"benchmarks.md states slowdown range {lo}–{hi}x",
          f"{lo}–{hi}x" in bench)
    check(f"index.html states slowdown range {lo}–{hi}x",
          f"{lo}–{hi}x" in html)

    # --- 4. ML-DSA attempt means (coarse fixed-sample sanity check) ---
    for name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        det = results["attempts"][name]["det"]["mean"]
        fr = results["attempts"][name]["fixed-rnd"]["mean"]
        check(f"benchmarks.md states {name} det mean {det:.2f}",
              f"{det:.2f}" in bench)
        check(f"benchmarks.md states {name} fixed-rnd mean {fr:.2f}",
              f"{fr:.2f}" in bench)
        check(f"claim-index.md states {name} det mean {det:.2f}",
              f"{det:.2f}" in index)

    # --- 5. Falcon NTRUGen attempts/restarts (gen_poly calls // 2) ---
    for name in ("Falcon-512", "Falcon-1024"):
        edge = results["falcon_restarts"][name]
        attempts = edge["keygen_attempts"]
        restarts = edge["keygen_restarts"]
        calls = edge["gen_poly_calls"]
        check(f"{name} attempts {attempts} == gen_poly calls {calls} // 2",
              calls == [2 * a for a in attempts])
        check(f"{name} restarts {restarts} == attempts − 1",
              restarts == [a - 1 for a in attempts])
        check(f"benchmarks.md states {name} attempts {attempts}",
              f"{attempts}" in bench)
        check(f"failure-modes.md states {name} attempts "
              f"{attempts[0]} and {attempts[1]}",
              f"{attempts[0]} and {attempts[1]}" in failmodes)

    # --- 6. ML-DSA-65 latency tail (p99 vs median) ---
    for mode in ("det", "fixed-rnd"):
        op = f"sign-{mode}" if mode == "det" else "sign-fixed-rnd"
        t = timings["timings"]["ML-DSA"]["ML-DSA-65"][op]
        check(f"ML-DSA-65 {mode}: p99 {fmt1(t['p99_ms'])} > "
              f"median {fmt1(t['median_ms'])}",
              t["p99_ms"] > t["median_ms"])
        check(f"benchmarks.md states ML-DSA-65 {mode} p99 "
              f"{fmt1(t['p99_ms'])} ms",
              f"p99 {fmt1(t['p99_ms'])} ms" in bench)

    # --- 7. Falcon padding matrix: all three last-byte trials verify ---
    edge = results["edge_cases"]
    last = edge["falcon_last_byte_tamper_verifies"]
    second = edge["falcon_second_last_byte_tamper_verifies"]
    third = edge["falcon_third_last_byte_tamper_verifies"]
    check("all three last-byte tamper trials verify=True",
          last is True and second is True and third is True,
          f"last={last} second={second} third={third}")
    check("index.html F2 scopes the padding result to the vendored "
          "reference verifier",
          "reference verifier" in html)
    check("failure-modes.md scopes the padding result to the vendored "
          "reference verifier",
          "reference verifier" in failmodes)

    # --- 8. UNTESTABLE count and IDs ---
    untestable = re.findall(r"\| (C\d+) \| [^|]*\| UNTESTABLE \|", index)
    check(f"claim index has {len(untestable)} UNTESTABLE rows",
          len(untestable) >= 1)
    check("index.html states the UNTESTABLE count",
          str(len(untestable)) in html or
          ["One", "Two", "Three", "Four", "Five", "Six", "Seven",
           "Eight"][len(untestable) - 1] in html)
    for cid in untestable:
        check(f"index.html lists UNTESTABLE {cid}", cid in html)

    # --- 9. C51 check count from the committed benchmark log ---
    m = re.search(r"RESULT: all (\d+) checks PASSED", log)
    check("benchmark.log has a passing RESULT line", m is not None)
    if m:
        check(f"claim-index.md states all {m.group(1)} checks PASSED",
              f"all {m.group(1)} checks PASSED" in index)

    # --- 10. Keygen medians cited in the guide (as a range) ---
    med44 = timings["timings"]["ML-DSA"]["ML-DSA-44"]["keygen"]["median_ms"]
    med65 = timings["timings"]["ML-DSA"]["ML-DSA-65"]["keygen"]["median_ms"]
    check("migration-guide.md states the ML-DSA-44/65 keygen range",
          f"{fmt1(med44)}–{fmt1(med65)} ms" in guide,
          f"computed {fmt1(med44)}–{fmt1(med65)} ms")

    print("")
    if FAILURES:
        print(f"RESULT: FAIL — {len(FAILURES)} narrative assertion(s) failed")
        return 1
    print("RESULT: committed narrative matches committed timings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
