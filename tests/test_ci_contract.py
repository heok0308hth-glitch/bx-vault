"""The CI workflows and the regtest runner must keep the contract the rest of
the repository relies on:

* ci.yml runs the offline suite (which includes the BIP vectors and the
  conformance cases), the quickjs demo check, the Playwright browser check and
  the offline Signet dry run, and installs quickjs + Playwright for them;
* regtest.yml goes through run_regtest.sh (fresh node per script, FRESH=1) and
  names every regtest script, including exp_v62_fixcheck.py and
  regtest_e2e_ladder.py, instead of starting one node for one script;
* run_regtest.sh has no pipe into tee, reports the number of failed scripts as
  its exit status, and maps every script to its transcript name;
* every regtest script exits non-zero when any of its checks failed (before
  v8 six of them wrote a results JSON, printed "13/13" or "3/13" and still
  exited 0, so run_regtest.sh could not see a failed check).
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

REGTEST_SCRIPTS = (
    "regtest_e2e.py", "regtest_e2e_extra.py", "regtest_e2e_refresh.py",
    "regtest_e2e_y9.py", "psbt_node_check.py", "regtest_e2e_hardening.py",
    "regtest_e2e_zeroburn.py", "regtest_e2e_ladder.py", "exp_v62_fixcheck.py",
)


def _read(rel: str) -> str:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def _checks():
    ci = _read(".github/workflows/ci.yml")
    reg = _read(".github/workflows/regtest.yml")
    sh = _read("run_regtest.sh")

    yield ("ci.yml runs vectors and the full offline suite",
           "test_vectors.py" in ci and "tests/run_tests.py" in ci)
    yield ("ci.yml installs quickjs and runs demo/check_demo_js.py",
           "quickjs" in ci and "demo/check_demo_js.py" in ci)
    yield ("ci.yml installs Playwright Chromium and runs demo/check_demo_playwright.py",
           "demo/check_demo_playwright.py" in ci and "playwright" in ci and "chromium" in ci)
    yield ("ci.yml runs the offline Signet dry run (test_signet_dryrun.py)",
           "test_signet_dryrun.py" in ci)
    yield ("regtest.yml runs the scripts through run_regtest.sh, not a hand-started node",
           "run_regtest.sh" in reg and "-daemon" not in reg)
    missing = [s for s in REGTEST_SCRIPTS if s not in reg]
    yield ("regtest.yml names all %d regtest scripts" % len(REGTEST_SCRIPTS),
           not missing)
    yield ("regtest.yml pins FRESH=1 so each script gets a fresh node",
           re.search(r"FRESH:\s*[\"']?1", reg) is not None)
    yield ("regtest.yml checks that run_regtest.sh returns non-zero for a failing script",
           "_ci_fail_probe.py" in reg and 'test "$rc" -eq 1' in reg)
    yield ("run_regtest.sh defaults FRESH to 1", 'FRESH="${FRESH:-1}"' in sh)
    yield ("run_regtest.sh keeps a real exit status (no tee pipe, exits with failed count)",
           "| tee" not in sh and "|tee" not in sh
           and 'exit "$failed"' in sh and "failed=$((failed + 1))" in sh)
    yield ("run_regtest.sh maps the ladder and fixcheck transcripts",
           "regtest_e2e_ladder" in sh and "exp_v62_fixcheck" in sh)
    yield ("run_regtest.sh copies core/bitcoin.conf.example when bitcoin.conf is missing",
           "bitcoin.conf.example" in sh)
    bad_exit = []
    for name in REGTEST_SCRIPTS:
        text = _read(name)
        if name == "psbt_node_check.py":
            good = "return 0 if passed == len" in text
        else:
            good = ("SystemExit(0 if" in text) or ("raise SystemExit(0 if passed" in text)
        if not good:
            bad_exit.append(name)
    yield ("every regtest script exits non-zero when a check fails", not bad_exit)


def run(verbose: bool = True):
    passed = failed = 0
    for name, ok in _checks():
        if ok:
            passed += 1
            if verbose:
                print("  ok    %s" % name)
        else:
            failed += 1
            if verbose:
                print("  FAIL  %s" % name)
    return passed, failed


if __name__ == "__main__":
    print("tests/test_ci_contract.py")
    p, f = run()
    print("%d passed, %d failed" % (p, f))
    sys.exit(1 if f else 0)
