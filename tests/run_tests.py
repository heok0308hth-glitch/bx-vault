#!/usr/bin/env python3
"""Run every test in this repository and summarise.

    python3 tests/run_tests.py

Exit status is 0 only when everything passes.
"""
from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import test_codec       # noqa: E402
import test_vault       # noqa: E402
import test_conformance  # noqa: E402
import test_refresh      # noqa: E402
import test_psbt         # noqa: E402
import test_ci_contract  # noqa: E402
import test_hygiene      # noqa: E402


def run_script(name: str, args: list[str] | None = None) -> tuple[int, str]:
    path = os.path.join(ROOT, name)
    proc = subprocess.run([sys.executable, path] + (args or []),
                          capture_output=True, text=True, cwd=ROOT)
    lines = (proc.stdout or proc.stderr).strip().splitlines()
    for line in lines:
        if "TOTAL" in line or line.endswith("passed"):
            return proc.returncode, line.strip()
    return proc.returncode, lines[-1].strip() if lines else ""


def main() -> int:
    total_passed = total_failed = 0
    failures = []

    for module in (test_codec, test_vault, test_refresh, test_psbt,
                   test_ci_contract, test_hygiene):
        print("=" * 78)
        print(module.__name__.replace("test_", "tests/test_") + ".py")
        print("=" * 78)
        p, f = module.run(verbose=True)
        total_passed += p
        total_failed += f
        if f:
            failures.append(module.__name__)
        print("%d passed, %d failed\n" % (p, f))

    print("=" * 78)
    print("official BIP vectors")
    print("=" * 78)
    code, last = run_script("test_vectors.py")
    print("  %s" % last)
    if code != 0:
        total_failed += 1
        failures.append("test_vectors.py")

    print("=" * 78)
    print("consensus edge cases (verifier vs BIP-341/342)")
    print("=" * 78)
    code, last = run_script("tests/test_conformance.py")
    print("  %s" % last)
    if code != 0:
        total_failed += 1
        failures.append("tests/test_conformance.py")

    print("\n" + "=" * 78)
    print("scenario runners")
    print("=" * 78)
    for script in ("vault_proto.py", "refresh_chain.py", "psbt_export.py", "smscodec.py"):
        code, last = run_script(script)
        status = "ok" if code == 0 else "FAILED"
        print("  %-16s %s  %s" % (script, status, last[:60]))
        if code != 0:
            total_failed += 1
            failures.append(script)

    print("\n" + "=" * 78)
    print("%d checks passed, %d failed" % (total_passed, total_failed))
    if failures:
        print("failed: %s" % ", ".join(failures))
    print("=" * 78)
    return 1 if total_failed else 0


if __name__ == "__main__":
    sys.exit(main())
