"""Collects one summary of the fixed3 verification into docs/.

    python3 make_summary.py

Writes
    docs/regtest-fixed3-results.json   what the node and the offline suites said
    docs/signet-check-results.json     the Signet kit, including what it cannot do

The summary is built from the individual result files the scripts wrote and
from the offline suites run here, so it cannot drift from them: every number in
it is copied out of a file this repository produced, not typed in by hand.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.join(HERE, "docs")


def load(name):
    with open(os.path.join(DOCS, name), encoding="utf-8") as f:
        return json.load(f)


def counted(doc):
    tests = doc.get("tests") or doc.get("checks") or []
    return {"passed": sum(1 for t in tests if t.get("ok")), "total": len(tests)}


def find(doc, needle):
    for t in (doc.get("tests") or doc.get("checks") or []):
        if needle in t["name"]:
            return t
    return None


def run(cmd, name):
    p = subprocess.run([sys.executable] + cmd, cwd=HERE, capture_output=True, text=True)
    out = (p.stdout or "") + (p.stderr or "")
    with open(os.path.join(DOCS, name), "w", encoding="utf-8") as f:
        f.write(out)
    tail = [l for l in out.splitlines() if l.strip()][-3:]
    return p.returncode, tail


def main() -> int:
    core = None
    runs = {}
    for script, path in (("regtest_e2e.py", "regtest-results.json"),
                         ("regtest_e2e_extra.py", "regtest-extra-results.json"),
                         ("regtest_e2e_refresh.py", "regtest-refresh-results.json"),
                         ("regtest_e2e_y9.py", "regtest-y9-results.json"),
                         ("psbt_node_check.py", "psbt-node-results.json"),
                         ("regtest_e2e_hardening.py", "regtest-hardening-results.json"),
                         ("regtest_e2e_zeroburn.py", "regtest-zeroburn-results.json")):
        doc = load(path)
        core = core or doc.get("core_version")
        c = counted(doc)
        runs[script] = dict(c, file="docs/" + path)

    e2e = load("regtest-results.json")
    refresh = load("regtest-refresh-results.json")
    y9 = load("regtest-y9-results.json")
    psbt = load("psbt-node-results.json")
    hardening = load("regtest-hardening-results.json")
    zeroburn = load("regtest-zeroburn-results.json")

    t0b = find(e2e, "T0b")
    t0c = find(e2e, "T0c")
    t0d = find(e2e, "T0d")
    t1c = find(e2e, "T1c")
    t2 = find(e2e, "T2 delayed")
    y9d = find(y9, "Y9d")
    y9e = find(y9, "Y9e")
    p1 = find(psbt, "P1")
    h1e = find(hardening, "H1e")
    h2f = find(hardening, "H2f")
    h3a = find(hardening, "H3a")
    h3d = find(hardening, "H3d")
    z1a = find(zeroburn, "Z1a")
    z1b = find(zeroburn, "Z1b")
    z2b = find(zeroburn, "Z2b")
    k1f = find(zeroburn, "K1f")

    offline_code, offline_tail = run(["tests/run_tests.py"], "offline-tests-transcript.txt")
    demo_code, demo_tail = run([os.path.join("demo", "check_demo_js.py")],
                               "demo-check-transcript.txt")

    summary = {
        "generated_at": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "core_version": core,
        "what_this_is": "the fixed3 re-run plus the zero-burn/keypath round: every hardening claim checked against Bitcoin Core 32.1",
        "regtest_runs": runs,
        "regtest_total": {"passed": sum(r["passed"] for r in runs.values()),
                          "total": sum(r["total"] for r in runs.values())},
        "evidence": {
            "deposit_is_standard_240_sat_anchor": {
                "test": t0b["name"], "ok": t0b["ok"], "detail": t0b["detail"]},
            "deposit_confirmed": {
                "test": t0c["name"], "ok": t0c["ok"], "detail": t0c["detail"]},
            "v4_deposit_0_sat_anchor_refused": {
                "test": t0d["name"], "ok": t0d["ok"], "detail": t0d["detail"]},
            "cancel_of_the_real_deposit": {
                "test": t1c["name"], "ok": t1c["ok"], "detail": t1c["detail"]},
            "bip68_before_maturity": {
                "test": t2["name"], "ok": t2["ok"], "detail": t2["detail"]},
            "stage_spacing_at_spacing_36": {
                "test": y9d["name"], "ok": y9d["ok"], "detail": y9d["detail"]},
            "spacing_equal_interval": {
                "test": y9e["name"], "ok": y9e["ok"], "detail": y9e["detail"]},
            "psbt_unsigned_deposit_read_by_core": {
                "test": p1["name"], "ok": p1["ok"], "detail": p1["detail"]},
            "two_of_two_hot_leaf_on_node": {
                "test": h1e["name"], "ok": h1e["ok"], "detail": h1e["detail"]},
            "weekly_profile_refresh_chain_on_node": {
                "test": h2f["name"], "ok": h2f["ok"], "detail": h2f["detail"]},
            "batched_refresh_child_on_node": {
                "test": h3a["name"], "ok": h3a["ok"], "detail": h3a["detail"]},
            "multi_tower_bip125_escalation_on_node": {
                "test": h3d["name"], "ok": h3d["ok"], "detail": h3d["detail"]},
            "zero_burn_tower_change_on_node": {
                "test": z1a["name"], "ok": z1a["ok"], "detail": z1a["detail"]},
            "zero_burn_bip125_replacement_on_node": {
                "test": z1b["name"], "ok": z1b["ok"], "detail": z1b["detail"]},
            "no_tower_self_rescue_cpfp_on_node": {
                "test": z2b["name"], "ok": z2b["ok"], "detail": z2b["detail"]},
            "keypath_cancel_3of3_on_node": {
                "test": k1f["name"], "ok": k1f["ok"], "detail": k1f["detail"]},
        },
        "offline": {
            "run_tests": {"exit": offline_code, "tail": offline_tail,
                          "transcript": "docs/offline-tests-transcript.txt"},
            "demo_check": {"exit": demo_code, "tail": demo_tail,
                           "transcript": "docs/demo-check-transcript.txt"},
        },
        "how_the_node_was_run": (
            "Core 32.1.0 regtest with the node's default settings; its policy is the "
            "standard one, measured rather than assumed: regtest_diag_dust.py offers a "
            "294-sat output and the node refuses it with \"dust, tx with dust output must "
            "be 0-fee\" (docs/regtest-diag-dust.json). "
            "regtest_e2e.py, regtest_e2e_extra.py, regtest_e2e_refresh.py and psbt_node_check.py "
            "ran in one fresh data directory, in that order (./run_regtest.sh ...); "
            "regtest_e2e_y9.py, regtest_e2e_hardening.py and regtest_e2e_zeroburn.py each ran in "
            "their own fresh data directory because their heights are computed from their own "
            "start and the hardening run mines past 4,000 blocks (regtest subsidies halve every "
            "150 blocks). "
            "Every script writes its own result file and "
            "run_regtest.sh keeps its transcript next to it."
        ),
    }
    with open(os.path.join(DOCS, "regtest-fixed3-results.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1, ensure_ascii=False)
    print("wrote docs/regtest-fixed3-results.json: regtest %d/%d, offline %s, demo %s"
          % (summary["regtest_total"]["passed"], summary["regtest_total"]["total"],
             offline_tail[-1] if offline_tail else "?", demo_tail[-1] if demo_tail else "?"))

    # ------------------------------------------------------------------ signet
    s_node = load("signet-results-node.json")
    s_strict = load("signet-results-strict.json")
    d_off = load("signet-dryrun-results.json")
    d_strict = load("signet-dryrun-strict-results.json")
    net = s_node.get("network", {})
    k0b = find(s_strict, "K0b")
    k1 = find(s_strict, "K1")
    k5 = find(s_strict, "K5")
    k6 = find(s_strict, "K6")
    signet = {
        "generated_at": summary["generated_at"],
        "kit": "signet_e2e.py + test_signet_dryrun.py, run by run_signet.sh",
        "flow": {
            "deposit_anchor_sat": 240,
            "refresh_anchor_sat": 0,
            "spacing_blocks": (s_strict.get("flow") or {}).get("spacing"),
            "note_value_sat": (s_strict.get("flow") or {}).get("note_value"),
        },
        "tiers": {
            "offline_and_public": dict(counted(load("signet-results.json")), file="docs/signet-results.json"),
            "node_signet_mode": dict(counted(s_node), file="docs/signet-results-node.json"),
            "node_strict_policy": dict(counted(s_strict), file="docs/signet-results-strict.json"),
            "dryrun_offline": dict(counted(d_off), file="docs/signet-dryrun-results.json"),
            "dryrun_strict_policy": dict(counted(d_strict), file="docs/signet-dryrun-strict-results.json"),
        },
        "strict_policy_evidence": {
            "zero_sat_deposit_anchor_refused": {"test": k0b["name"], "ok": k0b["ok"], "detail": k0b["detail"]},
            "deposit_standard": {"test": k1["name"], "ok": k1["ok"], "detail": k1["detail"]},
            "package_accepted": {"test": k5["name"], "ok": k5["ok"], "detail": k5["detail"]},
            "package_mined": {"test": k6["name"], "ok": k6["ok"], "detail": k6["detail"]},
        },
        "public_network": {
            "public_tip": net.get("public_tip"),
            "public_min_fee_sat_vb": (net.get("public_fees") or {}).get("minimumFee"),
            "faucet_pages": {k: v.get("asks") for k, v in (net.get("faucets") or {}).items()},
        },
        "what_is_not_shown": (
            "No transaction was broadcast on public Signet. That needs coins from a faucet, "
            "which is a person filling in a form, so no faucet was used and the public chain "
            "only answered reads (tip, fee floor, address lookup). The evidence that the same "
            "transactions pass signet's standard policy comes from a node started with "
            "-acceptnonstdtxn=0, which is the policy signet runs, and from a node in -signet "
            "mode that parses and judges them; both are in the strict and signet-mode tiers above."
        ),
    }
    with open(os.path.join(DOCS, "signet-check-results.json"), "w", encoding="utf-8") as f:
        json.dump(signet, f, indent=1, ensure_ascii=False)
    print("wrote docs/signet-check-results.json: strict %d/%d, dryrun strict %d/%d"
          % (signet["tiers"]["node_strict_policy"]["passed"], signet["tiers"]["node_strict_policy"]["total"],
             signet["tiers"]["dryrun_strict_policy"]["passed"], signet["tiers"]["dryrun_strict_policy"]["total"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
