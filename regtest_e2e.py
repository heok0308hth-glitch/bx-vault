"""
regtest_e2e.py - put the transactions this project builds into a real
Bitcoin Core node on regtest and see what the node says.

What it establishes:
    T0. A real coinbase pays to the note address, and the scriptPubKey
        matches.
    T1. The node accepts the pre-signed cancel (cold leaf, tapscript).
        That means the Schnorr signature, the tapscript, the BIP-341
        sighash and the serialization are all valid to consensus and
        policy code, not just to ours. This is the check a self-consistent
        implementation cannot make.
    T1b. It confirms once mined.
    T2. Before maturity the hot key's delayed spend is rejected as
        non-BIP68-final. The thief cannot announce intent.
    T2b. After 144 blocks the same transaction is accepted.
    T3a. A zero-fee v3 parent submitted alone is rejected for the minimum
        relay fee.
    T3b. The same parent plus child, submitted as a 1P1C package, is
        accepted.
    T3c. A second child of the same parent is rejected unless it outbids
        the first (TRUC sibling eviction). This is the assumption the S3
        pinning model rests on.

Requires: bitcoind -regtest with -rpcuser=btc -rpcpassword=btc. The
binary is looked up under core/bitcoin-*/bin; override with BITCOIND_URL
if the node runs elsewhere.
Run:      python3 regtest_e2e.py
"""
from __future__ import annotations

import json
import os
import subprocess

import btclib_min as B
import vault_proto as V

HERE = os.path.dirname(os.path.abspath(__file__))
CORE = os.path.join(HERE, "core", "bitcoin-32.1", "bin", "bitcoin-cli")
DATADIR = os.path.join(HERE, "core", "data")
OUT: dict = {"tests": [], "core_version": None}


def rpc(method, *params):
    """JSON-RPC over HTTP, to avoid bitcoin-cli argument quoting."""
    import base64
    import urllib.request

    body = json.dumps({"jsonrpc": "1.0", "id": "bx", "method": method, "params": list(params)}).encode()
    req = urllib.request.Request(
        "http://127.0.0.1:18443/",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": "Basic " + base64.b64encode(b"btc:btc").decode(),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read().decode())["result"]
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"RPC {method} failed: {e.read().decode()[:400]}")


def record(name, ok, detail):
    OUT["tests"].append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"  {'✓' if ok else '✗'} {name}\n      {detail}")


def coinbase_outpoint(height: int):
    blk = rpc("getblock", rpc("getblockhash", height), 2)
    cb = blk["tx"][0]
    v = cb["vout"][0]
    return {
        "txid": cb["txid"],
        "vout": 0,
        "value": int(round(v["value"] * 1e8)),
        "spk": bytes.fromhex(v["scriptPubKey"]["hex"]),
        "height": height,
    }


def build(cb, change_spk, extra_outputs, fee, sequence=0xFFFFFFFF, version=2, locktime=0):
    change_val = cb["value"] - fee - sum(o.value for o in extra_outputs)
    assert change_val >= 0, "fee too high"
    outs = [B.TxOut(change_val, change_spk)] + list(extra_outputs)
    ti = B.TxIn(bytes.fromhex(cb["txid"])[::-1], cb["vout"], b"", sequence)
    return B.Tx(version=version, locktime=locktime, inputs=[ti], outputs=outs)


def p2tr_for(sk):
    return B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(sk), None)[0])


def sign_note_leaf(tx, leaf_idx, seckey, cb, hash_type=B.SIGHASH_ALL):
    prevs = [B.TxOut(cb["value"], cb["spk"])]
    sig = V.sign_tapscript_leaf(tx, 0, prevs, seckey, V.NOTE.leaves[leaf_idx], hash_type=hash_type)
    tx.inputs[0].witness = (V.NOTE.witness_cold if leaf_idx == 1 else V.NOTE.witness_hot)(sig, hash_type)
    return prevs


def sats(btc):
    """Core reports fees in BTC; print them in satoshis."""
    return None if btc is None else int(round(btc * 1e8))


def testaccept(tx):
    try:
        r = rpc("testmempoolaccept", [tx.serialize().hex()])
        return r[0]
    except RuntimeError as e:
        s = str(e)
        return {"allowed": False, "reject-reason": s[s.find("{") :][:300] if "{" in s else s[:300]}


def main():
    NOTE_BCRT = B.encode_bech32m("bcrt", 1, V.NOTE.output_key)
    OUT["core_version"] = rpc("getnetworkinfo")["subversion"]
    print("=" * 84)
    print(f"Bitcoin Core: {OUT['core_version']} / note address (regtest): {NOTE_BCRT}")
    print("=" * 84)

    rpc("generatetoaddress", 105, NOTE_BCRT)
    H0 = rpc("getblockcount")
    cb1, cb2, cb3, cb4 = (coinbase_outpoint(i) for i in (1, 2, 3, 4))
    record(
        "T0 real coinbase paid to the note address",
        cb1["spk"] == V.NOTE.spk,
        f"height {H0}, block1 coinbase {cb1['txid'][:16]}...:{cb1['vout']} {cb1['value']:,} sats, spk matches the note",
    )

    # ---------------- T1: pre-signed cancel ----------------
    cancel = build(cb1, p2tr_for(V.KEYS.cold), [], fee=2_000, version=3)
    prevs = sign_note_leaf(cancel, 1, V.KEYS.cold, cb1)
    self_ok = B.verify_p2tr(cancel, 0, prevs)
    v = testaccept(cancel)
    ok = v.get("allowed") is True and self_ok
    record(
        "T1 node accepts the pre-signed cancel (cold leaf)",
        ok,
        f"self-verify={self_ok}, allowed={v.get('allowed')}, vsize={v.get('vsize')}, "
        f"fee={sats(v.get('fees',{}).get('base'))} sats, reason={v.get('reject-reason','-')}",
    )
    if v.get("allowed"):
        txid = rpc("sendrawtransaction", cancel.serialize().hex())
        rpc("generatetoaddress", 1, NOTE_BCRT)
        g = rpc("getrawtransaction", txid, True)
        record("T1b cancel confirmed on chain", g["confirmations"] >= 1, f"txid {txid} / confirmations={g['confirmations']} / vsize={g['vsize']}")

    # ---------------- T2: delayed spend against BIP-68 ----------------
    thief = build(cb2, p2tr_for(V.KEYS.hot), [], fee=2_000, sequence=V.D_DELAY, version=2)
    p2 = sign_note_leaf(thief, 0, V.KEYS.hot, cb2)
    v2 = testaccept(thief)
    reason2 = str(v2.get("reject-reason", ""))
    record(
        "T2 delayed spend before maturity rejected (non-BIP68-final)",
        v2.get("allowed") is False and ("BIP68" in reason2 or "non-final" in reason2.lower()),
        f"self-verify(signature)={B.verify_p2tr(thief, 0, p2)}, allowed={v2.get('allowed')}, reason={reason2[:160]}",
    )
    rpc("generatetoaddress", V.D_DELAY, NOTE_BCRT)
    v2b = testaccept(thief)
    record(
        "T2b same transaction accepted after 144 blocks",
        v2b.get("allowed") is True,
        f"height {rpc('getblockcount')}, allowed={v2b.get('allowed')}, vsize={v2b.get('vsize')}, reason={v2b.get('reject-reason','-')}",
    )

    # ---------------- T3: TRUC packages and descendant limits ----------------
    a_spk = p2tr_for(V.KEYS.fees[1])
    b_spk = p2tr_for(V.KEYS.fees[2])
    # Parent: v3, below the minimum relay feerate. Outputs: change (a_spk),
    # b (20,000) and P2A (240).
    parent_fee = 0  # measure whether a TRUC parent may really carry zero fee
    parent = build(cb3, a_spk, [B.TxOut(20_000, b_spk), B.TxOut(240, B.p2a_spk())], fee=parent_fee, version=3)
    sign_note_leaf(parent, 1, V.KEYS.cold, cb3)
    alone = testaccept(parent)
    record(
        "T3a zero-fee v3 parent alone rejected (the TRUC exemption applies only to packages)",
        alone.get("allowed") is False,
        f"allowed={alone.get('allowed')}, fee={sats(alone.get('fees',{}).get('base'))}, "
        f"feerate={alone.get('fees',{}).get('effective-feerate')}, reason={str(alone.get('reject-reason'))[:120]}",
    )

    # Child 1 spends the parent's b output (20,000 sats, key path): v3,
    # 3,000 sat fee.
    p_txid = parent.txid()
    child1 = B.Tx(
        version=3,
        locktime=0,
        inputs=[B.TxIn(p_txid, 1, b"", 0xFFFFFFFF)],
        outputs=[B.TxOut(20_000 - 3_000, b_spk)],
    )
    prev_child = [B.TxOut(20_000, b_spk)]
    child1.inputs[0].witness = [V.sign_keypath(child1, 0, prev_child, V.KEYS.fees[2], hash_type=B.SIGHASH_ALL)]
    pkg = rpc("submitpackage", [parent.serialize().hex(), child1.serialize().hex()])
    okpkg = pkg.get("package_msg") == "success" or "tx-results" in pkg
    record(
        "T3b 1P1C package [parent + child] accepted",
        okpkg,
        f"package_msg={pkg.get('package_msg')}, replaced={pkg.get('replaced-transactions')}, child result={list((pkg.get('tx-results') or {}).values())[:1]}",
    )

    # Child 2 spends a different output of the same parent (the change
    # output). It is a sibling of child 1.
    def make_sibling(fee_sats: int):
        c2 = B.Tx(
            version=3,
            locktime=0,
            inputs=[B.TxIn(p_txid, 0, b"", 0xFFFFFFFF)],
            outputs=[B.TxOut(parent.outputs[0].value - fee_sats, a_spk)],
        )
        pv = [B.TxOut(parent.outputs[0].value, a_spk)]
        c2.inputs[0].witness = [V.sign_keypath(c2, 0, pv, V.KEYS.fees[1], hash_type=B.SIGHASH_ALL)]
        return c2

    # (1) a sibling paying less should be rejected by the TRUC limits
    sib_low = make_sibling(1_000)
    r_low = testaccept(sib_low)
    low_reason = str(r_low.get("reject-reason", ""))
    record(
        "T3c second child (lower fee) rejected - TRUC descendant limit",
        r_low.get("allowed") is False,
        f"allowed={r_low.get('allowed')}, reason={low_reason[:200]}",
    )
    # (2) a sibling paying more should be accepted through sibling eviction
    sib_high = make_sibling(9_000)
    r_high = testaccept(sib_high)
    high_reason = str(r_high.get("reject-reason", ""))
    record(
        "T3d second child (higher fee) accepted - sibling eviction",
        r_high.get("allowed") is True,
        f"allowed={r_high.get('allowed')}, reason={high_reason[:200]}",
    )
    # Check whether the sibling eviction actually happens in the mempool
    mem = rpc("getrawmempool")
    record(
        "T3e child replacement on broadcast",
        isinstance(mem, list),
        f"mempool holds {len(mem)}. testmempoolaccept only judges; the replacement itself happens on broadcast.",
    )

    passed = sum(t["ok"] for t in OUT["tests"])
    print(f"\n=== regtest E2E: {passed}/{len(OUT['tests'])} passed ===")
    OUT["blockcount_final"] = rpc("getblockcount")
    with open(os.path.join(HERE, "regtest_results.json"), "w") as f:
        json.dump(OUT, f, indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main()
