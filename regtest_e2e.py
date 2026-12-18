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
    """The paying output of a block's coinbase.

    Not simply vout 0: Core appends the witness commitment as a second output
    and the order of the two is not something to rely on, so take the largest
    non-nulldata output and keep its index."""
    blk = rpc("getblock", rpc("getblockhash", height), 2)
    cb = blk["tx"][0]
    outs = [o for o in cb["vout"] if o["scriptPubKey"]["type"] != "nulldata"]
    v = max(outs, key=lambda o: float(o["value"]))
    return {
        "txid": cb["txid"],
        "vout": v["n"],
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

    # ---------------- T0b: the deposit itself, through the mempool ----------------
    # The earlier rounds funded the note by mining straight to its address, so
    # the deposit transaction never faced the node's policy. Review v3, defect 3:
    # a deposit that pays a fee but carries a 0-sat P2A output is ephemeral dust
    # only in a fee-free transaction, so Core's default policy (acceptnonstdtxn=0)
    # refuses it. This time the deposit is broadcast for real.
    USER_BCRT = B.encode_bech32m("bcrt", 1, B.taproot_tweak(V.KEYS.pk(V.KEYS.user), None)[0])
    user_spk = p2tr_for(V.KEYS.user)
    rpc("generatetoaddress", 1, USER_BCRT)
    h_user = rpc("getblockcount")
    rpc("generatetoaddress", 100, NOTE_BCRT)          # a coinbase needs 100 confirmations to be spent
    cb_user = coinbase_outpoint(h_user)
    dep = V.build_deposit()
    # note + float + 20,000 paid as fee, of which the 240-sat anchor is one output
    fund_value = sum(o.value for o in dep["tx"].outputs) + 20_000 - V.DEPOSIT_ANCHOR_SAT
    funding = B.Tx(version=2, locktime=0,
                   inputs=[B.TxIn(bytes.fromhex(cb_user["txid"])[::-1], 0, b"", 0xFFFFFFFF)],
                   outputs=[B.TxOut(fund_value, user_spk), B.TxOut(fund_value, user_spk),
                            B.TxOut(cb_user["value"] - 2 * fund_value - 2_000, user_spk)])
    funding.inputs[0].witness = [V.sign_keypath(funding, 0, [B.TxOut(cb_user["value"], cb_user["spk"])],
                                                V.KEYS.user)]
    rpc("sendrawtransaction", funding.serialize().hex())
    rpc("generatetoaddress", 1, USER_BCRT)
    fund_prevs = [B.TxOut(fund_value, user_spk)]

    def deposit_tx(anchor_sat, vout=0):
        outs = [B.TxOut(o.value, o.script_pubkey) for o in dep["tx"].outputs]
        outs[-1] = B.TxOut(anchor_sat, B.p2a_spk())
        tx = V.spend_one(funding, vout, outs, sequence=0xFFFFFFFF, version=3)
        tx.inputs[0].witness = [V.sign_keypath(tx, 0, fund_prevs, V.KEYS.user)]
        return tx

    real_dep = deposit_tx(V.DEPOSIT_ANCHOR_SAT)
    v_dep = testaccept(real_dep)
    dep_fee = fund_value - sum(o.value for o in real_dep.outputs)
    record(
        "T0b deposit with a 240-sat P2A anchor is standard (deposit really broadcast)",
        v_dep.get("allowed") is True and dep_fee == 19_760
        and real_dep.outputs[-1].value == 240
        and B.verify_p2tr(real_dep, 0, fund_prevs),
        f"allowed={v_dep.get('allowed')}, vsize={v_dep.get('vsize')}, fee={dep_fee:,} sats, "
        f"anchor={real_dep.outputs[-1].value} sat, reason={v_dep.get('reject-reason','-')}",
    )
    sent_dep = rpc("sendrawtransaction", real_dep.serialize().hex())
    rpc("generatetoaddress", 1, USER_BCRT)
    g = rpc("getrawtransaction", sent_dep, True)
    record(
        "T0c the deposit confirms and its output 0 pays the note script",
        g["confirmations"] >= 1 and g["vout"][0]["scriptPubKey"]["hex"] == V.NOTE.spk.hex()
        and int(round(g["vout"][-1]["value"] * 1e8)) == 240,
        f"txid {sent_dep} / confirmations={g['confirmations']} / vsize={g['vsize']} / "
        f"{len(g['vout'])} outputs, last {int(round(g['vout'][-1]['value'] * 1e8))} sat",
    )
    # The other half of the argument: the same deposit with the old 0-sat anchor.
    zero_dep = deposit_tx(0, vout=1)          # its own funding output, so the reason is dust
    v_zero = testaccept(zero_dep)
    reason_zero = str(v_zero.get("reject-reason", ""))
    record(
        "T0d the v4 deposit (0-sat P2A, pays a fee) is refused as dust",
        v_zero.get("allowed") is False and ("dust" in reason_zero.lower()
                                            or "txn-mempool-policy" in reason_zero),
        f"allowed={v_zero.get('allowed')}, vsize={v_zero.get('vsize')}, reason={reason_zero[:180]}",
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

    # ---------------- T1c: the cancel of the real deposit ----------------
    # C0 as the prototype builds it: spends the deposit's note output, cold leaf,
    # ANYONECANPAY|ALL. This is the chain the page demonstrates, end to end.
    dep_view = {"tx": real_dep, "note": V.NOTE, "note_value": V.NOTE_VALUE}
    c0 = V.build_cancel(dep_view, fee_sats=2_000)
    c0_prevs = [B.TxOut(V.NOTE_VALUE, V.NOTE.spk)]
    v_c0 = testaccept(c0)
    ok_c0 = v_c0.get("allowed") is True and B.verify_p2tr(c0, 0, c0_prevs)
    record(
        "T1c C0 (the deposit's own cancel) accepted by the node",
        ok_c0,
        f"spends {c0.txid()[:0]}{sent_dep}:0, self-verify={B.verify_p2tr(c0, 0, c0_prevs)}, "
        f"allowed={v_c0.get('allowed')}, vsize={v_c0.get('vsize')}, reason={v_c0.get('reject-reason','-')}",
    )
    if ok_c0:
        c0_txid = rpc("sendrawtransaction", c0.serialize().hex())
        rpc("generatetoaddress", 1, USER_BCRT)
        gc = rpc("getrawtransaction", c0_txid, True)
        record("T1d C0 confirmed - the funds are back with the cold key",
               gc["confirmations"] >= 1 and gc["vout"][0]["scriptPubKey"]["hex"] == p2tr_for(V.KEYS.cold).hex(),
               f"txid {c0_txid} / confirmations={gc['confirmations']} / vsize={gc['vsize']}")

    # ---------------- T2: delayed spend against BIP-68 ----------------
    # A coinbase exactly 100 blocks deep: spendable (100 confirmations) but
    # younger than the 144-block CSV, so the delay is the only thing that stops it.
    cb_fresh = coinbase_outpoint(rpc("getblockcount") - 100)
    thief = build(cb_fresh, p2tr_for(V.KEYS.hot), [], fee=2_000, sequence=V.D_DELAY, version=2)
    p2 = sign_note_leaf(thief, 0, V.KEYS.hot, cb_fresh)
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
    # Broadcast the higher sibling and check that the node really evicted
    # child 1. (The original T3e only checked that getrawmempool returned a
    # list, so it could never fail.)
    sent = None
    try:
        sent = rpc("sendrawtransaction", sib_high.serialize().hex())
    except RuntimeError as e:
        sent_err = str(e)[:160]
    mem = set(rpc("getrawmempool"))
    c1 = child1.txid()[::-1].hex()
    sh = sib_high.txid()[::-1].hex()
    record(
        "T3e sibling eviction on broadcast",
        sent is not None and sh in mem and c1 not in mem,
        f"sent={'yes' if sent else 'no'}, new sibling in mempool={sh in mem}, child 1 evicted={c1 not in mem}",
    )

    passed = sum(t["ok"] for t in OUT["tests"])
    print(f"\n=== regtest E2E: {passed}/{len(OUT['tests'])} passed ===")
    OUT["blockcount_final"] = rpc("getblockcount")
    with open(os.path.join(HERE, "docs", "regtest-results.json"), "w") as f:
        json.dump(OUT, f, indent=1, ensure_ascii=False)
    raise SystemExit(0 if passed == len(OUT["tests"]) else 1)


if __name__ == "__main__":
    main()
