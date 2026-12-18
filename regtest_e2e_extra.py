"""
regtest_e2e_extra.py - the three regtest checks the review (2026-12-16) found
missing. Regtest only: never point this at mainnet or signet.

    X1. CSV boundary. A coin confirmed at height hc with CSV 144 can be mined
        in block hc+144, so the mempool should accept the delayed hot spend
        when the tip is hc+143 (mempool checks against tip+1), not hc+144.
    X2. The actual race. After maturity the thief broadcasts the hot spend
        as v2. Can the owner's v3 cold cancel replace it, and what does it
        have to pay?
    X3. Pinning by the thief. The thief adds one large, low-feerate child to
        his own v2 spend (allowed: his spend is not TRUC). How much more must
        the cancel pay now? (Core 31+ cluster mempool: 64 tx / 101 kvB.)

Run (fresh regtest node, -rpcuser=btc -rpcpassword=btc, default port 18443):
    python3 regtest_e2e.py        # the original checks, run first or not at all
    python3 regtest_e2e_extra.py
Writes docs/regtest-extra-results.json.
"""
from __future__ import annotations

import json
import os

import btclib_min as B
import vault_proto as V
from regtest_e2e import rpc, coinbase_outpoint, build, p2tr_for, sign_note_leaf, testaccept

HERE = os.path.dirname(os.path.abspath(__file__))
OUT: dict = {"tests": []}


def record(name, ok, detail):
    OUT["tests"].append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"  {'OK' if ok else 'XX'} {name}\n      {detail}")


def fresh_note_coin():
    """Mine one block whose coinbase pays the note; return (outpoint, height)."""
    addr = B.encode_bech32m("bcrt", 1, V.NOTE.output_key)
    rpc("generatetoaddress", 1, addr)
    hc = rpc("getblockcount")
    return coinbase_outpoint(hc), hc


def mine_to(height):
    burn = B.encode_bech32m("bcrt", 1, B.taproot_tweak(V.KEYS.pk(V.KEYS.fees[3]), None)[0])
    n = height - rpc("getblockcount")
    if n > 0:
        rpc("generatetoaddress", n, burn)


def thief_spend(cb, fee):
    tx = build(cb, p2tr_for(V.KEYS.hot), [], fee=fee, sequence=V.D_DELAY, version=2)
    sign_note_leaf(tx, 0, V.KEYS.hot, cb)
    return tx


def cancel_spend(cb, fee):
    tx = build(cb, p2tr_for(V.KEYS.cold), [], fee=fee, version=3)
    sign_note_leaf(tx, 1, V.KEYS.cold, cb)
    return tx


def testaccept_big(tx):
    """testmempoolaccept with the maxfeerate ceiling lifted.

    The RPC's default maxfeerate is 0.1 BTC/kvB (10,000 sat/vB), and a cancel
    that has to refund a large pinning child of a small note can sit above it.
    Without this the bisection below stops far too early and reports "impossible"
    instead of the real threshold.
    """
    try:
        r = rpc("testmempoolaccept", [tx.serialize().hex()], 0.99)
        return r[0]
    except RuntimeError as e:
        s = str(e)
        return {"allowed": False, "reject-reason": s[:300]}


def min_cancel_fee(cb, lo, hi):
    """Smallest cancel fee (sats) the node accepts as a replacement, by bisection."""
    if not testaccept_big(cancel_spend(cb, hi)).get("allowed"):
        return None
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if testaccept_big(cancel_spend(cb, mid)).get("allowed"):
            hi = mid
        else:
            lo = mid
    return hi


def main():
    print("Bitcoin Core:", rpc("getnetworkinfo")["subversion"])
    mine_to(110)

    # ---------------- X1: CSV boundary ----------------
    cb, hc = fresh_note_coin()
    mine_to(hc + V.D_DELAY - 2)
    t = thief_spend(cb, 2_000)
    a = testaccept(t)
    record("X1a tip = hc+142: delayed hot spend rejected", a.get("allowed") is False,
           f"hc={hc}, tip={rpc('getblockcount')}, reason={a.get('reject-reason')}")
    mine_to(hc + V.D_DELAY - 1)
    b = testaccept(t)
    record("X1b tip = hc+143: delayed hot spend already accepted (mempool uses tip+1)",
           b.get("allowed") is True,
           f"tip={rpc('getblockcount')}, allowed={b.get('allowed')}, reason={b.get('reject-reason','-')}")

    # ---------------- X2: race after maturity ----------------
    thief_fee = 2_000
    rpc("sendrawtransaction", t.serialize().hex())
    t_id = t.txid()[::-1].hex()
    need = min_cancel_fee(cb, 0, 200_000)
    record("X2a v3 cold cancel can replace the thief's v2 hot spend",
           need is not None,
           f"thief fee {thief_fee} sat ({t.vsize()} vB); smallest accepted cancel fee = {need} sat "
           f"({cancel_spend(cb, need or 0).vsize()} vB)")
    if need:
        c = cancel_spend(cb, need)
        rpc("sendrawtransaction", c.serialize().hex())
        mem = set(rpc("getrawmempool"))
        record("X2b after broadcast the cancel replaced the thief spend",
               c.txid()[::-1].hex() in mem and t_id not in mem,
               f"cancel in mempool={c.txid()[::-1].hex() in mem}, thief evicted={t_id not in mem}")
    rpc("generatetoaddress", 1, B.encode_bech32m("bcrt", 1, V.NOTE.output_key))

    # ---------------- X3: thief pins with a big low-feerate child ----------------
    cb3, hc3 = fresh_note_coin()
    mine_to(hc3 + V.D_DELAY - 1)
    t3 = thief_spend(cb3, 2_000)
    rpc("sendrawtransaction", t3.serialize().hex())
    t3_out = B.TxOut(t3.outputs[0].value, t3.outputs[0].script_pubkey)
    n_out = 2_000
    dust_spk = p2tr_for(V.KEYS.fees[4])
    child = B.Tx(version=2, locktime=0,
                 inputs=[B.TxIn(t3.txid(), 0, b"", 0xFFFFFFFD)],
                 outputs=[B.TxOut(330, dust_spk) for _ in range(n_out)])
    child.inputs[0].witness = [bytes(64)]
    child_fee = child.vsize() * 1           # 1 sat/vB
    change = t3_out.value - 330 * n_out - child_fee
    child.outputs.append(B.TxOut(change, p2tr_for(V.KEYS.hot)))
    child_fee = child.vsize() * 1
    child.outputs[-1].value = t3_out.value - 330 * n_out - child_fee
    child.inputs[0].witness = [V.sign_keypath(child, 0, [t3_out], V.KEYS.hot)]
    ok_child = True
    try:
        rpc("sendrawtransaction", child.serialize().hex())
    except RuntimeError as e:
        ok_child = False
        record("X3a thief's pinning child accepted", False, str(e)[:200])
    if ok_child:
        record("X3a thief's pinning child accepted", True,
               f"child {child.vsize():,} vB at 1 sat/vB = {child_fee:,} sat")
        need3 = min_cancel_fee(cb3, 0, 3_000_000)
        record("X3b cancel fee needed with the pin in place", need3 is not None,
               f"without pin ~{need} sat; with pin {need3} sat "
               f"(thief spend fee 2,000 + child fee {child_fee:,})")

    with open(os.path.join(HERE, "docs", "regtest-extra-results.json"), "w") as f:
        json.dump(OUT, f, indent=1)
    passed = sum(t["ok"] for t in OUT["tests"])
    print(f"\n=== regtest extra: {passed}/{len(OUT['tests'])} ===")
    raise SystemExit(0 if passed == len(OUT["tests"]) else 1)


if __name__ == "__main__":
    main()
