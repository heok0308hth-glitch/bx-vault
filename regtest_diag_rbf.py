"""
regtest_diag_rbf.py - what exactly does a replacement have to pay on Core 32.1?

Measured, not assumed:
    E1. thief alone at F sat -> smallest cancel fee (probes the rule directly)
    E2. thief + pinning child (86,113 vB at 1 sat/vB) -> smallest cancel fee
    E3. the same pin at 2 sat/vB (does the cost scale with the pin's feerate?)
    E4. a big pin (150,000 vB, over the 101 kvB cluster limit) -> accepted at all?
Regtest only.
"""
from __future__ import annotations

import json

import btclib_min as B
import vault_proto as V
from regtest_e2e import rpc, coinbase_outpoint, build, p2tr_for, sign_note_leaf


def mine_to(h):
    burn = B.encode_bech32m("bcrt", 1, B.taproot_tweak(V.KEYS.pk(V.KEYS.fees[3]), None)[0])
    n = h - rpc("getblockcount")
    if n > 0:
        rpc("generatetoaddress", n, burn)


def fresh_note():
    rpc("generatetoaddress", 1, B.encode_bech32m("bcrt", 1, V.NOTE.output_key))
    h = rpc("getblockcount")
    return coinbase_outpoint(h), h


def testaccept_big(tx):
    try:
        return rpc("testmempoolaccept", [tx.serialize().hex()], 0.99)[0]
    except RuntimeError as e:
        return {"allowed": False, "reject-reason": str(e)[:300]}


def thief_spend(cb, fee):
    tx = build(cb, p2tr_for(V.KEYS.hot), [], fee=fee, sequence=V.D_DELAY, version=2)
    sign_note_leaf(tx, 0, V.KEYS.hot, cb)
    return tx


def cancel_spend(cb, fee):
    tx = build(cb, p2tr_for(V.KEYS.cold), [], fee=fee, version=3)
    sign_note_leaf(tx, 1, V.KEYS.cold, cb)
    return tx


def smallest(cb, lo, hi):
    if not testaccept_big(cancel_spend(cb, hi)).get("allowed"):
        return None, None
    while hi - lo > 1:
        mid = (lo + hi) // 2
        r = testaccept_big(cancel_spend(cb, mid))
        if r.get("allowed"):
            hi = mid
        else:
            r_at = r
            lo = mid
    return hi, testaccept_big(cancel_spend(cb, lo)).get("reject-reason")


def pin_child(t, n_out, feerate):
    t_out = B.TxOut(t.outputs[0].value, t.outputs[0].script_pubkey)
    dust_spk = p2tr_for(V.KEYS.fees[4])
    child = B.Tx(version=2, locktime=0,
                  inputs=[B.TxIn(t.txid(), 0, b"", 0xFFFFFFFD)],
                  outputs=[B.TxOut(330, dust_spk) for _ in range(n_out)])
    child.inputs[0].witness = [bytes(64)]
    fee = int(child.vsize() * feerate)
    child.outputs.append(B.TxOut(t_out.value - 330 * n_out - fee, p2tr_for(V.KEYS.hot)))
    fee = int(child.vsize() * feerate)
    child.outputs[-1].value = t_out.value - 330 * n_out - fee
    child.inputs[0].witness = [V.sign_keypath(child, 0, [t_out], V.KEYS.hot)]
    return child, fee


print("core", rpc("getnetworkinfo")["subversion"])
mine_to(110)

# E1: thief alone, several fee levels
print("\nE1 thief alone (v2, 138 vB):")
for F in (2_000, 10_000, 100_000):
    cb, hc = fresh_note()
    mine_to(hc + V.D_DELAY - 1)
    t = thief_spend(cb, F)
    rpc("sendrawtransaction", t.serialize().hex())
    need, why = smallest(cb, 0, 1_000_000)
    print(f"  thief fee {F:>8,} ({F/138:6.2f} sat/vB) -> cancel needs {need} sat "
          f"({(need or 0)/137:6.2f} sat/vB); delta {need - F if need else None} sat; "
          f"below-threshold reason: {str(why)[:60]}")
    mine_to(rpc("getblockcount") + V.D_DELAY + 2)  # clear the mempool by mining

# E2/E3: thief + pin
for feerate, n_out in ((1.0, 2_000), (2.0, 2_000), (1.0, 3_500), (1.0, 2_100)):
    cb, hc = fresh_note()
    mine_to(hc + V.D_DELAY - 1)
    t = thief_spend(cb, 2_000)
    rpc("sendrawtransaction", t.serialize().hex())
    child, cf = pin_child(t, n_out, feerate)
    try:
        rpc("sendrawtransaction", child.serialize().hex())
        pinned = True
        cid = child.txid()[::-1].hex()
        entry = rpc("getmempoolentry", cid)
        anc = f"ancestorsize={entry['ancestorsize']:,} vB, ancestor fees={int(entry['fees']['ancestor']*1e8):,} sat"
    except RuntimeError as e:
        pinned = False
        anc = str(e)[:160]
    cap = min(3_000_000, cb["value"] // 2)
    need, why = smallest(cb, 0, cap) if pinned else (None, None)
    print(f"\n  pin {child.vsize():>7,} vB at {feerate:.0f} sat/vB (fee {cf:,} sat), accepted={pinned}")
    print(f"    {anc}")
    print(f"    cancel needs {need} sat ({'n/a' if not need else f'{need/137:.0f} sat/vB'}), "
          f"vs {2_000} without a pin; ratio {None if not need else round(need/2_014, 1)}x")
    mine_to(rpc("getblockcount") + V.D_DELAY + 2)
print("\ndone")
