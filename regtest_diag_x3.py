"""
regtest_diag_x3.py - why the first X3 run said "no fee works".

Re-creates the X3 situation and prints the node's own rejection reason at a
series of cancel fees. It uses testmempoolaccept with its DEFAULT maxfeerate
(0.1 BTC/kvB), which for a 137 vB cancel caps the accepted fee at about 1.37M
sat - that is why the 5,000,000 sat probe comes back max-fee-exceeded. The real
threshold, with a valid ceiling, is 88,127 sat; use regtest_diag_rbf.py for the
measurement and regtest_e2e_extra.py for the check. Regtest only.
"""
from __future__ import annotations

import json

import btclib_min as B
import vault_proto as V
from regtest_e2e import rpc, coinbase_outpoint, build, p2tr_for, sign_note_leaf, testaccept


def mine_to(height):
    burn = B.encode_bech32m("bcrt", 1, B.taproot_tweak(V.KEYS.pk(V.KEYS.fees[3]), None)[0])
    n = height - rpc("getblockcount")
    if n > 0:
        rpc("generatetoaddress", n, burn)


def fresh_note_coin():
    addr = B.encode_bech32m("bcrt", 1, V.NOTE.output_key)
    rpc("generatetoaddress", 1, addr)
    hc = rpc("getblockcount")
    return coinbase_outpoint(hc), hc


def thief_spend(cb, fee, version=2):
    tx = build(cb, p2tr_for(V.KEYS.hot), [], fee=fee, sequence=V.D_DELAY, version=version)
    sign_note_leaf(tx, 0, V.KEYS.hot, cb)
    return tx


def cancel_spend(cb, fee, version=3):
    tx = build(cb, p2tr_for(V.KEYS.cold), [], fee=fee, version=version)
    sign_note_leaf(tx, 1, V.KEYS.cold, cb)
    return tx


print("core", rpc("getnetworkinfo")["subversion"])
info = rpc("getmempoolinfo")
print("mempoolinfo:", json.dumps({k: info[k] for k in info if k in
      ("size", "bytes", "maxmempool", "mempoolminfee", "minrelaytxfee", "incrementalrelayfee",
       "unbroadcastcount")}, indent=1))
for k in info:
    if "limit" in k or "cluster" in k:
        print("  ", k, "=", info[k])

mine_to(110)
cb, hc = fresh_note_coin()
mine_to(hc + V.D_DELAY - 1)

t = thief_spend(cb, 2_000)
tid = rpc("sendrawtransaction", t.serialize().hex())
print(f"\nthief v2 spend in mempool: {tid} ({t.vsize()} vB, 2000 sat, {2000/t.vsize():.3f} sat/vB)")
print("entry:", json.dumps(rpc("getmempoolentry", tid), indent=1)[:1200])

# build the pinning child exactly as regtest_e2e_extra.py X3 does
t3_out = B.TxOut(t.outputs[0].value, t.outputs[0].script_pubkey)
n_out = 2_000
dust_spk = p2tr_for(V.KEYS.fees[4])
child = B.Tx(version=2, locktime=0,
             inputs=[B.TxIn(t.txid(), 0, b"", 0xFFFFFFFD)],
             outputs=[B.TxOut(330, dust_spk) for _ in range(n_out)])
child.inputs[0].witness = [bytes(64)]
child_fee = child.vsize() * 1
child.outputs.append(B.TxOut(t3_out.value - 330 * n_out - child_fee, p2tr_for(V.KEYS.hot)))
child_fee = child.vsize() * 1
child.outputs[-1].value = t3_out.value - 330 * n_out - child_fee
child.inputs[0].witness = [V.sign_keypath(child, 0, [t3_out], V.KEYS.hot)]
cid = rpc("sendrawtransaction", child.serialize().hex())
print(f"\npin child in mempool: {cid} ({child.vsize():,} vB, {child_fee:,} sat, 1.000 sat/vB)")
print("entry:", json.dumps(rpc("getmempoolentry", cid), indent=1)[:800])

print("\ncancel attempts (v3, cold leaf, 137 vB):")
for fee in (2_014, 5_000, 10_000, 50_000, 200_000, 1_000_000, 5_000_000):
    r = testaccept(cancel_spend(cb, fee))
    print(f"  fee {fee:>9,} sat ({fee/137:>9.1f} sat/vB) allowed={r.get('allowed')} "
          f"reason={str(r.get('reject-reason'))[:220]}")

print("\ncancel attempts as v2 (does version matter?):")
for fee in (2_014, 200_000, 1_000_000):
    r = testaccept(cancel_spend(cb, fee, version=2))
    print(f"  v2 fee {fee:>9,} sat allowed={r.get('allowed')} reason={str(r.get('reject-reason'))[:220]}")

print("\nwhat does the node let us do? try mining the pin then cancelling on a clean tip:")
rpc("generatetoaddress", 1, B.encode_bech32m("bcrt", 1, V.NOTE.output_key))
print("  after mining, thief confirmed:", rpc("getrawtransaction", tid, True)["confirmations"])
mine_to(rpc("getblockcount") + V.D_DELAY - 1)
print("  coin value now:", t.outputs[0].value)
