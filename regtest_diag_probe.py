"""
regtest_diag_probe.py - two policy questions that decide the design, asked of
the node itself before anything is built on them.

    P1. Ephemeral dust (Core 29+): is a 0-fee v3 parent with a 0-sat P2A output
        accepted by submitpackage when a child in the same package spends that
        output (the child also brings a real fee input of its own)?
    P2. Same 0-fee parent submitted alone: rejected. Establishes that the
        exemption is package-only.
    P3. BIP-68 without OP_CSV: the note's cold leaf has no CSV, so a refresh
        R_k spends it with a plain nSequence. Is a relative timelock in the
        *input's* nSequence enforced by consensus anyway? If yes, a refresh
        chain can carry a minimum refresh spacing that a thief holding the hot
        key and the chain cannot skip.

Regtest only. Run: sh run_regtest.sh regtest_diag_probe.py
"""
from __future__ import annotations

import json

import btclib_min as B
import vault_proto as V
from regtest_e2e import rpc, coinbase_outpoint, build, p2tr_for, sign_note_leaf, testaccept

NOTE_ADDR = B.encode_bech32m("bcrt", 1, V.NOTE.output_key)


def key_addr(sk):
    return B.encode_bech32m("bcrt", 1, B.taproot_tweak(V.KEYS.pk(sk), None)[0])


def mine(n, addr=None):
    rpc("generatetoaddress", n, addr or key_addr(V.KEYS.fees[3]))


def mine_to(h):
    n = h - rpc("getblockcount")
    if n > 0:
        mine(n)


def mature_coin(sk):
    mine(1, key_addr(sk))
    h = rpc("getblockcount")
    cb = coinbase_outpoint(h)
    mine(101)
    return cb


def deposit_from(cb, note_value=1_000_000, spk=None):
    """A real, non-coinbase note output, funded by a mature coin."""
    spk = spk or V.NOTE.spk
    fee = 2_000
    change = cb["value"] - note_value - fee
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], 0, b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(note_value, spk), B.TxOut(change, cb["spk"])])
    prevs = [B.TxOut(cb["value"], cb["spk"])]
    tx.inputs[0].witness = [V.sign_keypath(tx, 0, prevs, V.KEYS.user)]
    rpc("sendrawtransaction", tx.serialize().hex())
    mine(1)
    return tx, rpc("getblockcount")


def phone_coin(sk):
    cb = mature_coin(sk)
    return {"txid": bytes.fromhex(cb["txid"])[::-1], "vout": 0, "value": cb["value"], "spk": cb["spk"]}


def show(x):
    print(json.dumps(x, indent=1, default=str)[:2500])


print("core", rpc("getnetworkinfo")["subversion"])
mine_to(110)

# ---------------------------------------------------------------- P1/P2
dep, dep_h = deposit_from(mature_coin(V.KEYS.user), 1_000_000)
print(f"\ndeposit {dep.txid()[::-1].hex()} at height {dep_h}")

# parent: v3, 0 fee, the whole note value stays in the note output, and a
# 0-sat P2A output is created (ephemeral dust).
parent0 = B.Tx(version=3, locktime=0,
               inputs=[B.TxIn(dep.txid(), 0, b"", 0xFFFFFFFF)],
               outputs=[B.TxOut(1_000_000, V.NOTE.spk), B.TxOut(0, B.p2a_spk())])
prevs = [B.TxOut(1_000_000, V.NOTE.spk)]
sig = V.sign_tapscript_leaf(parent0, 0, prevs, V.KEYS.cold, V.NOTE.leaves[1])
parent0.inputs[0].witness = V.NOTE.witness_cold(sig)

alone = testaccept(parent0)
print("\nP2 0-fee v3 parent with a 0-sat P2A output, submitted alone")
show({"allowed": alone.get("allowed"), "reason": alone.get("reject-reason")})

wallet = phone_coin(V.KEYS.fees[0])
phone_spk = wallet["spk"]
child = B.Tx(version=3, locktime=0,
             inputs=[B.TxIn(parent0.txid(), 1, b"", 0xFFFFFFFF),
                     B.TxIn(wallet["txid"], wallet["vout"], b"", 0xFFFFFFFF)],
             outputs=[B.TxOut(0 + wallet["value"] - 1_000, phone_spk)])
child.inputs[0].witness = []
child.inputs[1].witness = [V.sign_keypath(child, 1, [B.TxOut(0, B.p2a_spk()),
                                                     B.TxOut(wallet["value"], phone_spk)],
                                          V.KEYS.fees[0])]
pkg = None
err = None
try:
    pkg = rpc("submitpackage", [parent0.serialize().hex(), child.serialize().hex()])
except RuntimeError as e:
    err = str(e)[:800]
print("\nP1 [0-sat P2A parent + child] as one package")
show({"package_msg": None if pkg is None else pkg.get("package_msg"), "err": err,
      "tx-results": None if pkg is None else pkg.get("tx-results")})

# comparison: the same package shape with the current 240-sat anchor
dep2, dep2_h = deposit_from(mature_coin(V.KEYS.user), 1_000_000)
parent240 = B.Tx(version=3, locktime=0,
                 inputs=[B.TxIn(dep2.txid(), 0, b"", 0xFFFFFFFF)],
                 outputs=[B.TxOut(1_000_000 - 240, V.NOTE.spk), B.TxOut(240, B.p2a_spk())])
prevs = [B.TxOut(1_000_000, V.NOTE.spk)]
sig = V.sign_tapscript_leaf(parent240, 0, prevs, V.KEYS.cold, V.NOTE.leaves[1])
parent240.inputs[0].witness = V.NOTE.witness_cold(sig)
wallet_b = phone_coin(V.KEYS.fees[1])
child240 = B.Tx(version=3, locktime=0,
                inputs=[B.TxIn(parent240.txid(), 1, b"", 0xFFFFFFFF),
                        B.TxIn(wallet_b["txid"], wallet_b["vout"], b"", 0xFFFFFFFF)],
                outputs=[B.TxOut(240 + wallet_b["value"] - 1_000, wallet_b["spk"])])
child240.inputs[0].witness = []
child240.inputs[1].witness = [V.sign_keypath(child240, 1, [B.TxOut(240, B.p2a_spk()),
                                                           B.TxOut(wallet_b["value"], wallet_b["spk"])],
                                            V.KEYS.fees[1])]
try:
    pkg2 = rpc("submitpackage", [parent240.serialize().hex(), child240.serialize().hex()])
    show({"240-sat anchor package_msg": pkg2.get("package_msg"),
          "tx-results": pkg2.get("tx-results")})
except RuntimeError as e:
    show({"240-sat anchor err": str(e)[:500]})

# ---------------------------------------------------------------- P3
dep3, dep3_h = deposit_from(mature_coin(V.KEYS.user), 1_000_000)
rows = []


def spend_with_seq(cb_dep, seq, version=3, fee=2_000):
    t = B.Tx(version=version, locktime=0,
             inputs=[B.TxIn(cb_dep.txid(), 0, b"", seq)],
             outputs=[B.TxOut(1_000_000 - fee, p2tr_for(V.KEYS.cold))])
    p = [B.TxOut(1_000_000, V.NOTE.spk)]
    s = V.sign_tapscript_leaf(t, 0, p, V.KEYS.cold, V.NOTE.leaves[1])
    t.inputs[0].witness = V.NOTE.witness_cold(s)
    return t


t36 = spend_with_seq(dep3, 36)
for tip in (dep3_h + 1, dep3_h + 5, dep3_h + 33, dep3_h + 34, dep3_h + 35):
    mine_to(tip)
    r = testaccept(t36)
    rows.append({"tip": rpc("getblockcount"), "deposit_height": dep3_h,
                 "allowed": r.get("allowed"), "reason": str(r.get("reject-reason"))[:160]})
print("\nP3 nSequence=36 on a cold-leaf spend, no OP_CSV in the script:")
for row in rows:
    print("  ", row)

dep4, dep4_h = deposit_from(mature_coin(V.KEYS.user), 1_000_000)
t36v1 = spend_with_seq(dep4, 36, version=1)
r = testaccept(t36v1)
print("\nP3b same nSequence, tx version 1 (BIP-68 does not apply):",
      r.get("allowed"), str(r.get("reject-reason"))[:120])
