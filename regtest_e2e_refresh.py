"""
regtest_e2e_refresh.py - the pre-signed refresh chain on a real Bitcoin Core
32.1 regtest node.

    Y0. Everything signed at deposit: the deposit tx is built, and the whole
        refresh chain R1..R3 plus one cancel per stage is signed against its
        txid, *before the deposit is broadcast*. From then on the cold key is
        not used again.
    Y1. The phone pushes R1 with a P2A CPFP child as a 1P1C package. The node
        accepts it, it mines, and the txid on chain is the txid the cold key
        signed.
    Y2. The same for R2, which spends R1's output. The note is still the same
        scriptPubKey and only 240 sats smaller.
    Y3. The refresh resets the delay: after R2 confirms, the hot key's delayed
        spend on the current note output is not relayable for another 144
        blocks, even though the deposit is long mature.
    Y4. Every stage's cancel is pre-signed too: the node accepts C2 for the
        current output with no further cold signature.
    Y5. If the thief is already in the mempool at maturity, can the pre-signed
        refresh still get in as a package (package RBF)?  Reported as measured.
    Y6. If the owner refreshes *first*, can the thief still pin?  The thief's
        v2 spend is relayable at the same height, and it pays far more fee.

Run: sh run_regtest.sh regtest_e2e_refresh.py
Writes docs/regtest-refresh-results.json.
"""
from __future__ import annotations

import json
import os

import btclib_min as B
import refresh_chain as RC
import vault_proto as V
from regtest_e2e import rpc, coinbase_outpoint, p2tr_for, testaccept

HERE = os.path.dirname(os.path.abspath(__file__))
OUT: dict = {"tests": [], "core_version": None}

COLD_SIGNS = {"count": 0}
_real_sign = V.sign_tapscript_leaf


def counted_sign(tx, idx, prevouts, seckey, leaf_hash, hash_type=B.SIGHASH_ALL):
    if seckey == V.KEYS.cold:
        COLD_SIGNS["count"] += 1
    return _real_sign(tx, idx, prevouts, seckey, leaf_hash, hash_type)


V.sign_tapscript_leaf = counted_sign


def record(name, ok, detail):
    OUT["tests"].append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"  {'OK' if ok else 'XX'} {name}\n      {detail}")


def note_addr():
    return B.encode_bech32m("bcrt", 1, V.NOTE.output_key)


def key_addr(sk):
    return B.encode_bech32m("bcrt", 1, B.taproot_tweak(V.KEYS.pk(sk), None)[0])


def mine(n, addr=None):
    rpc("generatetoaddress", n, addr or key_addr(V.KEYS.fees[3]))


def mine_to(height):
    n = height - rpc("getblockcount")
    if n > 0:
        mine(n)


def mature_coin(sk):
    """Mine a coinbase to sk's key-path address and wait 100 blocks for it."""
    mine(1, key_addr(sk))
    h = rpc("getblockcount")
    cb = coinbase_outpoint(h)
    mine(101)
    cb["height"] = h
    return cb


def phone_utxos(sk, n):
    """A phone fee wallet: one mature coin split into n small coins."""
    cb = mature_coin(sk)
    fee = 2_000
    per = (cb["value"] - fee) // n
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], 0, b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(per, cb["spk"]) for _ in range(n)])
    prevs = [B.TxOut(cb["value"], cb["spk"])]
    tx.inputs[0].witness = [V.sign_keypath(tx, 0, prevs, sk, hash_type=B.SIGHASH_ALL)]
    rpc("sendrawtransaction", tx.serialize().hex())
    mine(1)
    return [{"txid": tx.txid(), "vout": i, "value": per, "spk": cb["spk"]} for i in range(n)]


def build_deposit(user_cb, note_value, note_spk):
    """A plain wallet payment to the note, signed by the user's key."""
    fee = 2_000
    change = user_cb["value"] - note_value - fee
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(user_cb["txid"])[::-1], 0, b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(note_value, note_spk)] + ([B.TxOut(change, user_cb["spk"])] if change > 600 else []))
    prevs = [B.TxOut(user_cb["value"], user_cb["spk"])]
    tx.inputs[0].witness = [V.sign_keypath(tx, 0, prevs, V.KEYS.user, hash_type=B.SIGHASH_ALL)]
    return tx, prevs


def phone_child(refresh, phone_utxo, fee, phone_sk):
    return RC.build_anchor_child(refresh, phone_utxo, fee, phone_sk)


def push_package(refresh, child):
    """Submit [refresh, child] the way a phone would: one package, one call."""
    try:
        return rpc("submitpackage", [refresh["tx"].serialize().hex(), child.serialize().hex()]), None
    except RuntimeError as e:
        return None, str(e)[:400]


def thief_for(outpoint_txid, value):
    """The thief's v2 spend of the note through the delayed hot leaf."""
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(outpoint_txid, 0, b"", V.D_DELAY)],
              outputs=[B.TxOut(value - 2_000, p2tr_for(V.KEYS.hot))])
    sig = V.sign_tapscript_leaf(tx, 0, [B.TxOut(value, V.NOTE.spk)], V.KEYS.hot, V.NOTE.leaves[0])
    tx.inputs[0].witness = V.NOTE.witness_hot(sig)
    return tx


def main():
    OUT["core_version"] = rpc("getnetworkinfo")["subversion"]
    print("=" * 88)
    print(f"Bitcoin Core {OUT['core_version']} / pre-signed refresh chain")
    print("=" * 88)
    mine_to(110)
    note_value = 1_000_000

    # ---------------------------------------------------------------- Y0
    user_cb = mature_coin(V.KEYS.user)          # the deposit's funding coin
    wallet = phone_utxos(V.KEYS.fees[0], 8)     # the phone's small fee wallet

    dep, dep_prevs = build_deposit(user_cb, note_value, V.NOTE.spk)
    chain = RC.sign_chain(RC.build_chain(dep.txid(), note_value, stages=3))
    cancels = RC.build_stage_cancels(chain)
    signs_at_deposit = COLD_SIGNS["count"]
    offline_txids = [st["tx"].txid()[::-1].hex() for st in chain]
    record(
        "Y0 whole chain signed against a deposit txid that is not yet on chain",
        signs_at_deposit == 2 * len(chain) and all(st["self_verify"] for st in chain),
        f"cold signatures at deposit={signs_at_deposit} (3 refreshes + 3 cancels), "
        f"deposit txid {dep.txid()[::-1].hex()[:16]}..., R1 txid {offline_txids[0][:16]}...",
    )

    rpc("sendrawtransaction", dep.serialize().hex())
    mine(1)
    dep_h = rpc("getblockcount")
    g = rpc("getrawtransaction", dep.txid()[::-1].hex(), True)
    record("Y0b deposit confirmed, the pre-signed prevout exists",
           g["confirmations"] >= 1 and g["vout"][0]["scriptPubKey"]["hex"] == V.NOTE.spk.hex(),
           f"height {dep_h}, note {note_value:,} sat, spk={V.NOTE.spk.hex()[:20]}...")

    # ---------------------------------------------------------------- Y1
    # fixed3: the chain's default spacing is 36 blocks, so R1 cannot be mined
    # until the deposit is 36 deep. Push at the last block before that.
    mine_to(dep_h + RC.D_MIN_REFRESH - 1)
    fee1 = RC.package_fee_needed(chain[0], phone_child(chain[0], wallet[0], 1, V.KEYS.fees[0])[0], 1.0)
    child1, _ = phone_child(chain[0], wallet[0], fee1, V.KEYS.fees[0])
    cold_before = COLD_SIGNS["count"]
    pkg, err = push_package(chain[0], child1)
    ok1 = pkg is not None and (pkg.get("package_msg") == "success" or "tx-results" in pkg)
    record(
        "Y1 [R1 + P2A CPFP child] accepted as a 1P1C package with no cold signature",
        ok1 and COLD_SIGNS["count"] == cold_before,
        f"package_msg={None if pkg is None else pkg.get('package_msg')} err={err} | "
        f"child {child1.vsize()} vB pays {fee1} sat, package {chain[0]['tx'].vsize() + child1.vsize()} vB "
        f"= {fee1 / (chain[0]['tx'].vsize() + child1.vsize()):.2f} sat/vB | "
        f"cold signatures during push={COLD_SIGNS['count'] - cold_before}",
    )
    mine(1)
    g1 = rpc("getrawtransaction", offline_txids[0], True)
    record(
        "Y1b R1 mined under the txid the cold key signed, note script unchanged",
        g1["confirmations"] >= 1 and g1["vout"][0]["scriptPubKey"]["hex"] == V.NOTE.spk.hex()
        and int(round(g1["vout"][0]["value"] * 1e8)) == note_value - RC.ANCHOR,
        f"txid {offline_txids[0]} conf={g1['confirmations']} note={int(round(g1['vout'][0]['value']*1e8)):,} sat "
        f"(was {note_value:,}), anchor spk={g1['vout'][1]['scriptPubKey']['hex']}",
    )

    # ---------------------------------------------------------------- Y2
    r1_h = rpc("getblockcount")                 # R1 was just mined
    mine_to(r1_h + RC.D_MIN_REFRESH - 1)        # R2 needs R1 to be spacing deep
    child2, _ = phone_child(chain[1], wallet[1], fee1, V.KEYS.fees[0])
    pkg2, err2 = push_package(chain[1], child2)
    ok2 = pkg2 is not None and (pkg2.get("package_msg") == "success" or "tx-results" in pkg2)
    mine(1)
    g2 = rpc("getrawtransaction", offline_txids[1], True)
    record(
        "Y2 R2 (spends R1's output) accepted and mined, still the same note script",
        ok2 and g2["confirmations"] >= 1 and g2["vout"][0]["scriptPubKey"]["hex"] == V.NOTE.spk.hex(),
        f"package_msg={None if pkg2 is None else pkg2.get('package_msg')} err={err2} | "
        f"R2 {offline_txids[1][:20]}... conf={g2['confirmations']} "
        f"note={int(round(g2['vout'][0]['value']*1e8)):,} sat, input spends R1={g2['vin'][0]['txid'][:16]}...",
    )
    r2_h = rpc("getblockcount")

    # ---------------------------------------------------------------- Y3
    thief = thief_for(chain[1]["tx"].txid(), chain[1]["value_out"])
    mine_to(r2_h + V.D_DELAY - 2)
    a_now = testaccept(thief)
    record(
        "Y3 after the refresh the hot key's delayed spend is rejected again (delay reset)",
        a_now.get("allowed") is False,
        f"tip={rpc('getblockcount')} (= R2 height {r2_h} + {rpc('getblockcount') - r2_h}), "
        f"deposit was {rpc('getblockcount') - dep_h} blocks ago, reason={a_now.get('reject-reason')}",
    )
    mine_to(r2_h + V.D_DELAY - 1)
    a_late = testaccept(thief)
    record("Y3b and it is accepted once R2 itself is 144 blocks old (mempool uses tip+1)",
           a_late.get("allowed") is True,
           f"tip={rpc('getblockcount')} = R2+{rpc('getblockcount') - r2_h}, allowed={a_late.get('allowed')}")

    # ---------------------------------------------------------------- Y4
    c2 = cancels[1]
    v4 = testaccept(c2["tx"])
    record(
        "Y4 the pre-signed cancel for the current stage is accepted with no new cold signature",
        v4.get("allowed") is True and COLD_SIGNS["count"] == signs_at_deposit,
        f"C2 {c2['tx'].txid()[::-1].hex()[:20]}... {c2['tx'].vsize()} vB fee {c2['fee']} sat, "
        f"allowed={v4.get('allowed')}, cold signatures since the first deposit={COLD_SIGNS['count'] - signs_at_deposit}",
    )

    # ---------------------------------------------------------------- Y5
    # The thief got in first: the note is mature and his v2 spend is already in
    # the mempool. Can a [refresh, child] package still displace him?
    user_cb2 = mature_coin(V.KEYS.user)
    dep2, _ = build_deposit(user_cb2, note_value, V.NOTE.spk)
    chain2 = RC.sign_chain(RC.build_chain(dep2.txid(), note_value, stages=1))
    rpc("sendrawtransaction", dep2.serialize().hex())
    mine(1)
    dep2_h = rpc("getblockcount")
    mine_to(dep2_h + V.D_DELAY - 1)
    thief2 = thief_for(dep2.txid(), note_value)
    rpc("sendrawtransaction", thief2.serialize().hex())
    rows = []
    for fr in (1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0):
        fee = RC.package_fee_needed(chain2[0], phone_child(chain2[0], wallet[2], 1, V.KEYS.fees[0])[0], fr)
        ch, _ = phone_child(chain2[0], wallet[2], fee, V.KEYS.fees[0])
        pkg, err = push_package(chain2[0], ch)
        msg = None if pkg is None else pkg.get("package_msg")
        rows.append({"feerate": fr, "fee": fee, "msg": msg, "err": err})
        if msg == "success":
            break
    record(
        "Y5 package RBF: a pre-signed 0-fee refresh displaces the thief's v2 spend, already in the mempool",
        bool(rows and rows[-1]["msg"] == "success"),
        "; ".join(f"{r['feerate']:.0f} sat/vB (fee {r['fee']}) -> {r['msg'] or (r['err'] or '')[:110]}"
                  for r in rows)[:800] + " | no pinning child on the thief's side; with one, X3 "
                  f"measured 88,127 sat of cancellation",
    )
    OUT["y5_rows"] = rows
    mine(1)

    # ---------------------------------------------------------------- Y6
    # The operational rule: refresh on the last block at which the thief's
    # spend is still not relayable (tip = hc+142, see X1). Then the race never
    # happens at all - no fee auction, no pin.
    user_cb3 = mature_coin(V.KEYS.user)
    dep3, _ = build_deposit(user_cb3, note_value, V.NOTE.spk)
    chain3 = RC.sign_chain(RC.build_chain(dep3.txid(), note_value, stages=1))
    rpc("sendrawtransaction", dep3.serialize().hex())
    mine(1)
    dep3_h = rpc("getblockcount")
    mine_to(dep3_h + V.D_DELAY - 2)          # tip = hc + 142: the last safe block
    thief3 = thief_for(dep3.txid(), note_value)
    thief_here = testaccept(thief3)
    fee3 = RC.package_fee_needed(chain3[0], phone_child(chain3[0], wallet[3], 1, V.KEYS.fees[0])[0], 1.0)
    child3, _ = phone_child(chain3[0], wallet[3], fee3, V.KEYS.fees[0])
    pkg3, err3 = push_package(chain3[0], child3)
    first_in = pkg3 is not None and pkg3.get("package_msg") == "success"
    record(
        "Y6 refresh at the last block where the thief is still locked out: no race to lose",
        thief_here.get("allowed") is False and first_in,
        f"tip={rpc('getblockcount')} = deposit+{rpc('getblockcount') - dep3_h}: thief "
        f"{thief_here.get('allowed')} ({thief_here.get('reject-reason')}), refresh package "
        f"{pkg3.get('package_msg') if pkg3 else err3} at {fee3/(chain3[0]['tx'].vsize()+child3.vsize()):.1f} sat/vB",
    )
    mine(1)
    g3 = rpc("getrawtransaction", chain3[0]["tx"].txid()[::-1].hex(), True)
    thief_dead = testaccept(thief3)
    record(
        "Y6b the refresh confirms and the thief's transaction is dead for good",
        g3["confirmations"] >= 1 and thief_dead.get("allowed") is False,
        f"R1 {chain3[0]['tx'].txid()[::-1].hex()[:20]}... conf={g3['confirmations']}, thief now "
        f"{thief_dead.get('allowed')} ({str(thief_dead.get('reject-reason'))[:60]})",
    )

    # ---------------------------------------------------------------- Y7
    # One block later (tip = hc+143) the thief's spend is relayable, and a
    # 1 sat/vB refresh is simply outbid. Measured, not asserted: this is the
    # sharp edge of the deadline.
    user_cb4 = mature_coin(V.KEYS.user)
    dep4, _ = build_deposit(user_cb4, note_value, V.NOTE.spk)
    chain4 = RC.sign_chain(RC.build_chain(dep4.txid(), note_value, stages=1))
    rpc("sendrawtransaction", dep4.serialize().hex())
    mine(1)
    dep4_h = rpc("getblockcount")
    mine_to(dep4_h + V.D_DELAY - 1)          # tip = hc + 143
    child4, _ = phone_child(chain4[0], wallet[4], fee3, V.KEYS.fees[0])
    pkg4, err4 = push_package(chain4[0], child4)
    thief4 = thief_for(dep4.txid(), note_value)
    outbid = testaccept(thief4)
    record(
        "Y7 one block late: the 1 sat/vB refresh is relayed, but the thief can replace it (measured)",
        (pkg4 is not None and pkg4.get("package_msg") == "success") and outbid.get("allowed") is True,
        f"tip={rpc('getblockcount')}; refresh package ok, thief's 2,000 sat / 14.5 sat/vB against the "
        f"package's 1 sat/vB -> {outbid.get('allowed')} ({outbid.get('reject-reason','-')}). "
        f"Whoever confirms first wins, so the deadline is one block sharp.",
    )
    mine(1)

    # ---------------------------------------------------------------- Y8
    # Documented constraint: while Rn is unconfirmed it already has its anchor
    # child, so Rn+1 cannot be pushed in the same window (that would be a
    # second child of a v3 parent). One refresh per block, which is nothing
    # against a 144-block interval - but it is a rule, not an accident.
    user_cb5 = mature_coin(V.KEYS.user)
    dep5, _ = build_deposit(user_cb5, note_value, V.NOTE.spk)
    # min_spacing=0 on purpose: Y8 is about the second-child rule, not BIP-68,
    # so the two-stage chain is built the round-3 way (still supported).
    chain5 = RC.sign_chain(RC.build_chain(dep5.txid(), note_value, stages=2, min_spacing=0))
    rpc("sendrawtransaction", dep5.serialize().hex())
    mine(1)
    c1_5, _ = phone_child(chain5[0], wallet[5], fee3, V.KEYS.fees[0])
    pkg5, _ = push_package(chain5[0], c1_5)
    c2_5, _ = phone_child(chain5[1], wallet[6], fee3, V.KEYS.fees[0])
    pkg6, err6 = push_package(chain5[1], c2_5)
    msg6 = None if pkg6 is None else pkg6.get("package_msg")
    res6 = ""
    if pkg6 is not None:
        for v in (pkg6.get("tx-results") or {}).values():
            if v.get("error"):
                res6 = v["error"][:220]
                break
    ok6 = pkg5 is not None and pkg5.get("package_msg") == "success" and msg6 != "success"
    record(
        "Y8 R2 cannot be pushed while R1 is unconfirmed (R1 already has its anchor child)",
        ok6,
        f"[R1+child]={pkg5.get('package_msg') if pkg5 else 'err'}; then [R2+child] -> {msg6 or err6} | {res6}",
    )
    mine(1)

    OUT["cold_signatures_total"] = COLD_SIGNS["count"]
    OUT["cold_signatures_at_deposit"] = signs_at_deposit
    OUT["note_value"] = note_value
    passed = sum(t["ok"] for t in OUT["tests"])
    print(f"\n=== regtest refresh chain: {passed}/{len(OUT['tests'])} ===  "
          f"cold signatures: {signs_at_deposit} at deposit 1 + "
          f"{COLD_SIGNS['count'] - signs_at_deposit} at the two later deposits, 0 at refresh")
    with open(os.path.join(HERE, "docs", "regtest-refresh-results.json"), "w") as f:
        json.dump(OUT, f, indent=1, ensure_ascii=False)
    raise SystemExit(0 if passed == len(OUT["tests"]) else 1)


if __name__ == "__main__":
    main()
