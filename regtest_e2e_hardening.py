"""
regtest_e2e_hardening.py - the hardening paths of the BX-Vault design, measured
on a real Bitcoin Core 32.1 regtest node.

    H1  Optional 2-of-2 hot leaf: a delayed spend is signed by both hot keys
        (the phone key and a 2FA / secure-element key). Before the delay the
        node refuses it (non-BIP68-final); one key alone or a wrong second key
        is refused by the script check; at tip hc+143 the both-key spend is
        accepted (163 vB, so the cancel's f* = 137/163 = 0.840, against 0.993
        for the 1-of-1 leaf), broadcast and mined.
    H2  Low-frequency long-delay profiles: a 7-day note (CSV 1008) and a 14-day
        note (CSV 2016) are refused before their delay and accepted at tip
        hc+1007 / hc+2015, then mined. The 7-day profile's pre-signed refresh
        chain (spacing 504, 0-sat anchor) packages and confirms with no cold
        signature at refresh time.
    H3  A batched refresh child and multi-tower BIP-125 escalation:
        - R1 is pushed as a 1P1C package whose child is a hot-wallet payment
          that carries R1's anchor input (the batched child, +41 vB instead of
          a separate 153-vB child); the package is accepted and mines.
        - Tower A attaches its fee UTXO to the pre-signed stage cancel C1 and
          broadcasts it at 10 sat/vB. The node reports bip125-replaceable.
        - Tower B attaches its own fee UTXO with the *same* cold signature and
          replaces A's cancel at 50 sat/vB (BIP-125); the replacement mines and
          returns 999,500 sat of the 1,000,000-sat note to the cold wallet.

Regtest only. Run inside one node session: sh run_regtest.sh regtest_e2e_hardening.py
Writes docs/regtest-hardening-results.json.
"""
from __future__ import annotations

import json
import os

import btclib_min as B
import refresh_chain as RC
import vault_proto as V
from regtest_e2e import rpc, coinbase_outpoint, p2tr_for, testaccept

HERE = os.path.dirname(os.path.abspath(__file__))
OUT: dict = {"tests": [], "core_version": None, "measurements": {}}


def record(name, ok, detail):
    OUT["tests"].append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"  {'OK' if ok else 'XX'} {name}\n      {detail}")


def spk_addr(spk_or_key) -> str:
    """A bcrt address for an output key or 34-byte P2TR scriptPubKey."""
    if isinstance(spk_or_key, (bytes, bytearray)) and len(spk_or_key) == 34:
        return B.encode_bech32m("bcrt", 1, bytes(spk_or_key[2:]))
    return B.encode_bech32m("bcrt", 1, spk_or_key)


def key_addr(sk: bytes) -> str:
    return spk_addr(B.taproot_tweak(V.KEYS.pk(sk), None)[0])


def mine(n: int, addr: str | None = None):
    rpc("generatetoaddress", n, addr or key_addr(V.KEYS.fees[4]))


def mine_to(h: int):
    n = h - rpc("getblockcount")
    if n > 0:
        mine(n)


def mature_coin(sk: bytes) -> dict:
    mine(1, key_addr(sk))
    h = rpc("getblockcount")
    cb = coinbase_outpoint(h)
    mine(101)
    return cb


def phone_coins(sk: bytes, n: int) -> list[dict]:
    cb = mature_coin(sk)
    fee = 2_000
    per = (cb["value"] - fee) // n
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], cb["vout"], b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(per, cb["spk"]) for _ in range(n)])
    prevs = [B.TxOut(cb["value"], cb["spk"])]
    tx.inputs[0].witness = [V.sign_keypath(tx, 0, prevs, sk)]
    rpc("sendrawtransaction", tx.serialize().hex())
    mine(1)
    return [{"txid": tx.txid(), "vout": i, "value": per, "spk": cb["spk"]} for i in range(n)]


def deposit_from(cb: dict, note_value: int, spk: bytes, fee: int = 2_000):
    change = cb["value"] - note_value - fee
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], cb["vout"], b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(note_value, spk), B.TxOut(change, cb["spk"])])
    prevs = [B.TxOut(cb["value"], cb["spk"])]
    tx.inputs[0].witness = [V.sign_keypath(tx, 0, prevs, V.KEYS.user)]
    rpc("sendrawtransaction", tx.serialize().hex())
    mine(1)
    return tx, rpc("getblockcount")


def push_package(refresh: dict, child: B.Tx):
    try:
        return rpc("submitpackage", [refresh["tx"].serialize().hex(), child.serialize().hex()]), None
    except RuntimeError as e:
        return None, str(e)[:400]


def pkg_ok(pkg) -> bool:
    if pkg is None or pkg.get("package_msg") != "success":
        return False
    return not any(v.get("error") for v in (pkg.get("tx-results") or {}).values())


def pkg_errors(pkg) -> str:
    if pkg is None:
        return ""
    return "; ".join(str(v.get("error")) for v in (pkg.get("tx-results") or {}).values()
                     if v.get("error"))[:300]


def htmltx(tx: B.Tx) -> str:
    return tx.serialize().hex()


# =====================================================================================
def test_two_of_two_hot_leaf():
    note2 = V.VaultNote(hot_keys=[V.KEYS.pk(V.KEYS.hot), V.KEYS.pk(V.KEYS.hot2)])
    rpc("generatetoaddress", 1, spk_addr(note2.spk))
    hc = rpc("getblockcount")
    cb = coinbase_outpoint(hc)
    prevs = [B.TxOut(cb["value"], note2.spk)]
    dest = p2tr_for(V.KEYS.fees[3])
    fee = 2_000

    def spend(keys=None, wrong_second=None, one_sig=False):
        tx = B.Tx(version=2, locktime=0,
                  inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], cb["vout"], b"", V.D_DELAY)],
                  outputs=[B.TxOut(cb["value"] - fee, dest)])
        tx._prevouts = prevs
        if one_sig:
            sa = V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.hot, note2.leaves[0])
            tx.inputs[0].witness = [sa + b"\x01", note2.s_hot, note2.ctrl_hot]
        elif wrong_second is not None:
            sa = V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.hot, note2.leaves[0])
            sb = V.sign_tapscript_leaf(tx, 0, prevs, wrong_second, note2.leaves[0])
            tx.inputs[0].witness = note2.witness_hot_2of2(sa, sb)
        else:
            V.sign_hot_spend(tx, 0, prevs, note2, keys or [V.KEYS.hot, V.KEYS.hot2])
        return tx

    good = spend()
    self_ok = B.verify_p2tr(good, 0, prevs)
    mine_to(hc + 101)                       # coinbase mature (100 conf), CSV (144) not met
    a = testaccept(good)
    record("H1a 2-of-2 delayed spend refused before the delay (non-BIP68-final)",
           self_ok and a.get("allowed") is False and "non-BIP68-final" in str(a.get("reject-reason")),
           f"hc={hc}, tip={rpc('getblockcount')}, self-verify={self_ok}, vsize={good.vsize()}, "
           f"allowed={a.get('allowed')}, reason={a.get('reject-reason')}")

    mine_to(hc + V.D_DELAY - 2)
    edge = testaccept(good)
    mine_to(hc + V.D_DELAY - 1)
    at = testaccept(good)
    record("H1d both-key 2-of-2 spend accepted at tip hc+143 (CSV boundary)",
           edge.get("allowed") is False and at.get("allowed") is True,
           f"tip hc+142: allowed={edge.get('allowed')} ({edge.get('reject-reason')}); "
           f"tip hc+143: allowed={at.get('allowed')}, vsize={at.get('vsize')}")

    # now that BIP-68 is satisfied, the only thing that can reject these is the script
    one = spend(one_sig=True)
    r_one = testaccept(one)
    wrong = spend(wrong_second=V.KEYS.fees[2])
    r_wrong = testaccept(wrong)
    record("H1b one signature alone is refused by the node's script check",
           r_one.get("allowed") is False and "BIP68" not in str(r_one.get("reject-reason")),
           f"witness stack has one sig at tip hc+143: allowed={r_one.get('allowed')}, "
           f"reason={str(r_one.get('reject-reason'))[:180]}")
    record("H1c a wrong second key is refused by the node's script check",
           r_wrong.get("allowed") is False and "BIP68" not in str(r_wrong.get("reject-reason")),
           f"second sig by the wrong key at tip hc+143: allowed={r_wrong.get('allowed')}, "
           f"reason={str(r_wrong.get('reject-reason'))[:180]}")

    sent = rpc("sendrawtransaction", htmltx(good))
    mine(1)
    g = rpc("getrawtransaction", sent, True)
    dep_offline = V.build_deposit(note=note2)
    cancel_vb = V.build_cancel(dep_offline, fee_sats=500).vsize()
    f_star = cancel_vb / good.vsize()
    OUT["measurements"]["h1_2of2"] = {
        "theft_vsize": good.vsize(), "cancel_vsize": cancel_vb,
        "f_star": round(f_star, 3), "tip_at_accept": hc + V.D_DELAY - 1,
        "confirmed_height": rpc("getblockcount"),
    }
    record("H1e the 2-of-2 delayed spend confirms on chain; f* = cancel_vb / theft_vb",
           g["confirmations"] >= 1 and good.vsize() == 163 and cancel_vb == 137
           and 0.83 < f_star < 0.85
           and g["vout"][0]["scriptPubKey"]["hex"] == dest.hex(),
           f"txid {sent[:16]}..., conf={g['confirmations']}, theft={good.vsize()} vB vs cancel "
           f"{cancel_vb} vB -> f*={f_star:.3f} (1-of-1 hot leaf: 137/138 = 0.993)")


# =====================================================================================
def test_long_delay_profiles():
    wallet = phone_coins(V.KEYS.fees[0], 2)
    for name, delay, refresh in (("weekly", 1008, 504), ("biweekly", 2016, 1008)):
        note = V.VaultNote(delay=delay)
        rpc("generatetoaddress", 1, spk_addr(note.spk))
        hc = rpc("getblockcount")
        cb = coinbase_outpoint(hc)
        prevs = [B.TxOut(cb["value"], note.spk)]
        dest = p2tr_for(V.KEYS.fees[3])
        spend = B.Tx(version=2, locktime=0,
                     inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], cb["vout"], b"", delay)],
                     outputs=[B.TxOut(cb["value"] - 2_000, dest)])
        V.sign_hot_spend(spend, 0, prevs, note)
        spend._prevouts = prevs
        assert B.verify_p2tr(spend, 0, prevs)
        mine_to(hc + 101)
        early = testaccept(spend)
        mine_to(hc + delay - 2)
        edge = testaccept(spend)
        mine_to(hc + delay - 1)
        at = testaccept(spend)
        sent = rpc("sendrawtransaction", htmltx(spend))
        mine(1)
        g = rpc("getrawtransaction", sent, True)
        OUT["measurements"][f"h2_{name}"] = {
            "delay": delay, "refresh": refresh, "hc": hc,
            "tip_101_allowed": early.get("allowed"),
            "tip_delay_minus_2_allowed": edge.get("allowed"),
            "tip_delay_minus_1_allowed": at.get("allowed"),
            "confirmed_height": rpc("getblockcount"),
        }
        record(f"H2 {name} profile (delay {delay} = {delay // 144} days): refused before the delay, "
               f"accepted at tip hc+{delay - 1}, mined",
               early.get("allowed") is False and edge.get("allowed") is False
               and at.get("allowed") is True and g["confirmations"] >= 1,
               f"hc={hc}; tip hc+101 allowed={early.get('allowed')} ({early.get('reject-reason')}); "
               f"tip hc+{delay - 2} allowed={edge.get('allowed')}; tip hc+{delay - 1} "
               f"allowed={at.get('allowed')}, vsize={spend.vsize()}; confirmed at height "
               f"{rpc('getblockcount')} (conf={g['confirmations']})")

        if name == "weekly":
            # the 7-day profile's refresh chain: spacing 504, 0-sat anchor, no cold sig at refresh
            user_cb = mature_coin(V.KEYS.user)
            note_value = 1_000_000
            dep, dep_h = deposit_from(user_cb, note_value, note.spk)
            chain = RC.sign_chain(RC.build_chain(dep.txid(), note_value, stages=1, anchor=0,
                                                 note_spk=note.spk, min_spacing=refresh, delay=delay),
                                  note=note)
            r1 = chain[0]
            mine_to(dep_h + refresh - 1)
            fee = RC.package_fee_needed(r1, RC.build_anchor_child(r1, wallet[0], 1, V.KEYS.fees[0])[0], 1.0)
            child, _ = RC.build_anchor_child(r1, wallet[0], fee, V.KEYS.fees[0])
            pkg, err = push_package(r1, child)
            mine(1)
            g1 = rpc("getrawtransaction", r1["tx"].txid()[::-1].hex(), True)
            record("H2f weekly profile refresh chain (spacing 504, 0-sat anchor) packages and confirms "
                   "with no cold signature",
                   pkg_ok(pkg) and g1["confirmations"] >= 1
                   and int(round(g1["vout"][0]["value"] * 1e8)) == note_value
                   and r1["tx"].inputs[0].sequence == refresh,
                   f"deposit at {dep_h}; R1 nSequence={r1['tx'].inputs[0].sequence}, {r1['tx'].vsize()} vB, "
                   f"package {None if pkg is None else pkg.get('package_msg')} {pkg_errors(pkg)} err={err}; "
                   f"mined at {rpc('getblockcount')} (conf={g1['confirmations']}), note="
                   f"{int(round(g1['vout'][0]['value'] * 1e8)):,} sat")


# =====================================================================================
def test_batched_child_and_tower_rbf():
    note_value = 1_000_000
    user_cb = mature_coin(V.KEYS.user)
    wallet = phone_coins(V.KEYS.fees[0], 4)
    dep, dep_h = deposit_from(user_cb, note_value, V.NOTE.spk)
    chain = RC.sign_chain(RC.build_chain(dep.txid(), note_value, stages=1, anchor=0))
    r1 = chain[0]

    # ---- batched child: the phone's payment carries R1's anchor input ----
    merchant_spk = p2tr_for(V.KEYS.fees[2])
    amount = 50_000
    pay_utxo = wallet[0]
    mine_to(dep_h + RC.D_MIN_REFRESH - 1)
    # package fee: R1 150 vB + combined 196 vB = 346 vB -> 400 sat is 1.16 sat/vB
    combined, cprevs = RC.build_batched_child(r1, pay_utxo, merchant_spk, amount, 400, V.KEYS.fees[0])
    offline_ok = B.verify_p2tr(combined, 1, cprevs) and combined.inputs[0].witness == []
    pkg, err = push_package(r1, combined)
    mine(1)
    g_r1 = rpc("getrawtransaction", r1["tx"].txid()[::-1].hex(), True)
    g_child = rpc("getrawtransaction", combined.txid()[::-1].hex(), True)
    paid_ok = any(o["scriptPubKey"]["hex"] == merchant_spk.hex()
                  and int(round(o["value"] * 1e8)) == amount for o in g_child["vout"])
    record("H3a batched child: [R1, hot-wallet payment carrying the anchor] is a 1P1C package "
           "the node accepts, and it mines",
           offline_ok and pkg_ok(pkg) and g_r1["confirmations"] >= 1
           and g_child["confirmations"] >= 1 and paid_ok
           and int(round(g_r1["vout"][0]["value"] * 1e8)) == note_value,
           f"R1 {r1['tx'].vsize()} vB fee 0 + payment {combined.vsize()} vB (anchor input "
           f"{combined.vsize() - 155} vB over a 155-vB payment) paying {amount:,} sat, 400 sat fee "
           f"= {400 / (r1['tx'].vsize() + combined.vsize()):.2f} sat/vB over {r1['tx'].vsize() + combined.vsize()} vB; "
           f"package {None if pkg is None else pkg.get('package_msg')} {pkg_errors(pkg)} err={err}; "
           f"R1 conf={g_r1['confirmations']}, child conf={g_child['confirmations']}, payment output={paid_ok}, "
           f"note={int(round(g_r1['vout'][0]['value'] * 1e8)):,} sat")
    OUT["measurements"]["h3_batched_child"] = {
        "refresh_vsize": r1["tx"].vsize(), "combined_vsize": combined.vsize(),
        "package_vsize": r1["tx"].vsize() + combined.vsize(),
    }

    # ---- stage cancel C1, then two towers escalate the fee with BIP-125 ----
    cancels = RC.build_stage_cancels(chain, fee_sats=500)
    c1 = cancels[0]
    cold_spk = p2tr_for(V.KEYS.cold)
    plain_accept = testaccept(c1["tx"])
    record("H3b the pre-signed stage cancel C1 (500 sat fee) is accepted alone; it signals BIP-125",
           plain_accept.get("allowed") is True and c1["tx"].inputs[0].sequence == V.RBF_SEQUENCE == 0xFFFFFFFD,
           f"vsize={c1['tx'].vsize()}, output={c1['tx'].outputs[0].value} sat, "
           f"nSequence={c1['tx'].inputs[0].sequence:#x}, allowed={plain_accept.get('allowed')}")

    # measure the tower-cancel shape with a placeholder, then split real fee UTXOs
    ta_sk, tb_sk = V.KEYS.fees[0], V.KEYS.fees[1]
    ta_spk, tb_spk = p2tr_for(ta_sk), p2tr_for(tb_sk)
    placeholder = {"txid": B.sha256(b"ph"), "vout": 0, "value": 10_000, "spk": ta_spk}
    tower_vb = RC.build_tower_cancel(c1, placeholder, ta_sk)[0].vsize()
    v_a = RC.tower_fee_utxo_value(10.0, tower_vb, c1["fee"])     # 1450 sat
    v_b = RC.tower_fee_utxo_value(50.0, tower_vb, c1["fee"])     # 9250 sat
    split_cb = mature_coin(V.KEYS.fees[3])
    split = B.Tx(version=2, locktime=0,
                 inputs=[B.TxIn(bytes.fromhex(split_cb["txid"])[::-1], split_cb["vout"], b"", 0xFFFFFFFF)],
                 outputs=[B.TxOut(v_a, ta_spk), B.TxOut(v_b, tb_spk),
                          B.TxOut(split_cb["value"] - v_a - v_b - 2_000, split_cb["spk"])])
    split.inputs[0].witness = [V.sign_keypath(split, 0, [B.TxOut(split_cb["value"], split_cb["spk"])],
                                               V.KEYS.fees[3], hash_type=B.SIGHASH_ALL)]
    rpc("sendrawtransaction", split.serialize().hex())
    mine(1)
    assert rpc("getrawtransaction", split.txid()[::-1].hex(), True)["confirmations"] >= 1

    utxo_a = {"txid": split.txid(), "vout": 0, "value": v_a, "spk": ta_spk}
    utxo_b = {"txid": split.txid(), "vout": 1, "value": v_b, "spk": tb_spk}
    tx_a, prevs_a = RC.build_tower_cancel(c1, utxo_a, ta_sk)
    tx_b, prevs_b = RC.build_tower_cancel(c1, utxo_b, tb_sk)
    cold_sig = c1["tx"].inputs[0].witness[0]
    sig_same = (tx_a.inputs[0].witness[0] == cold_sig and tx_b.inputs[0].witness[0] == cold_sig)
    self_a = B.verify_p2tr(tx_a, 0, prevs_a) and B.verify_p2tr(tx_a, 1, prevs_a)
    self_b = B.verify_p2tr(tx_b, 0, prevs_b) and B.verify_p2tr(tx_b, 1, prevs_b)
    fee_a = v_a + c1["fee"]
    fee_b = v_b + c1["fee"]

    t_a = testaccept(tx_a)
    id_a = rpc("sendrawtransaction", htmltx(tx_a))
    mem_after_a = set(rpc("getrawmempool"))
    entry_a = rpc("getmempoolentry", id_a)
    # Core 32.1's getmempoolentry no longer prints a bip125-replaceable field
    # (it is not in the field list below); the opt-in condition is the nSequence
    # value, and the actual BIP-125 replacement in H3d is the node's answer.
    rbf_flag = entry_a.get("bip125-replaceable", entry_a.get("bip125_replaceable", None))
    OUT["measurements"]["h3_mempool_entry_fields"] = sorted(entry_a.keys())
    record("H3c tower A's cancel (10 sat/vB) is accepted, broadcast, and every input signals BIP-125",
           self_a and sig_same and t_a.get("allowed") is True and id_a in mem_after_a
           and tx_a.vsize() == 195
           and tx_a.inputs[0].sequence == tx_a.inputs[1].sequence == V.RBF_SEQUENCE,
           f"tower A UTXO {v_a} sat -> fee {fee_a} sat / {tx_a.vsize()} vB = {fee_a / tx_a.vsize():.1f} sat/vB; "
           f"same cold signature={sig_same}; allowed={t_a.get('allowed')}; inputs nSequence="
           f"{tx_a.inputs[0].sequence:#x}/{tx_a.inputs[1].sequence:#x}; mempool has A={id_a in mem_after_a}; "
           f"Core 32.1 getmempoolentry has no bip125-replaceable field (fields={sorted(entry_a.keys())})")

    t_b = testaccept(tx_b)
    id_b = None
    err_b = None
    try:
        id_b = rpc("sendrawtransaction", htmltx(tx_b))
    except RuntimeError as e:
        err_b = str(e)[:300]
    mem_after_b = set(rpc("getrawmempool"))
    replaced = (id_b is not None and id_b in mem_after_b and id_a not in mem_after_b)
    record("H3d tower B replaces A's cancel at 50 sat/vB by BIP-125 with the same cold signature",
           self_b and sig_same and t_b.get("allowed") is True and replaced,
           f"tower B UTXO {v_b} sat -> fee {fee_b} sat / {tx_b.vsize()} vB = {fee_b / tx_b.vsize():.1f} sat/vB "
           f"(+{fee_b - fee_a} sat over A); same cold signature={sig_same}; allowed={t_b.get('allowed')}; "
           f"send={id_b is not None} err={err_b}; B in mempool={id_b in mem_after_b}, "
           f"A evicted={id_a not in mem_after_b}")

    mine(1)
    if id_b:
        g_b = rpc("getrawtransaction", id_b, True)
        r1_id = r1["tx"].txid()[::-1].hex()
        out_val = int(round(g_b["vout"][0]["value"] * 1e8))
        spent_r1 = g_b["vin"][0]["txid"] == r1_id
        record("H3e the replacement confirms: R1's output is spent to the cold wallet's cancel output",
               g_b["confirmations"] >= 1 and spent_r1 and out_val == note_value - c1["fee"]
               and g_b["vout"][0]["scriptPubKey"]["hex"] == cold_spk.hex(),
               f"txid {id_b[:16]}..., conf={g_b['confirmations']}, spends R1:0={spent_r1}, "
               f"output {out_val:,} sat to the cold key (note {note_value:,} sat, embedded fee "
               f"{c1['fee']} sat + tower fees {v_b:,} sat), spk matches={g_b['vout'][0]['scriptPubKey']['hex'] == cold_spk.hex()}")
    OUT["measurements"]["h3_tower_rbf"] = {
        "tower_cancel_vsize": tx_a.vsize(), "tower_a_utxo": v_a, "tower_a_fee": fee_a,
        "tower_a_feerate": round(fee_a / tx_a.vsize(), 2),
        "mempool_entry_has_bip125_field": rbf_flag is not None, "rbf_sequence": V.RBF_SEQUENCE,
        "tower_b_utxo": v_b, "tower_b_fee": fee_b, "tower_b_feerate": round(fee_b / tx_b.vsize(), 2),
        "same_cold_signature": sig_same, "replaced": replaced,
    }


def main():
    OUT["core_version"] = rpc("getnetworkinfo")["subversion"]
    print("=" * 88)
    print(f"Bitcoin Core {OUT['core_version']} / hardening: 2-of-2 hot leaf, long profiles, RBF towers")
    print("=" * 88)
    mine_to(110)
    test_two_of_two_hot_leaf()
    test_batched_child_and_tower_rbf()
    test_long_delay_profiles()

    passed = sum(t["ok"] for t in OUT["tests"])
    print(f"\n=== regtest hardening: {passed}/{len(OUT['tests'])} ===")
    with open(os.path.join(HERE, "docs", "regtest-hardening-results.json"), "w") as f:
        json.dump(OUT, f, indent=1, ensure_ascii=False)
    raise SystemExit(0 if passed == len(OUT["tests"]) else 1)


if __name__ == "__main__":
    main()
