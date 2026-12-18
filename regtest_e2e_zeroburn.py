"""
regtest_e2e_zeroburn.py - the zero-burn cancel, no-tower self rescue, fee
ladder, and the 3-of-3 hot leaf + key-path cancel, on a real Bitcoin Core
32.1 regtest node.

    Z1  SIGHASH_SINGLE|ANYONECANPAY cancel (0x83) + tower fee with change:
        tower A attaches a 10,000-sat UTXO, pays 2,000 sat and keeps 8,000 sat
        as output 1 (the old ANYONECANPAY|ALL tower shape burned the whole
        UTXO). Tower B attaches its own 10,000-sat UTXO, pays 9,000 sat, keeps
        1,000 sat, with the SAME cold signature, and replaces A by BIP-125.
        The replacement confirms: 1,000,000 sat to cold + 1,000 sat to B.
    Z2  No tower: the cold/backup wallet pulls its 0-fee cancel with a 0-sat
        P2A anchor (output 1) through CPFP. The cancel alone is refused; the
        1P1C package [cancel, child] is accepted, mines, returns the full note
        to cold and the backup change (9,600 sat) to the backup key.
    Z3  Pre-signed fee ladder: three SIGHASH_ALL|ANYONECANPAY (0x81) cancels at
        2 / 10 / 50 sat/vB, signed before any broadcast; each replaces the
        previous by BIP-125; the highest mines.
    K1  3-of-3 hot leaf (188 vB theft): refused before the CSV delay, accepted
        at tip hc+143; two signatures and a wrong third key are refused by the
        script check; the 3-signature spend confirms. A 3-of-3 note whose
        internal key is the cold key is also cancelled immediately through the
        pure key path (111 vB): f* = 111/188 = 0.590.

Regtest only. Run inside one node session:
    sh run_regtest.sh regtest_e2e_zeroburn.py
Writes docs/regtest-zeroburn-results.json.
"""
from __future__ import annotations

import json
import os

import btclib_min as B
import vault_proto as V
from regtest_e2e import rpc, coinbase_outpoint, p2tr_for, testaccept

HERE = os.path.dirname(os.path.abspath(__file__))
OUT: dict = {"tests": [], "core_version": None, "measurements": {}}


def record(name, ok, detail):
    OUT["tests"].append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"  {'OK' if ok else 'XX'} {name}\n      {detail}")


def spk_addr(spk_or_key) -> str:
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


def split_coin(sk: bytes, outputs: list[tuple[int, bytes]]) -> list[dict]:
    """One mature coinbase -> P2TR outputs of the requested (value, spk)."""
    cb = mature_coin(sk)
    fee = 2_000
    total = sum(v for v, _ in outputs)
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], cb["vout"], b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(v, spk) for v, spk in outputs]
                      + [B.TxOut(cb["value"] - total - fee, cb["spk"])])
    prevs = [B.TxOut(cb["value"], cb["spk"])]
    tx.inputs[0].witness = [V.sign_keypath(tx, 0, prevs, sk, hash_type=B.SIGHASH_ALL)]
    rpc("sendrawtransaction", tx.serialize().hex())
    mine(1)
    return [{"txid": tx.txid(), "vout": i, "value": v, "spk": spk}
            for i, (v, spk) in enumerate(outputs)]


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


def make_deposit(note_value: int = 1_000_000, note=None):
    note = note or V.NOTE
    cb = mature_coin(V.KEYS.user)
    tx, h = deposit_from(cb, note_value, note.spk)
    return {"tx": tx, "note": note, "note_value": note_value, "height": h}, tx, h


def push_package(parent, child):
    try:
        return rpc("submitpackage", [parent.serialize().hex(), child.serialize().hex()]), None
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


# =====================================================================================
def test_single_cancel_tower_change_and_rbf():
    note_value = 1_000_000
    ta_sk, tb_sk, backup_sk = V.KEYS.fees[0], V.KEYS.fees[1], V.KEYS.fees[2]
    utxos = split_coin(V.KEYS.fees[3], [
        (10_000, p2tr_for(ta_sk)),
        (10_000, p2tr_for(tb_sk)),
        (10_000, p2tr_for(backup_sk)),
    ])
    dep_l, dep_tx, dep_h = make_deposit(note_value)
    single = V.build_single_cancel(dep_l, base_fee_sats=0)
    self_ok = B.verify_p2tr(single, 0, single._prevouts)
    assert self_ok and single.inputs[0].witness[0][-1] == 0x83

    # ---- tower A: 10,000 sat UTXO, 2,000 sat fee, 8,000 sat change back ----
    tx_a, prevs_a = V.attach_tower_fee_with_change(single, utxos[0], 2_000, p2tr_for(ta_sk), ta_sk)
    ok_a = B.verify_p2tr(tx_a, 0, prevs_a) and B.verify_p2tr(tx_a, 1, prevs_a)
    cold_sig = single.inputs[0].witness[0]
    sig_same_a = tx_a.inputs[0].witness[0] == cold_sig
    fee_a = dep_l["note_value"] + utxos[0]["value"] - sum(o.value for o in tx_a.outputs)
    accept_a = testaccept(tx_a)
    id_a = rpc("sendrawtransaction", tx_a.serialize().hex())
    mem_a = set(rpc("getrawmempool"))
    record("Z1a tower A attaches a 10,000-sat UTXO to a SIGHASH_SINGLE|ANYONECANPAY cancel, "
           "pays 2,000 sat and gets 8,000 sat change back (no full-UTXO burn)",
           ok_a and sig_same_a and accept_a.get("allowed") is True and id_a in mem_a
           and tx_a.outputs[0].value == note_value and tx_a.outputs[1].value == 8_000
           and tx_a.outputs[1].script_pubkey == p2tr_for(ta_sk) and fee_a == 2_000
           and tx_a.inputs[0].sequence == tx_a.inputs[1].sequence == V.RBF_SEQUENCE,
           f"vsize={tx_a.vsize()}, fee={fee_a} sat ({fee_a / tx_a.vsize():.2f} sat/vB) vs the old "
           f"ANYONECANPAY|ALL shape that sent all 10,000 sat to the fee; cold sig 0x83 same={sig_same_a}; "
           f"output0={tx_a.outputs[0].value} sat cold, output1={tx_a.outputs[1].value} sat tower; "
           f"allowed={accept_a.get('allowed')}, in mempool={id_a in mem_a}")

    # ---- tower B: same cold signature, 9,000 sat fee, 1,000 sat change, BIP-125 ----
    tx_b, prevs_b = V.attach_tower_fee_with_change(single, utxos[1], 9_000, p2tr_for(tb_sk), tb_sk)
    ok_b = B.verify_p2tr(tx_b, 0, prevs_b) and B.verify_p2tr(tx_b, 1, prevs_b)
    sig_same_b = tx_b.inputs[0].witness[0] == cold_sig
    fee_b = dep_l["note_value"] + utxos[1]["value"] - sum(o.value for o in tx_b.outputs)
    accept_b = testaccept(tx_b)
    id_b, err_b = None, None
    try:
        id_b = rpc("sendrawtransaction", tx_b.serialize().hex())
    except RuntimeError as e:
        err_b = str(e)[:300]
    mem_b = set(rpc("getrawmempool"))
    replaced = id_b is not None and id_b in mem_b and id_a not in mem_b
    record("Z1b tower B replaces A by BIP-125 with the same cold signature (10,000-sat UTXO, "
           "9,000 sat fee, 1,000 sat change)",
           ok_b and sig_same_b and accept_b.get("allowed") is True and replaced
           and tx_b.outputs[0].value == note_value and tx_b.outputs[1].value == 1_000
           and fee_b == 9_000 and tx_b.vsize() == tx_a.vsize(),
           f"vsize={tx_b.vsize()} (same as A={tx_a.vsize()}), fee={fee_b} sat "
           f"({fee_b / tx_b.vsize():.2f} sat/vB, +{fee_b - fee_a} over A); cold sig same={sig_same_b}; "
           f"allowed={accept_b.get('allowed')}; send={id_b is not None} err={err_b}; "
           f"B in mempool={id_b in mem_b}, A evicted={id_a not in mem_b}")

    mine(1)
    if id_b:
        g_b = rpc("getrawtransaction", id_b, True)
        out0 = int(round(g_b["vout"][0]["value"] * 1e8))
        out1 = int(round(g_b["vout"][1]["value"] * 1e8))
        cold_spk = p2tr_for(V.KEYS.cold)
        record("Z1c the replacement confirms: single cancel returns the note to cold and B's "
               "change to B (10,000-sat UTXO, only 9,000 sat spent)",
               g_b["confirmations"] >= 1
               and g_b["vin"][0]["txid"] == dep_tx.txid()[::-1].hex()
               and out0 == note_value and out1 == 1_000
               and g_b["vout"][0]["scriptPubKey"]["hex"] == cold_spk.hex()
               and g_b["vout"][1]["scriptPubKey"]["hex"] == p2tr_for(tb_sk).hex(),
               f"txid {id_b[:16]}..., conf={g_b['confirmations']}, spends note {dep_tx.txid()[::-1].hex()[:16]}:0; "
               f"output0={out0:,} sat -> cold, output1={out1:,} sat -> tower B; fee={fee_b} sat")
    OUT["measurements"]["z1_tower_change"] = {
        "single_cancel_vsize": single.vsize(), "single_cancel_hash_type": single.inputs[0].witness[0][-1],
        "tower_a_vsize": tx_a.vsize(), "tower_a_fee": fee_a, "tower_a_change": 8_000,
        "tower_b_vsize": tx_b.vsize(), "tower_b_fee": fee_b, "tower_b_change": 1_000,
        "same_cold_signature": sig_same_a and sig_same_b, "replaced": replaced,
    }


# =====================================================================================
def test_self_rescue_cpfp():
    note_value = 1_000_000
    backup_sk = V.KEYS.fees[2]
    dep_l, dep_tx, dep_h = make_deposit(note_value)
    [backup_utxo] = split_coin(V.KEYS.fees[3], [(10_000, p2tr_for(backup_sk))])

    res = V.self_rescue_cancel(dep_l, backup_utxo, 400, backup_sk)
    cancel, child = res["cancel"], res["child"]
    alone = testaccept(cancel)
    pkg, err = push_package(cancel, child)
    record("Z2a no tower: the 0-fee cancel with a 0-sat P2A anchor is refused alone, and the "
           "1P1C package [cancel, child] is accepted",
           alone.get("allowed") is False and pkg_ok(pkg)
           and res["cancel_self_verify"] and res["child_self_verify"]
           and cancel.inputs[0].witness[0][-1] == 0x83
           and cancel.outputs[1].value == 0 and cancel.outputs[1].script_pubkey == B.p2a_spk()
           and child.inputs[0].witness == [],
           f"cancel {cancel.vsize()} vB (base fee 0, output0={cancel.outputs[0].value:,} sat cold, "
           f"output1=0 sat P2A) alone allowed={alone.get('allowed')} "
           f"({alone.get('reject-reason')}); child {child.vsize()} vB carries the anchor input "
           f"(41 vB, witness empty) + backup UTXO; package {res['package_vsize']} vB, fee 400 sat = "
           f"{res['feerate']:.2f} sat/vB; package_msg={None if pkg is None else pkg.get('package_msg')} "
           f"{pkg_errors(pkg)} err={err}")

    mine(1)
    g_c = rpc("getrawtransaction", cancel.txid()[::-1].hex(), True)
    g_k = rpc("getrawtransaction", child.txid()[::-1].hex(), True)
    cold_spk = p2tr_for(V.KEYS.cold)
    out_c = int(round(g_c["vout"][0]["value"] * 1e8))
    out_k = int(round(g_k["vout"][0]["value"] * 1e8))
    record("Z2b the no-tower self-rescue package mines: full note back to cold, 9,600 sat "
           "change to the backup key",
           g_c["confirmations"] >= 1 and g_k["confirmations"] >= 1
           and g_k["vin"][0]["txid"] == cancel.txid()[::-1].hex()
           and g_k["vin"][0]["vout"] == 1
           and out_c == note_value and out_k == 9_600
           and g_c["vout"][0]["scriptPubKey"]["hex"] == cold_spk.hex()
           and g_k["vout"][0]["scriptPubKey"]["hex"] == p2tr_for(backup_sk).hex(),
           f"cancel conf={g_c['confirmations']}, child conf={g_k['confirmations']}; child spends "
           f"cancel:1 (the P2A anchor); output0={out_c:,} sat cold, child change={out_k:,} sat backup "
           f"(backup UTXO 10,000 - 400 fee)")
    OUT["measurements"]["z2_self_rescue"] = {
        "cancel_vsize": cancel.vsize(), "child_vsize": child.vsize(),
        "package_vsize": res["package_vsize"], "fee_sats": res["fee_sats"],
        "feerate": round(res["feerate"], 3), "change_sats": res["change"],
        "cancel_alone_allowed": alone.get("allowed"), "package_ok": pkg_ok(pkg),
    }


# =====================================================================================
def test_tiered_cancel_ladder():
    note_value = 1_000_000
    dep_l, dep_tx, dep_h = make_deposit(note_value)
    tiers = V.build_tiered_cancels(dep_l, fee_rates=[2, 10, 50])
    ids = []
    ok_steps = []
    details = []
    for i, t in enumerate(tiers):
        tx = t["tx"]
        acc = testaccept(tx)
        try:
            txid = rpc("sendrawtransaction", tx.serialize().hex())
        except RuntimeError as e:
            txid = None
            details.append(f"tier {t['fee_rate']}: send failed {str(e)[:120]}")
        ids.append(txid)
        mem = set(rpc("getrawmempool"))
        ok_steps.append(acc.get("allowed") is True and txid is not None and txid in mem
                        and (i == 0 or ids[i - 1] not in mem))
        details.append(f"tier {t['fee_rate']} sat/vB fee {t['fee_sats']} sat/{t['vsize']} vB "
                       f"allowed={acc.get('allowed')} in mem={txid in mem if txid else False}")
    record("Z3a three pre-signed SIGHASH_ALL|ANYONECANPAY cancels at 2/10/50 sat/vB: each is "
           "accepted and the higher one replaces the previous by BIP-125",
           all(t["self_verify"] for t in tiers) and all(ok_steps)
           and all(t["tx"].inputs[0].witness[0][-1] == 0x81 for t in tiers)
           and all(t["tx"].inputs[0].sequence == V.RBF_SEQUENCE for t in tiers),
           "; ".join(details) + f"; same note outpoint={len({(t['tx'].inputs[0].prev_txid, t['tx'].inputs[0].prev_vout) for t in tiers}) == 1}")

    mine(1)
    top = tiers[-1]
    g = rpc("getrawtransaction", top["tx"].txid()[::-1].hex(), True)
    out0 = int(round(g["vout"][0]["value"] * 1e8))
    cold_spk = p2tr_for(V.KEYS.cold)
    record("Z3b the top rung (50 sat/vB) confirms and returns note_value - its embedded fee to cold",
           g["confirmations"] >= 1 and out0 == note_value - top["fee_sats"]
           and g["vout"][0]["scriptPubKey"]["hex"] == cold_spk.hex()
           and g["vin"][0]["txid"] == dep_tx.txid()[::-1].hex(),
           f"txid {top['tx'].txid()[::-1].hex()[:16]}..., conf={g['confirmations']}, "
           f"output0={out0:,} sat (note {note_value:,} - fee {top['fee_sats']} sat = "
           f"{top['fee_sats'] / top['vsize']:.1f} sat/vB), cold spk matches="
           f"{g['vout'][0]['scriptPubKey']['hex'] == cold_spk.hex()}")
    OUT["measurements"]["z3_tiered_ladder"] = {
        "tiers": [{"fee_rate": t["fee_rate"], "fee_sats": t["fee_sats"], "vsize": t["vsize"],
                   "txid": ids[i]} for i, t in enumerate(tiers)],
        "all_replaced_in_order": all(ok_steps),
    }


# =====================================================================================
def test_three_of_three_hot_leaf_and_keypath_cancel():
    pks = [V.KEYS.pk(V.KEYS.hot), V.KEYS.pk(V.KEYS.hot2), V.KEYS.pk(V.KEYS.hot3)]
    note3 = V.VaultNote(hot_keys=pks, keypath_key=V.KEYS.pk(V.KEYS.cold))
    assert note3.hot_kind == "3-of-3"

    # ---- 3-of-3 delayed-hot leaf on a coinbase paid straight to the note ----
    rpc("generatetoaddress", 1, spk_addr(note3.spk))
    hc = rpc("getblockcount")
    cb = coinbase_outpoint(hc)
    prevs = [B.TxOut(cb["value"], note3.spk)]
    dest = p2tr_for(V.KEYS.fees[3])
    fee = 2_000

    def spend(keys=None, sigs_override=None):
        tx = B.Tx(version=2, locktime=0,
                  inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], cb["vout"], b"", V.D_DELAY)],
                  outputs=[B.TxOut(cb["value"] - fee, dest)])
        tx._prevouts = prevs
        if sigs_override is not None:
            tx.inputs[0].witness = sigs_override(tx)
        else:
            V.sign_hot_spend(tx, 0, prevs, note3, keys or [V.KEYS.hot, V.KEYS.hot2, V.KEYS.hot3])
        return tx

    good = spend()
    self_ok = B.verify_p2tr(good, 0, prevs)
    mine_to(hc + 101)
    early = testaccept(good)
    record("K1a 3-of-3 delayed spend verifies offline (188 vB) and is refused before the delay "
           "(non-BIP68-final)",
           self_ok and good.vsize() == 188 and early.get("allowed") is False
           and "non-BIP68-final" in str(early.get("reject-reason")),
           f"hc={hc}, tip={rpc('getblockcount')}, self-verify={self_ok}, vsize={good.vsize()}, "
           f"allowed={early.get('allowed')}, reason={early.get('reject-reason')}")

    mine_to(hc + V.D_DELAY - 1)
    at = testaccept(good)
    record("K1b 3-of-3 spend with all three signatures is accepted at tip hc+143 (CSV boundary)",
           at.get("allowed") is True and at.get("vsize") == 188,
           f"tip hc+{V.D_DELAY - 1}: allowed={at.get('allowed')}, vsize={at.get('vsize')}")

    def two_sigs(tx):
        s1 = V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.hot, note3.leaves[0])
        s2 = V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.hot2, note3.leaves[0])
        return [s2 + b"\x01", s1 + b"\x01", note3.s_hot, note3.ctrl_hot]

    def wrong_third(tx):
        s1 = V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.hot, note3.leaves[0])
        s2 = V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.hot2, note3.leaves[0])
        s3 = V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.fees[2], note3.leaves[0])
        return note3.witness_hot_kofk([s1, s2, s3])

    missing = spend(sigs_override=two_sigs)
    r_missing = testaccept(missing)
    record("K1c the node's script check refuses a 3-of-3 spend carrying only two signatures",
           r_missing.get("allowed") is False and "BIP68" not in str(r_missing.get("reject-reason")),
           f"witness has 2 sigs at tip hc+143: allowed={r_missing.get('allowed')}, "
           f"reason={str(r_missing.get('reject-reason'))[:180]}")

    wrong = spend(sigs_override=wrong_third)
    r_wrong = testaccept(wrong)
    record("K1d the node's script check refuses a 3-of-3 spend whose third signature is from "
           "the wrong key",
           r_wrong.get("allowed") is False and "BIP68" not in str(r_wrong.get("reject-reason")),
           f"third sig by the wrong key at tip hc+143: allowed={r_wrong.get('allowed')}, "
           f"reason={str(r_wrong.get('reject-reason'))[:180]}")

    sent = rpc("sendrawtransaction", good.serialize().hex())
    mine(1)
    g = rpc("getrawtransaction", sent, True)
    record("K1e the 3-of-3 delayed spend confirms on chain (three keys paid on chain)",
           g["confirmations"] >= 1 and g["vout"][0]["scriptPubKey"]["hex"] == dest.hex(),
           f"txid {sent[:16]}..., conf={g['confirmations']}, vsize={good.vsize()} vB, "
           f"output -> merchant spk={g['vout'][0]['scriptPubKey']['hex'] == dest.hex()}")

    # ---- pure key-path cold cancel of a 3-of-3 note (111 vB), no CSV ----
    dep_l, dep_tx, dep_h = make_deposit(note=note3)
    kp = V.build_keypath_cancel(dep_l, fee_sats=500, note=note3)
    kp_ok = B.verify_p2tr(kp, 0, kp._prevouts)
    accept_kp = testaccept(kp)
    id_kp = None
    err_kp = None
    try:
        id_kp = rpc("sendrawtransaction", kp.serialize().hex())
    except RuntimeError as e:
        err_kp = str(e)[:300]
    mine(1)
    g_kp = rpc("getrawtransaction", id_kp, True) if id_kp else None
    cold_spk = p2tr_for(V.KEYS.cold)
    f_star = kp.vsize() / good.vsize()
    record("K1f the key-path cold cancel (111 vB, 1-in/1-out, no CSV) is accepted right after "
           "the deposit, mines, and gives f* = 111/188 = 0.590",
           kp_ok and kp.vsize() == 111 and len(kp.inputs[0].witness) == 1
           and len(kp.inputs[0].witness[0]) == 64
           and accept_kp.get("allowed") is True and id_kp is not None
           and g_kp is not None and g_kp["confirmations"] >= 1
           and int(round(g_kp["vout"][0]["value"] * 1e8)) == 1_000_000 - 500
           and g_kp["vout"][0]["scriptPubKey"]["hex"] == cold_spk.hex()
           and abs(f_star - 0.590) < 0.005,
           f"deposit at {dep_h}, vsize={kp.vsize()}, allowed={accept_kp.get('allowed')}, "
           f"send={id_kp is not None} err={err_kp}; conf={None if g_kp is None else g_kp['confirmations']}, "
           f"output={None if g_kp is None else int(round(g_kp['vout'][0]['value'] * 1e8)):,} sat to cold; "
           f"f*={f_star:.3f} (3-of-3 theft {good.vsize()} vB; cold-leaf cancel 137 vB would be 0.729)")
    OUT["measurements"]["k1_3of3_keypath"] = {
        "hot_script_hex": note3.s_hot.hex(),
        "theft_vsize": good.vsize(), "keypath_cancel_vsize": kp.vsize(),
        "f_star": round(f_star, 3), "hc": hc,
        "accepted_tip": rpc("getblockcount"),
    }


def main():
    OUT["core_version"] = rpc("getnetworkinfo")["subversion"]
    print("=" * 88)
    print(f"Bitcoin Core {OUT['core_version']} / zero-burn cancels, self rescue, 3-of-3 key path")
    print("=" * 88)
    mine_to(110)
    test_single_cancel_tower_change_and_rbf()
    test_self_rescue_cpfp()
    test_tiered_cancel_ladder()
    test_three_of_three_hot_leaf_and_keypath_cancel()

    passed = sum(t["ok"] for t in OUT["tests"])
    print(f"\n=== regtest zero-burn/keypath: {passed}/{len(OUT['tests'])} ===")
    with open(os.path.join(HERE, "docs", "regtest-zeroburn-results.json"), "w") as f:
        json.dump(OUT, f, indent=1, ensure_ascii=False)
    raise SystemExit(0 if passed == len(OUT["tests"]) else 1)


if __name__ == "__main__":
    main()
