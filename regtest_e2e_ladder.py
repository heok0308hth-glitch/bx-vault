"""
regtest_e2e_ladder.py - the pre-maturity move + geometric 0x81 fee ladder on a
real Bitcoin Core 32.1 regtest node.

The primary defence is moving the note before maturity (tip <= hc+142, where
the delayed-hot spend is non-BIP68-final). The ladder is the insurance when
that deadline is missed. Six fee brackets (1, 5, 15, 50, 150, 500 sat/vB) are
measured against a 138-vB (551 WU) delayed-hot thief:

  L1  tip = hc+142: a thief paying ANY of the six rates is refused as
      non-BIP68-final, while all six pre-signed rungs are accepted.
  L2  the cheapest rung (1 sat/vB bracket, 152 sat) is accepted and mines
      unopposed; the thief is dead (missing-inputs) afterwards.
  L3  thief-first, per bracket: the same-rate thief is in the mempool, the
      unbuffered rung (ceil(rate*137) sat) is refused with `insufficient fee`,
      the buffered rung (ceil(rate*138)+14 sat) replaces it, and the bisection
      confirms that ceil(thief_fee*546/551) is NOT enough: Core 32.1 also
      demands ceil(0.1 sat/vB * 137 vB) = 14 sat (incrementalrelayfee measured
      from getmempoolinfo is 1e-6 BTC/kvB = 0.1 sat/vB). The rung mines.
  L4  rung-first, per bracket: the thief at the same nominal rate cannot
      replace the rung; the bisection gives the smallest thief fee that can,
      max(ceil(rung_fee*551/546), rung_fee + ceil(0.1*138)), and that thief
      replaces the rung and mines.
  L5  minimum increment between two same-shape 0x81 rungs: +14 sat above the
      old fee (1,000 -> 1,014), not +1 and not +137.
  L6  dust boundary: a 330-sat P2TR cold output relays, 329 sat is refused
      with `dust`; build_single_cancel refuses to build the 329-sat one.
  L7  tower change boundary: the 0x83 tower-change cancel (238 vB, 949 WU)
      with 330 sat change relays, 329 sat is refused `dust` and is refused by
      the builder.
  L8  cost comparison at a 20 sat/vB thief (2,760 sat): the 0x81 rung needs
      2,774 sat and replaces; the 0x83 tower-change shape needs 4,754 sat
      (4,753 is refused, 4,754 accepted and mines) - 1,980 sat more.
  L9  ceiling: a thief at 500.01 sat/vB (69,002 sat) beats the top rung
      (69,014 sat; the minimum is 69,016 sat); the ladder is uncovered above
      its top bracket.

Core 32.1.0 regtest, default policy, fresh data directory (run_regtest.sh
FRESH=1). Writes docs/regtest-ladder-results.json and exits non-zero on any
failed check.

    sh run_regtest.sh regtest_e2e_ladder.py
"""
from __future__ import annotations

import json
import math
import os

import btclib_min as B
import vault_proto as V
from regtest_e2e import rpc, coinbase_outpoint, p2tr_for, testaccept

HERE = os.path.dirname(os.path.abspath(__file__))
OUT: dict = {"tests": [], "core_version": None, "measurements": {}}

BRACKETS = (1, 5, 15, 50, 150, 500)
NOTE_VALUE = 1_000_000
USER_ADDR = B.encode_bech32m("bcrt", 1, B.taproot_tweak(V.KEYS.pk(V.KEYS.user), None)[0])


def record(name, ok, detail):
    OUT["tests"].append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"  {'OK' if ok else 'XX'} {name}\n      {detail}")


def mine(n: int):
    rpc("generatetoaddress", n, USER_ADDR)


def mine_to(height: int):
    n = height - rpc("getblockcount")
    if n > 0:
        mine(n)


def deposit_from_coinbase(h_cb: int, note_value: int = NOTE_VALUE, fee: int = 2_000):
    """Spend the coinbase output of block h_cb into note(output 0) + change."""
    cb = coinbase_outpoint(h_cb)
    prevs = [B.TxOut(cb["value"], cb["spk"])]
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], cb["vout"], b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(note_value, V.NOTE.spk),
                       B.TxOut(cb["value"] - note_value - fee, cb["spk"])])
    tx.inputs[0].witness = [V.sign_keypath(tx, 0, prevs, V.KEYS.user, hash_type=B.SIGHASH_ALL)]
    rpc("sendrawtransaction", tx.serialize().hex())
    mine(1)
    hc = rpc("getblockcount")
    return {"tx": tx, "note": V.NOTE, "note_value": note_value, "height": hc}, hc


def thief_tx(dep, fee_sats: int):
    """The 1-of-1 delayed-hot theft: 138 vB / 551 WU, nSequence = 144."""
    tx = V.spend_one(dep["tx"], 0,
                     [B.TxOut(dep["note_value"] - fee_sats, p2tr_for(V.KEYS.hot))],
                     sequence=V.D_DELAY, version=2)
    V.sign_hot_spend(tx, 0, [B.TxOut(dep["note_value"], V.NOTE.spk)], V.NOTE)
    return tx


def try_send(tx):
    try:
        return rpc("sendrawtransaction", tx.serialize().hex()), None
    except RuntimeError as e:
        return None, str(e)[:300]


def bisect(lo: int, hi: int, ok) -> int:
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if ok(mid):
            hi = mid
        else:
            lo = mid
    return hi


def raw_cancel(dep, fee_sats: int):
    """A 0x81 cold-leaf cancel built without the dust guard, to ask the node."""
    dest = p2tr_for(V.KEYS.cold)
    tx = V.spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - fee_sats, dest)],
                     sequence=V.RBF_SEQUENCE, version=3)
    prevs = [B.TxOut(dep["note_value"], V.NOTE.spk)]
    ht = B.SIGHASH_ALL | B.SIGHASH_ANYONECANPAY
    sig = V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.cold, V.NOTE.leaves[1], hash_type=ht)
    tx.inputs[0].witness = V.NOTE.witness_cold(sig, ht)
    tx._prevouts = prevs
    return tx


# =====================================================================================
def test_pre_maturity_primary_defence():
    """L1/L2: before maturity the thief cannot enter the mempool at any price;
    the cheapest rung is accepted and mines unopposed."""
    dep, hc = deposit_from_coinbase(2)
    mine_to(hc + V.D_DELAY - 2)                     # tip = hc + 142
    tip = rpc("getblockcount")
    thieves = {r: thief_tx(dep, int(math.ceil(r * V.THIEF_HOT_VSIZE))) for r in BRACKETS}
    refused = {r: testaccept(tx) for r, tx in thieves.items()}
    ok_thief = all(not a.get("allowed") and "non-BIP68-final" in str(a.get("reject-reason"))
                   for a in refused.values())
    record("L1a tip = hc+142: a delayed-hot thief at every bracket 1/5/15/50/150/500 "
           "sat/vB is refused as non-BIP68-final (no fee buys entry before maturity)",
           ok_thief,
           f"hc={hc}, tip={tip} (= hc+{tip - hc}); allowed=" +
           ", ".join(f"{r}:{refused[r].get('allowed')}" for r in BRACKETS) +
           f"; reason[500]={refused[500].get('reject-reason')}")

    rungs = V.build_tiered_cancels(dep, fee_rates=BRACKETS)
    acc = [testaccept(t["tx"]) for t in rungs]
    ok_rungs = all(a.get("allowed") is True for a in acc) and all(
        t["self_verify"] and t["tx"].inputs[0].witness[0][-1] == 0x81 for t in rungs)
    record("L1b tip = hc+142: all six pre-signed 0x81 rungs (152..69,014 sat) are accepted "
           "unopposed; the unopposed move costs ceil(rate*137) sat (137..68,500)",
           ok_rungs,
           f"allowed={[a.get('allowed') for a in acc]}; rung fees={[t['fee_sats'] for t in rungs]}")

    cheap = rungs[0]
    txid, err = try_send(cheap["tx"])
    mem = set(rpc("getrawmempool"))
    mine(1)
    g = rpc("getrawtransaction", txid, True) if txid else None
    cold_spk = p2tr_for(V.KEYS.cold)
    out0 = int(round(g["vout"][0]["value"] * 1e8)) if g else None
    record("L2a the 1 sat/vB rung (152 sat, 137 vB) confirms unopposed in the block after "
           "the last locked tip, returning 999,848 sat to cold",
           txid is not None and txid in mem and g is not None and g["confirmations"] >= 1
           and out0 == dep["note_value"] - cheap["fee_sats"]
           and g["vout"][0]["scriptPubKey"]["hex"] == cold_spk.hex(),
           f"txid {str(txid)[:16]}... err={err}; conf={None if g is None else g['confirmations']}, "
           f"output={out0} sat, fee={cheap['fee_sats']} sat, tip={rpc('getblockcount')} "
           f"(hc+{rpc('getblockcount') - hc})")
    dead = testaccept(thieves[500])
    record("L2b once the rung confirms the thief's hot spend is dead for good (missing-inputs)",
           dead.get("allowed") is False and "missing-inputs" in str(dead.get("reject-reason")),
           f"allowed={dead.get('allowed')}, reason={dead.get('reject-reason')}")
    OUT["measurements"]["l1_l2_pre_maturity"] = {
        "hc": hc, "unopposed_tip": hc + 142, "rung_used_fee_sats": cheap["fee_sats"],
        "rung_used_txid": txid, "thief_refused_at_tip": ok_thief,
        "rungs_accepted": ok_rungs,
    }


def test_bracket_races(deposits, first_cb, tower_utxo, tower_sk, tower_spk):
    """L3/L4 per bracket on mature notes, plus L5-L9 boundary cases."""
    rows = []
    for i, rate in enumerate(BRACKETS):
        thief_fee = int(math.ceil(rate * V.THIEF_HOT_VSIZE))
        tiers = V.build_tiered_cancels(deposits["thief_first"][i], fee_rates=BRACKETS)
        rung = tiers[i]

        # ---------------- L3: thief first, same-bracket rung replaces ----------
        dep = deposits["thief_first"][i]
        th = thief_tx(dep, thief_fee)
        th_id, err = try_send(th)
        in_mem = th_id is not None and th_id in rpc("getrawmempool")
        ta_same = testaccept(rung["tx"])
        # the unbuffered rung (old formula) is refused: the +14 sat matters
        old_style = V.build_single_cancel(dep, base_fee_sats=max(1, int(math.ceil(rate * 137))))
        ta_old = testaccept(old_style)
        # bisection: the smallest fresh 137-vB cancel fee that replaces the thief
        min_fee = bisect(1, int(thief_fee * 3) + 2_000,
                         lambda f: testaccept(V.build_single_cancel(dep, base_fee_sats=f)).get("allowed") is True)
        lower_ok = True
        if i > 0:
            ta_lower = testaccept(tiers[i - 1]["tx"])
            lower_ok = ta_lower.get("allowed") is False
        rung_id, err2 = try_send(rung["tx"])
        mem = set(rpc("getrawmempool"))
        replaced = (rung_id is not None and rung_id in mem and th_id not in mem)
        mine(1)
        g = rpc("getrawtransaction", rung_id, True) if rung_id else None
        out0 = int(round(g["vout"][0]["value"] * 1e8)) if g else None
        ok3 = (in_mem and ta_same.get("allowed") is True and ta_old.get("allowed") is False
               and min_fee == thief_fee + 14 and rung["fee_sats"] == min_fee
               and lower_ok and replaced and g is not None and g["confirmations"] >= 1
               and out0 == dep["note_value"] - rung["fee_sats"]
               and rung["self_verify"] and rung["tx"].inputs[0].witness[0][-1] == 0x81)
        record(f"L3[{rate:g}] thief-first: unbuffered {old_style._prevouts[0].value - old_style.outputs[0].value} sat "
               f"rung refused ({ta_old.get('reject-reason')}); buffered rung {rung['fee_sats']:,} sat replaces "
               f"the {thief_fee:,} sat thief (min {min_fee:,} = thief+14), mines",
               ok3,
               f"thief {th.vsize()} vB/{th.weight()} WU fee {thief_fee:,} sat; rung {rung['fee_sats']:,} sat/"
               f"{rung['vsize']} vB/{rung['weight']} WU (eff {rung['effective_feerate']:.2f} sat/vB); "
               f"same-rate rung allowed={ta_same.get('allowed')}; old-style allowed={ta_old.get('allowed')} "
               f"({ta_old.get('reject-reason')}); bisect min={min_fee:,}; lower rung refused={lower_ok}; "
               f"replaced={replaced}; conf={None if g is None else g['confirmations']} out0={out0:,}")

        # ---------------- L4: rung first, thief at same rate refused -----------
        dep = deposits["rung_first"][i]
        tiers2 = V.build_tiered_cancels(dep, fee_rates=BRACKETS)
        rung2 = tiers2[i]
        rid, err = try_send(rung2["tx"])
        after_rung = set(rpc("getrawmempool"))
        th_same = thief_tx(dep, thief_fee)
        ta_th_same = testaccept(th_same)
        rung_fee = rung2["fee_sats"]
        expect_min_thief = V.min_replacement_fee(rung_fee, V.RUNG_WEIGHT,
                                                 V.THIEF_HOT_WEIGHT, V.THIEF_HOT_VSIZE)
        measured_min_thief = bisect(1, int(rung_fee * 2) + 2_000,
                                    lambda f: testaccept(thief_tx(dep, f)).get("allowed") is True)
        th_win = thief_tx(dep, measured_min_thief)
        tid, err3 = try_send(th_win)
        mem = set(rpc("getrawmempool"))
        replaced = (tid is not None and tid in mem and rid not in mem)
        mine(1)
        g = rpc("getrawtransaction", tid, True) if tid else None
        ok4 = (rid is not None and rid in after_rung
               and ta_th_same.get("allowed") is False
               and measured_min_thief == expect_min_thief
               and replaced and g is not None and g["confirmations"] >= 1)
        record(f"L4[{rate:g}] rung-first: the same-rate thief ({thief_fee:,} sat) is refused "
               f"({ta_th_same.get('reject-reason')}); the smallest thief that replaces the rung is "
               f"{measured_min_thief:,} sat (= {expect_min_thief:,}), and it mines",
               ok4,
               f"rung {rung_fee:,} sat in mem={rid in after_rung if rid else False}; thief same-rate "
               f"allowed={ta_th_same.get('allowed')} ({ta_th_same.get('reject-reason')}); "
               f"bisect min thief={measured_min_thief:,} vs formula {expect_min_thief:,} "
               f"(diagram ceil(rung*551/546)={int(math.ceil(rung_fee * 551 / 546)):,}, bump rung+14="
               f"{rung_fee + 14:,}); replaced={replaced}; conf={None if g is None else g['confirmations']}")
        rows.append({
            "fee_rate": rate, "thief_fee_sats": thief_fee,
            "rung_fee_sats": rung["fee_sats"], "rung_effective_feerate":
                round(rung["effective_feerate"], 3),
            "same_rate_rung_replaces_thief": ta_same.get("allowed"),
            "unbuffered_rung_rejected": ta_old.get("allowed") is False,
            "bisect_min_rung_fee_sats": min_fee,
            "rung_first_same_rate_thief_allowed": ta_th_same.get("allowed"),
            "bisect_min_thief_fee_sats": measured_min_thief,
            "formula_min_thief_fee_sats": expect_min_thief,
        })
    OUT["measurements"]["bracket_races"] = rows

    # ---------------- L5: minimum increment between two same-shape rungs ------
    dep = deposits["bump"]
    base = V.build_single_cancel(dep, base_fee_sats=1_000)
    bid, err = try_send(base)
    base_ok = bid is not None and bid in rpc("getrawmempool")
    min2 = bisect(1_000, 2_000,
                  lambda f: testaccept(V.build_single_cancel(dep, base_fee_sats=f)).get("allowed") is True)
    before = testaccept(V.build_single_cancel(dep, base_fee_sats=min2 - 1))
    record("L5 minimum bump between two 137-vB 0x81 rungs is 14 sat (1,000 -> 1,014); "
           "1,013 sat is refused with insufficient fee (+1 sat is not enough)",
           base_ok and min2 == 1_014 and before.get("allowed") is False and before.get("reject-reason") == "insufficient fee",
           f"base fee 1,000 sat in mem={base_ok}; bisect min second fee={min2:,} (delta {min2 - 1000}); "
           f"{min2 - 1:,} allowed={before.get('allowed')} reason={before.get('reject-reason')}; "
           f"Core 32.1 incrementalrelayfee={rpc('getmempoolinfo')['incrementalrelayfee']} BTC/kvB = 0.1 sat/vB, "
           f"ceil(0.1*137)=14")
    mine(1)
    OUT["measurements"]["min_rung_bump"] = {"base_fee": 1000, "min_next_fee": min2,
                                            "increment": min2 - 1000}

    # ---------------- L6: dust boundary of the cold output --------------------
    dep_dust = deposits["dust"]
    c330 = raw_cancel(dep_dust, 1_000)             # 1,330 - 1,000 = 330 sat
    c329 = raw_cancel(dep_dust, 1_001)             # 329 sat
    a330, a329 = testaccept(c330), testaccept(c329)
    built_ok = True
    try:
        V.build_single_cancel(dep_dust, base_fee_sats=1_000)
    except ValueError:
        built_ok = False
    try:
        V.build_single_cancel(dep_dust, base_fee_sats=1_001)
        refused_ok = False
    except ValueError as exc:
        refused_ok = "dust" in str(exc)
    record("L6 dust boundary: a 330-sat P2TR cold output relays and 329 sat is refused as dust; "
           "build_single_cancel accepts the 330-sat one and refuses the 329-sat one",
           a330.get("allowed") is True and a329.get("allowed") is False
           and "dust" in str(a329.get("reject-reason")) and built_ok and refused_ok,
           f"output 330 allowed={a330.get('allowed')}; output 329 allowed={a329.get('allowed')} "
           f"({a329.get('reject-reason')}); builder accepts 330={built_ok}, refuses 329={refused_ok}")

    # ---------------- L7: tower-change dust boundary (0x83, 238 vB, 949 WU) ----
    single = V.build_single_cancel(deposits["tower_dust"], base_fee_sats=0)
    tx330, prevs = V.attach_tower_fee_with_change(single, tower_utxo, 19_670, tower_spk, tower_sk)
    a_t330 = testaccept(tx330)
    bad = B.Tx(version=tx330.version, locktime=tx330.locktime,
               inputs=[i.clone() for i in tx330.inputs],
               outputs=[tx330.outputs[0], B.TxOut(329, tx330.outputs[1].script_pubkey)])
    bad.inputs[0].witness = list(tx330.inputs[0].witness)
    bad.inputs[1].witness = [V.sign_keypath(bad, 1, prevs, tower_sk, hash_type=B.SIGHASH_ALL)]
    a_t329 = testaccept(bad)
    try:
        V.attach_tower_fee_with_change(single, tower_utxo, 19_671, tower_spk, tower_sk)
        builder_refused = False
    except ValueError as exc:
        builder_refused = "dust" in str(exc)
    record("L7 tower-change boundary (0x83, 238 vB / 949 WU): 330 sat change relays, 329 sat is "
           "refused as dust; the builder refuses 329",
           tx330.vsize() == 238 and tx330.weight() == 949 and tx330.outputs[1].value == 330
           and a_t330.get("allowed") is True and a_t329.get("allowed") is False
           and "dust" in str(a_t329.get("reject-reason")) and builder_refused,
           f"vsize={tx330.vsize()} weight={tx330.weight()} change=330 allowed={a_t330.get('allowed')}; "
           f"change=329 allowed={a_t329.get('allowed')} ({a_t329.get('reject-reason')}); "
           f"builder refused 329={builder_refused}")

    # ---------------- L8: rung vs tower-change at a 20 sat/vB thief -----------
    dep_r = deposits["at20_rung"]
    th20 = thief_tx(dep_r, 2_760)                   # 20 sat/vB * 138 vB
    rid, err = try_send(th20)
    r20 = V.build_tiered_cancels(dep_r, fee_rates=[20])[0]
    a_r20 = testaccept(r20["tx"])
    rid2, err2 = try_send(r20["tx"])
    mem = set(rpc("getrawmempool"))
    mine(1)
    g20 = rpc("getrawtransaction", rid2, True) if rid2 else None
    record("L8a at a 20 sat/vB thief (2,760 sat): the buffered 0x81 rung is 20*138+14 = 2,774 sat, "
           "replaces the thief and confirms (1,980 sat cheaper than the tower-change shape)",
           rid is not None and a_r20.get("allowed") is True and rid2 is not None and rid2 in mem
           and rid not in mem and g20 is not None and g20["confirmations"] >= 1
           and r20["fee_sats"] == 2_774 and r20["fee_sats"] == 20 * 138 + 14,
           f"thief fee 2,760 sat; rung fee 2,774 sat (f*=1.005), vsize {r20['vsize']} vB, "
           f"allowed={a_r20.get('allowed')}, replaced={rid2 in mem if rid2 else False}, "
           f"conf={None if g20 is None else g20['confirmations']}, err={err2}")

    dep_t = deposits["at20_tower"]
    th20b = thief_tx(dep_t, 2_760)
    tid, err = try_send(th20b)
    single0 = V.build_single_cancel(dep_t, base_fee_sats=0)
    tc_lo, _ = V.attach_tower_fee_with_change(single0, tower_utxo, 4_753, tower_spk, tower_sk)
    tc_hi, _ = V.attach_tower_fee_with_change(single0, tower_utxo, 4_754, tower_spk, tower_sk)
    a_lo, a_hi = testaccept(tc_lo), testaccept(tc_hi)
    tid2, err2 = try_send(tc_hi)
    mem = set(rpc("getrawmempool"))
    mine(1)
    gt = rpc("getrawtransaction", tid2, True) if tid2 else None
    out_cold = int(round(gt["vout"][0]["value"] * 1e8)) if gt else None
    out_change = int(round(gt["vout"][1]["value"] * 1e8)) if gt else None
    record("L8b the same 20 sat/vB thief against the 0x83 tower-change cancel (238 vB, 949 WU): "
           "4,753 sat is refused, 4,754 sat replaces and mines, change 15,246 sat returned to the tower",
           tid is not None and a_lo.get("allowed") is False and a_hi.get("allowed") is True
           and tid2 is not None and tid2 in mem and tid not in mem
           and gt is not None and gt["confirmations"] >= 1
           and out_cold == dep_t["note_value"] and out_change == 20_000 - 4_754
           and tc_hi.vsize() == 238 and tc_hi.weight() == 949,
           f"4,753 allowed={a_lo.get('allowed')} ({a_lo.get('reject-reason')}); 4,754 allowed="
           f"{a_hi.get('allowed')}; replaced={tid2 in mem if tid2 else False}; vsize={tc_hi.vsize()} "
           f"weight={tc_hi.weight()}; out cold={out_cold:,}, change={out_change:,} (20,000-4,754); "
           f"f*=4,754/2,760=1.722 vs rung f*=2,774/2,760=1.005")

    # ---------------- L9: the top bracket's ceiling ---------------------------
    dep = deposits["ceiling"]
    th_hi = thief_tx(dep, int(math.ceil(500.01 * 138)))   # 69,002 sat
    hid, err = try_send(th_hi)
    top = V.build_tiered_cancels(dep, fee_rates=[500])[0]
    a_top = testaccept(top["tx"])
    record("L9 ceiling: a thief at 500.01 sat/vB (69,002 sat) cannot be replaced by the top "
           "rung (69,014 sat; the minimum is 69,016 sat) - uncovered above the 500 sat/vB bracket",
           hid is not None and a_top.get("allowed") is False
           and V.min_replacement_fee(69_002, 551, 546, 137) == 69_016,
           f"thief fee 69,002 sat in mem={hid is not None}; top rung 69,014 sat allowed="
           f"{a_top.get('allowed')} ({a_top.get('reject-reason')}); minimum "
           f"{V.min_replacement_fee(69_002, 551, 546, 137):,} sat")
    mine(1)


def main():
    OUT["core_version"] = rpc("getnetworkinfo")["subversion"]
    print("=" * 88)
    print(f"Bitcoin Core {OUT['core_version']} / pre-maturity move + geometric 0x81 ladder")
    print("=" * 88)
    info = rpc("getmempoolinfo")
    OUT["measurements"]["incremental_relay_fee_btc_kvb"] = info.get("incrementalrelayfee")
    OUT["measurements"]["min_relay_fee_btc_kvb"] = info.get("minrelaytxfee")
    mine(130)                                   # blocks 1..130 pay to the user key: a coinbase bank

    # L1/L2 first, at tip hc+142 (before any other deposit matures)
    test_pre_maturity_primary_defence()

    # the 12 race notes + boundary notes, each funded from its own early coinbase
    coinbases = list(range(3, 22))
    thief_first, rung_first = [], []
    for _ in BRACKETS:
        d, _ = deposit_from_coinbase(coinbases.pop(0))
        thief_first.append(d)
        d, _ = deposit_from_coinbase(coinbases.pop(0))
        rung_first.append(d)
    others = {}
    for name in ("bump", "dust", "tower_dust", "at20_rung", "at20_tower", "ceiling"):
        note_value = 1_330 if name == "dust" else NOTE_VALUE
        d, _ = deposit_from_coinbase(coinbases.pop(0), note_value=note_value)
        others[name] = d

    # a real 20,000-sat P2TR UTXO for the tower change shapes
    tower_sk = V.KEYS.fees[0]
    tower_spk = p2tr_for(tower_sk)
    cb = coinbase_outpoint(coinbases.pop(0))
    prevs = [B.TxOut(cb["value"], cb["spk"])]
    ftx = B.Tx(version=2, locktime=0,
               inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], cb["vout"], b"", 0xFFFFFFFF)],
               outputs=[B.TxOut(20_000, tower_spk),
                        B.TxOut(cb["value"] - 20_000 - 1_000, cb["spk"])])
    ftx.inputs[0].witness = [V.sign_keypath(ftx, 0, prevs, V.KEYS.user, hash_type=B.SIGHASH_ALL)]
    rpc("sendrawtransaction", ftx.serialize().hex())
    mine(1)
    tower_utxo = {"txid": ftx.txid(), "vout": 0, "value": 20_000, "spk": tower_spk}

    max_hc = max(d["height"] for d in thief_first + rung_first + list(others.values()))
    mine_to(max_hc + V.D_DELAY - 1)             # every note is now mature for the mempool
    deposits = {"thief_first": thief_first, "rung_first": rung_first, **others}
    test_bracket_races(deposits, None, tower_utxo, tower_sk, tower_spk)

    passed = sum(t["ok"] for t in OUT["tests"])
    print(f"\n=== regtest ladder: {passed}/{len(OUT['tests'])} ===")
    with open(os.path.join(HERE, "docs", "regtest-ladder-results.json"), "w") as f:
        json.dump(OUT, f, indent=1, ensure_ascii=False)
    raise SystemExit(0 if passed == len(OUT["tests"]) else 1)


if __name__ == "__main__":
    main()
