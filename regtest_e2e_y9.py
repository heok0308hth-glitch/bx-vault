"""
regtest_e2e_y9.py - the three things review v2 asked a real node for, on
Bitcoin Core 32.1 regtest.

    Y9a  Ephemeral dust / 0-sat anchor (N3). The refresh chain is rebuilt with
         `anchor=0`, so a refresh no longer takes 240 sats out of the cold note
         and into the hot wallet. Does Core 32.1 accept a 0-fee v3 parent whose
         P2A output is 0 sat, as long as the child in the same package spends
         it - and does the package mine?
    Y9b  Refresh with blocks to spare, then a higher child for every block it
         waits (N2). Push at hc+100 (margin 42), never mine it, bump the child
         one block at a time, and confirm at the end. Measured: the child is
         replaceable without BIP-125 signalling (v3), every bump is accepted,
         and the package feerate tracks the bid.
    Y9d  Consensus minimum spacing between stages (N1). Each stage's input
         carries `nSequence = D_MIN_REFRESH` (BIP-68 relative lock-time, no
         OP_CSV anywhere in the note script). A thief holding the hot key and
         the chain cannot mine stage k+1 until stage k is D_MIN_REFRESH deep.
    Y9e  The same with the strong setting, spacing = refresh interval: the
         burn cannot be faster than the horizon it was built for.

Regtest only. Run: sh run_regtest.sh regtest_e2e_y9.py
Writes docs/regtest-y9-results.json.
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


def record(name, ok, detail):
    OUT["tests"].append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"  {'OK' if ok else 'XX'} {name}\n      {detail}")


def key_addr(sk):
    return B.encode_bech32m("bcrt", 1, B.taproot_tweak(V.KEYS.pk(sk), None)[0])


def mine(n, addr=None):
    rpc("generatetoaddress", n, addr or key_addr(V.KEYS.fees[3]))


def mine_to(h):
    n = h - rpc("getblockcount")
    if n > 0:
        mine(n)


def empty_block():
    """A block that mines nothing from the mempool: how a waiting block is
    simulated on regtest without confirming the refresh."""
    return rpc("generateblock", key_addr(V.KEYS.fees[4]), [])


def mature_coin(sk):
    mine(1, key_addr(sk))
    h = rpc("getblockcount")
    cb = coinbase_outpoint(h)
    mine(101)
    return cb


def phone_coins(sk, n):
    cb = mature_coin(sk)
    fee = 2_000
    per = (cb["value"] - fee) // n
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], 0, b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(per, cb["spk"]) for _ in range(n)])
    prevs = [B.TxOut(cb["value"], cb["spk"])]
    tx.inputs[0].witness = [V.sign_keypath(tx, 0, prevs, sk)]
    rpc("sendrawtransaction", tx.serialize().hex())
    mine(1)
    return [{"txid": tx.txid(), "vout": i, "value": per, "spk": cb["spk"]} for i in range(n)]


def deposit_from(cb, note_value, spk=None, fee=2_000):
    spk = spk or V.NOTE.spk
    change = cb["value"] - note_value - fee
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], 0, b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(note_value, spk), B.TxOut(change, cb["spk"])])
    prevs = [B.TxOut(cb["value"], cb["spk"])]
    tx.inputs[0].witness = [V.sign_keypath(tx, 0, prevs, V.KEYS.user)]
    rpc("sendrawtransaction", tx.serialize().hex())
    mine(1)
    return tx, rpc("getblockcount")


def push_package(refresh, child):
    try:
        return rpc("submitpackage", [refresh["tx"].serialize().hex(), child.serialize().hex()]), None
    except RuntimeError as e:
        return None, str(e)[:400]


def pkg_ok(pkg):
    """submitpackage returns tx-results even when the package failed, with the
    per-tx error inside, so "tx-results present" is not success."""
    if pkg is None or pkg.get("package_msg") != "success":
        return False
    return not any(v.get("error") for v in (pkg.get("tx-results") or {}).values())


def pkg_errors(pkg):
    if pkg is None:
        return ""
    return "; ".join(str(v.get("error")) for v in (pkg.get("tx-results") or {}).values()
                     if v.get("error"))[:300]


def sats(btc):
    return None if btc is None else int(round(btc * 1e8))


def main():
    OUT["core_version"] = rpc("getnetworkinfo")["subversion"]
    print("=" * 88)
    print(f"Bitcoin Core {OUT['core_version']} / Y9: 0-sat anchor, refresh margin, min spacing")
    print("=" * 88)
    mine_to(110)
    note_value = 1_000_000

    # ============================================================ Y9a
    user_cb = mature_coin(V.KEYS.user)
    wallet = phone_coins(V.KEYS.fees[0], 16)   # disjoint coins per test block
    dep, dep_h = deposit_from(user_cb, note_value)
    chain = RC.sign_chain(RC.build_chain(dep.txid(), note_value, stages=2, anchor=0))
    cancels = RC.build_stage_cancels(chain)
    r1 = chain[0]
    zero_ok = (r1["tx"].outputs[1].value == 0 and r1["tx"].outputs[1].script_pubkey == B.p2a_spk())

    # fixed3 default spacing is 36: wait for it instead of failing BIP-68
    mine_to(dep_h + RC.D_MIN_REFRESH - 1)
    fee_1 = RC.package_fee_needed(r1, RC.build_anchor_child(r1, wallet[0], 1, V.KEYS.fees[0])[0], 1.0)
    child1, _ = RC.build_anchor_child(r1, wallet[0], fee_1, V.KEYS.fees[0])
    alone = testaccept(r1["tx"])
    pkg, err = push_package(r1, child1)
    record(
        "Y9a 0-fee v3 refresh with a 0-sat P2A output accepted in a 1P1C package (ephemeral dust)",
        zero_ok and pkg_ok(pkg) and alone.get("allowed") is False,
        f"R1 {r1['tx'].vsize()} vB fee 0, P2A value 0 sat; alone: allowed={alone.get('allowed')} "
        f"({str(alone.get('reject-reason'))[:40]}); package: "
        f"{None if pkg is None else pkg.get('package_msg')} {pkg_errors(pkg)} err={err} | "
        f"child {child1.vsize()} vB pays {fee_1} sat over {r1['tx'].vsize() + child1.vsize()} vB "
        f"= {fee_1 / (r1['tx'].vsize() + child1.vsize()):.2f} sat/vB",
    )
    mine(1)
    g1 = rpc("getrawtransaction", r1["tx"].txid()[::-1].hex(), True)
    mined_value = int(round(g1["vout"][0]["value"] * 1e8))
    anchor_on_chain = [v for v in g1["vout"] if int(round(v["value"] * 1e8)) == 0]
    child_conf = rpc("getrawtransaction", child1.txid()[::-1].hex(), True)
    record(
        "Y9a2 the 0-sat anchor refreshes on chain: note value unchanged, child confirmed",
        g1["confirmations"] >= 1 and mined_value == note_value
        and bool(anchor_on_chain) and child_conf["confirmations"] >= 1,
        f"R1 conf={g1['confirmations']}, note {note_value:,} -> {mined_value:,} sat "
        f"(was {note_value - RC.LEGACY_ANCHOR:,} with the 240-sat anchor), "
        f"0-sat outputs on chain={len(anchor_on_chain)}, child conf={child_conf['confirmations']}",
    )

    # stage 2 with the 0-sat anchor as well, so the whole chain is measured
    mine_to(rpc("getblockcount") + RC.D_MIN_REFRESH - 1)   # R2 needs R1 spacing deep
    fee_2 = RC.package_fee_needed(chain[1], RC.build_anchor_child(chain[1], wallet[1], 1, V.KEYS.fees[0])[0], 1.0)
    child2, _ = RC.build_anchor_child(chain[1], wallet[1], fee_2, V.KEYS.fees[0])
    pkg2, err2 = push_package(chain[1], child2)
    mine(1)
    g2 = rpc("getrawtransaction", chain[1]["tx"].txid()[::-1].hex(), True)
    record(
        "Y9a3 the next stage with a 0-sat anchor also packages and confirms",
        pkg_ok(pkg2) and g2["confirmations"] >= 1
        and int(round(g2["vout"][0]["value"] * 1e8)) == note_value,
        f"R2 {None if pkg2 is None else pkg2.get('package_msg')} {pkg_errors(pkg2)} err={err2} | "
        f"conf={g2['confirmations']}, note={int(round(g2['vout'][0]['value'] * 1e8)):,} sat, "
        f"input spends R1={g2['vin'][0]['txid'][:16]}...",
    )
    OUT["y9a"] = {"note_value": note_value, "note_after_two_stages": mined_value,
                  "legacy_anchor_leak_per_year_sat": RC.LEGACY_ANCHOR * 730,
                  "anchor_leak_per_year_sat": 0}

    # ============================================================ Y9b
    # Push at hc+100 with 42 blocks to spare, never mine it, bump the child
    # once per waiting block, and confirm on the last one.
    user_cb = mature_coin(V.KEYS.user)
    dep_b, hc = deposit_from(user_cb, note_value)
    chain_b = RC.sign_chain(RC.build_chain(dep_b.txid(), note_value, stages=1, anchor=0))
    deadline = RC.refresh_deadline(hc, margin=42)
    mine_to(deadline["push_by_tip"])
    tip0 = rpc("getblockcount")
    wallet_b = wallet
    step = 4.0                      # sat/vB added per waiting block
    rows = []
    current = None
    pushed = False
    for i, feerate in enumerate([1.0 + step * k for k in range(6)]):
        fee = RC.package_fee_needed(chain_b[0], RC.build_anchor_child(chain_b[0], wallet_b[2 + i], 1, V.KEYS.fees[0])[0], feerate)
        cand, _ = RC.build_anchor_child(chain_b[0], wallet_b[2 + i], fee, V.KEYS.fees[0])
        row = {"tip": rpc("getblockcount"), "feerate_bid": feerate, "fee": fee,
               "vsize": chain_b[0]["tx"].vsize() + cand.vsize()}
        if not pushed:
            pkg, err = push_package(chain_b[0], cand)
            row["submit"] = "submitpackage"
            row["msg"] = None if pkg is None else (pkg.get("package_msg") or pkg_errors(pkg))
            row["ok"] = pkg_ok(pkg)
            pushed = pkg_ok(pkg)
            current = cand if pushed else None
        else:
            # the next block's bid: a second child of the same anchor, higher fee
            try:
                rpc("sendrawtransaction", cand.serialize().hex())
                row["submit"] = "replace child"
                row["msg"] = "replaced"
                row["ok"] = True
                current = cand
            except RuntimeError as e:
                row["submit"] = "replace child"
                row["msg"] = str(e)[:160]
                row["ok"] = False
        rows.append(row)
        print(f"     tip {row['tip']} bid {feerate:.0f} sat/vB fee {fee} sat -> {row['ok']} {row['msg']}")
        if i < 5:
            empty_block()                       # a block that does not take it
    mem = set(rpc("getrawmempool"))
    last = rows[-1]
    old_gone = all(rows[i]["fee"] for i in range(1))
    record(
        "Y9b a child can be bumped block after block (v3 is replaceable without signalling)",
        pushed and all(r["ok"] for r in rows) and chain_b[0]["tx"].txid()[::-1].hex() in mem
        and current.txid()[::-1].hex() in mem,
        f"pushed at tip {tip0} = hc+{tip0 - hc} (deadline push_by_tip {deadline['push_by_tip']}, "
        f"last safe block {deadline['last_safe_mine_height']}): "
        + "; ".join(f"{r['feerate_bid']:.0f} sat/vB/{r['fee']} sat" for r in rows)
        + f" | final child in mempool={current.txid()[::-1].hex() in mem}",
    )
    # one block left: mine, and the refresh must be the thing that confirms
    mine(1)
    confirmed = rpc("getrawtransaction", chain_b[0]["tx"].txid()[::-1].hex(), True)
    child_conf = rpc("getrawtransaction", current.txid()[::-1].hex(), True)
    record(
        "Y9b2 the bumped package confirms, and the note survived at full value",
        confirmed["confirmations"] >= 1 and child_conf["confirmations"] >= 1
        and int(round(confirmed["vout"][0]["value"] * 1e8)) == note_value,
        f"R1 conf={confirmed['confirmations']} at height {rpc('getblockcount')} "
        f"(hc={hc}, so {rpc('getblockcount') - hc} blocks after the deposit, deadline {hc + V.D_DELAY - 1}), "
        f"child conf={child_conf['confirmations']}, note={int(round(confirmed['vout'][0]['value'] * 1e8)):,} sat",
    )
    OUT["y9b"] = {"hc": hc, "push_tip": tip0, "rows": rows,
                  "deadline": deadline, "confirmed_height": rpc("getblockcount")}

    # ============================================================ Y9d
    # Consensus spacing: the stage's nSequence is the only lock, no OP_CSV.
    user_cb = mature_coin(V.KEYS.user)
    dep_d, hd = deposit_from(user_cb, note_value)
    spacing = RC.D_MIN_REFRESH
    chain_d = RC.sign_chain(RC.build_chain(dep_d.txid(), note_value, stages=2,
                                           anchor=0, min_spacing=spacing))
    # stage 1 spends the deposit, so the deposit itself has to be `spacing` deep
    mine_to(hd + spacing - 1)
    f1 = RC.package_fee_needed(chain_d[0], RC.build_anchor_child(chain_d[0], wallet[8], 1, V.KEYS.fees[0])[0], 1.0)
    c1, _ = RC.build_anchor_child(chain_d[0], wallet[8], f1, V.KEYS.fees[0])
    pkg1, err1 = push_package(chain_d[0], c1)
    mine(1)
    r1_h = rpc("getblockcount")
    f2 = RC.package_fee_needed(chain_d[1], RC.build_anchor_child(chain_d[1], wallet[9], 1, V.KEYS.fees[0])[0], 1.0)
    c2, _ = RC.build_anchor_child(chain_d[1], wallet[9], f2, V.KEYS.fees[0])
    # The stage is a 0-fee v3 parent, so it can only be judged as a package.
    rows = []
    for offset in (1, spacing - 2, spacing - 1):
        mine_to(r1_h + offset)
        pkg, err = push_package(chain_d[1], c2)
        msg = None if pkg is None else (pkg_errors(pkg) or pkg.get("package_msg"))
        allowed = pkg_ok(pkg)
        reason = "" if allowed else str(msg or err)[:120]
        rows.append({"tip": rpc("getblockcount"), "offset": offset,
                     "package_accepted": allowed, "msg": msg or err})
        print(f"     R1+{offset}: package accepted={allowed} {reason}")
    ok_d = (rows[0]["package_accepted"] is False and rows[1]["package_accepted"] is False
            and rows[2]["package_accepted"] is True)
    record(
        "Y9d a stolen chain cannot burn faster than the BIP-68 spacing in each stage (no OP_CSV)",
        pkg_ok(pkg1) and ok_d,
        f"R1 package {None if pkg1 is None else pkg1.get('package_msg')} {pkg_errors(pkg1)} err={err1}; "
        f"D_MIN_REFRESH={spacing}: R1 mined at {r1_h}; R2 (nSequence={chain_d[1]['tx'].inputs[0].sequence}, "
        f"no OP_CSV in the note script) package refused at R1+1 ({rows[0]['msg'][:60]}) and R1+{spacing - 2} "
        f"({rows[1]['msg'][:60]}), accepted at tip R1+{spacing - 1} (mempool judges tip+1) -> earliest "
        f"minable block R1+{spacing}",
    )
    mine(1)
    r2_conf = rpc("getrawtransaction", chain_d[1]["tx"].txid()[::-1].hex(), True)
    OUT["y9d"] = {"spacing": spacing, "r1_height": r1_h, "rows": rows,
                  "r2_confirmed_height": rpc("getblockcount"),
                  "r2_confirmations": r2_conf["confirmations"],
                  "note_value": int(round(r2_conf["vout"][0]["value"] * 1e8))}

    # ============================================================ Y9e
    # The strong setting, spacing = refresh interval (72 = 12 h). One chain of
    # 730 stages then cannot be burned inside its own horizon.
    horizon = RC.chain_horizon(730, refresh_blocks=72)
    burn_plain = RC.burn_blocks(730, 0)
    burn_strong = RC.burn_blocks(730, 72)
    user_cb = mature_coin(V.KEYS.user)
    dep_e, he = deposit_from(user_cb, note_value)
    chain_e = RC.sign_chain(RC.build_chain(dep_e.txid(), note_value, stages=2,
                                           anchor=0, min_spacing=72))
    mine_to(he + 72 - 1)
    f1 = RC.package_fee_needed(chain_e[0], RC.build_anchor_child(chain_e[0], wallet[10], 1, V.KEYS.fees[0])[0], 1.0)
    c1, _ = RC.build_anchor_child(chain_e[0], wallet[10], f1, V.KEYS.fees[0])
    pkg1, err1 = push_package(chain_e[0], c1)
    mine(1)
    r1e = rpc("getblockcount")
    f2 = RC.package_fee_needed(chain_e[1], RC.build_anchor_child(chain_e[1], wallet[11], 1, V.KEYS.fees[0])[0], 1.0)
    c2, _ = RC.build_anchor_child(chain_e[1], wallet[11], f2, V.KEYS.fees[0])
    mine_to(r1e + 70)
    pkg_early, err_early = push_package(chain_e[1], c2)
    mine_to(r1e + 71)
    pkg_ontime, err_ontime = push_package(chain_e[1], c2)
    record(
        "Y9e spacing = the refresh interval makes the burn longer than the horizon it covers",
        pkg_ok(pkg1) and not pkg_ok(pkg_early) and pkg_ok(pkg_ontime)
        and burn_strong["blocks_to_hot_spend"] > horizon["cover_blocks"],
        f"spacing 72: R2 package refused at R1+70 "
        f"({pkg_errors(pkg_early) or (pkg_early or {}).get('package_msg') or err_early}), "
        f"accepted at R1+71 (minable R1+72): "
        f"{None if pkg_ontime is None else pkg_ontime.get('package_msg')} | 730 stages x 72 = "
        f"{horizon['cover_blocks']:,} blocks of horizon; a burn without spacing is "
        f"{burn_plain['blocks_to_hot_spend']:,} blocks ({burn_plain['days_to_hot_spend']} days), with "
        f"spacing {burn_strong['blocks_to_hot_spend']:,} ({burn_strong['days_to_hot_spend']} days) > horizon",
    )
    OUT["y9e"] = {"horizon": horizon, "burn_plain": burn_plain, "burn_strong": burn_strong}

    # ============================================================ Y9f
    # Is the spacing consensus or mempool policy? Build a block by hand that
    # contains the next stage too early: generateblock hands the transaction to
    # TestBlockValidity, which does not consult mempool policy.
    user_cb = mature_coin(V.KEYS.user)
    dep_f, hf = deposit_from(user_cb, note_value)
    chain_f = RC.sign_chain(RC.build_chain(dep_f.txid(), note_value, stages=1,
                                           anchor=0, min_spacing=spacing))
    early_err = None
    try:
        rpc("generateblock", key_addr(V.KEYS.fees[4]), [chain_f[0]["tx"].serialize().hex()])
    except RuntimeError as e:
        early_err = str(e)
    mine_to(hf + spacing - 1)
    late_err = None
    blk = None
    try:
        blk = rpc("generateblock", key_addr(V.KEYS.fees[4]), [chain_f[0]["tx"].serialize().hex()])
    except RuntimeError as e:
        late_err = str(e)
    confirmed = None
    if blk:
        confirmed = rpc("getrawtransaction", chain_f[0]["tx"].txid()[::-1].hex(), True)
    record(
        "Y9f the spacing holds at consensus level, not just in the mempool",
        early_err is not None and "non-BIP68-final" in early_err
        and blk is not None and confirmed["confirmations"] >= 1
        and int(round(confirmed["vout"][0]["value"] * 1e8)) == note_value,
        f"deposit at {hf}; a hand-built block with R1 at tip {hf + 1} -> "
        f"{'REJECTED ' + early_err.split('failed: ')[-1][:110] if early_err else 'accepted (unexpected)'} | "
        f"at tip {hf + spacing - 1} the same raw transaction is mined "
        f"(block {None if not blk else blk['hash'][:16]}..., conf={None if not confirmed else confirmed['confirmations']}, "
        f"note={None if not confirmed else int(round(confirmed['vout'][0]['value'] * 1e8)):,} sat)"
        + (f" err={late_err[:120]}" if late_err else ""),
    )
    OUT["y9f"] = {"deposit_height": hf, "early_error": early_err, "block": blk}

    passed = sum(t["ok"] for t in OUT["tests"])
    print(f"\n=== regtest Y9: {passed}/{len(OUT['tests'])} ===")
    with open(os.path.join(HERE, "docs", "regtest-y9-results.json"), "w") as f:
        json.dump(OUT, f, indent=1, ensure_ascii=False)
    raise SystemExit(0 if passed == len(OUT["tests"]) else 1)


if __name__ == "__main__":
    main()
