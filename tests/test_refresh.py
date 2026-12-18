"""Tests for the pre-signed refresh chain: determinism, the 0-sat anchor, the
deadline, the consensus minimum spacing and the tower rule.

Review v2 noted the refresh chain had no unit tests. These are offline: no node,
no network.

Run directly (`python3 tests/test_refresh.py`) or through tests/run_tests.py.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import btclib_min as B          # noqa: E402
import refresh_chain as RC      # noqa: E402
import vault_proto as V         # noqa: E402

PHONE_UTXO = {
    "txid": B.sha256(b"phone-fee-coin"),
    "vout": 0,
    "value": 100_000,
    "spk": B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(V.KEYS.fees[0]), None)[0]),
}


def chain_of(stages=3, anchor=RC.ANCHOR, min_spacing=0, note_value=1_000_000):
    prev = B.sha256(b"deposit-txid")
    return RC.sign_chain(RC.build_chain(prev, note_value, stages=stages, anchor=anchor,
                                        min_spacing=min_spacing))


# --------------------------------------------------------------------------- #
def test_chain_length_and_value_series():
    chain = chain_of(3)
    assert [st["stage"] for st in chain] == [1, 2, 3]
    values = [st["value_out"] for st in chain]
    assert values == [1_000_000, 1_000_000, 1_000_000], values


def test_zero_anchor_keeps_the_note_value():
    """N3: a 0-sat anchor means the note does not shrink, so its amount is fixed."""
    chain = chain_of(5, anchor=0)
    assert all(st["value_out"] == 1_000_000 for st in chain)
    assert RC.chain_cost(5, anchor=0)["note_value_lost_per_year_sat"] == 0


def test_legacy_240_anchor_leak_is_reproduced():
    """The number review N3 quoted: 240 sat x 730 refreshes = 175,200 sat a year."""
    assert RC.chain_cost(1, anchor=RC.LEGACY_ANCHOR)["note_value_lost_per_year_sat"] == 175_200


def test_zero_anchor_output_is_a_zero_value_p2a():
    chain = chain_of(1, anchor=0)
    anchor_out = chain[0]["tx"].outputs[chain[0]["anchor_vout"]]
    assert anchor_out.value == 0
    assert anchor_out.script_pubkey == B.p2a_spk()


def test_each_stage_spends_the_previous_one():
    chain = chain_of(3)
    assert chain[1]["tx"].inputs[0].prev_txid == chain[0]["tx"].txid()
    assert chain[2]["tx"].inputs[0].prev_txid == chain[1]["tx"].txid()
    assert chain[0]["value_in"] == 1_000_000
    assert chain[1]["value_in"] == chain[0]["value_out"]


def test_chain_is_deterministic_from_the_deposit_txid_alone():
    a = chain_of(3)
    b = chain_of(3)
    assert [x["tx"].serialize().hex() for x in a] == [y["tx"].serialize().hex() for y in b]


def test_every_refresh_signature_verifies():
    chain = chain_of(3)
    assert all(st["self_verify"] for st in chain)
    for st in chain:
        assert st["tx"].vsize() == 150


def test_every_cancel_signs_and_verifies():
    chain = chain_of(3)
    cancels = RC.build_stage_cancels(chain)
    assert [c["stage"] for c in cancels] == [1, 2, 3]
    assert all(c["self_verify"] for c in cancels)
    assert all(c["tx"].vsize() == 137 for c in cancels)


def test_cancel_is_anyonecanpay_so_a_tower_can_add_a_fee_input():
    chain = chain_of(1)
    cancel = RC.build_stage_cancels(chain, fee_sats=500)[0]
    # the tower's own fee input changes the tx; with ANYONECANPAY|ALL the cold
    # signature must still verify against the note prevout alone
    fee_prev = B.TxOut(50_000, PHONE_UTXO["spk"])
    tower_tx = B.Tx(version=3, locktime=0,
                    inputs=[B.TxIn(chain[0]["tx"].txid(), 0, b"", V.RBF_SEQUENCE),
                            B.TxIn(PHONE_UTXO["txid"], 0, b"", V.RBF_SEQUENCE)],
                    outputs=[cancel["tx"].outputs[0]])
    tower_tx.inputs[0].witness = cancel["tx"].inputs[0].witness
    prevs = [B.TxOut(chain[0]["value_out"], V.NOTE.spk), fee_prev]
    tower_tx.inputs[1].witness = [V.sign_keypath(tower_tx, 1, prevs, V.KEYS.fees[0])]
    assert B.verify_p2tr(tower_tx, 0, prevs)


def test_note_script_mismatch_is_refused():
    """N6: a chain for another note used to be signed with this note's leaf, so
    the signature could never verify. It is refused instead."""
    other = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(V.KEYS.user), None)[0])
    chain = RC.build_chain(B.sha256(b"dep"), 1_000_000, stages=1, note_spk=other)
    try:
        RC.sign_chain(chain)
    except ValueError:
        pass
    else:
        raise AssertionError("signed a chain for a different note script")
    try:
        RC.build_stage_cancels(chain)
    except ValueError:
        pass
    else:
        raise AssertionError("built cancels for a different note script")


def test_chain_that_falls_below_dust_is_refused():
    try:
        RC.build_chain(B.sha256(b"dep"), 500, stages=2, anchor=RC.LEGACY_ANCHOR)
    except ValueError as exc:
        assert "dust" in str(exc)
    else:
        raise AssertionError("built a chain whose note output falls below dust")


def test_min_spacing_lands_in_every_refresh_input():
    chain = chain_of(3, min_spacing=RC.D_MIN_REFRESH)
    assert all(st["tx"].inputs[0].sequence == RC.D_MIN_REFRESH for st in chain)
    plain = chain_of(3)
    assert all(st["tx"].inputs[0].sequence == 0xFFFFFFFF for st in plain)


def test_min_spacing_still_signs_and_verifies():
    chain = chain_of(2, min_spacing=36)
    assert all(st["self_verify"] for st in chain)


def test_min_spacing_rejects_out_of_range_values():
    for bad in (B.BIP68_DISABLE, -1):
        try:
            RC.build_chain(B.sha256(b"dep"), 1_000_000, stages=1, min_spacing=bad)
        except ValueError:
            continue
        raise AssertionError("accepted min_spacing %r" % (bad,))


def test_refresh_deadline_leaves_the_asked_for_margin():
    """N2: the review's hc+100 is margin 42; margin 0 is the last block the
    thief is still locked out with the refresh mined."""
    d = RC.refresh_deadline(800_000)
    assert d["last_safe_mine_height"] == 800_143
    assert d["push_by_tip"] == 800_141
    assert RC.refresh_deadline(800_000, margin=42)["push_by_tip"] == 800_100
    assert RC.refresh_deadline(800_000, margin=0)["push_by_tip"] == 800_142


def test_refresh_deadline_accounts_for_the_minimum_spacing():
    d = RC.refresh_deadline(800_000, margin=42, min_spacing=36, prev_height=800_000)
    assert d["earliest_mine_height"] == 800_036
    assert d["window_blocks"] == 800_143 - 800_036 + 1
    assert d["feasible"] is True
    # a spacing that only becomes minable after the safe block is not feasible
    late = RC.refresh_deadline(800_000, margin=42, min_spacing=144, prev_height=800_000)
    assert late["feasible"] is False


def test_refresh_deadline_never_asks_to_push_before_the_spacing_allows():
    """A stage under the spacing is not even relayable before prev+spacing-1, so
    the deadline has to report the later of the two tips."""
    d = RC.refresh_deadline(700_000, margin=143, min_spacing=36, prev_height=700_000)
    assert d["push_by_tip"] == 700_000
    assert d["earliest_mine_height"] == 700_036
    assert d["push_by_tip_effective"] == 700_035
    assert d["feasible"] is True


def test_chain_horizon_and_the_hot_leaf_reopen():
    h = RC.chain_horizon(730, start_height=800_000)
    assert h["cover_blocks"] == 52_560
    assert h["chain_end_height"] == 852_560
    assert h["hot_leaf_reopens_height"] == 852_560 + V.D_DELAY
    assert h["cold_resign_window_blocks"] == V.D_DELAY


def test_burn_without_spacing_and_with_spacing():
    """N1: without a spacing a stolen chain burns one stage per block; with a
    spacing equal to the refresh interval it cannot outrun the horizon."""
    fast = RC.burn_blocks(730, 0)
    assert fast["blocks_to_hot_spend"] == 729 + V.D_DELAY
    strong = RC.burn_blocks(730, 72)
    assert strong["blocks_to_hot_spend"] == 729 * 72 + V.D_DELAY
    assert strong["blocks_to_hot_spend"] > RC.chain_horizon(730)["cover_blocks"]
    assert RC.recommended_min_spacing(72) == 72


def test_tower_alarm_fires_on_a_fast_refresh_only():
    assert RC.fast_refresh_alarm(800_072, 800_005) is True
    assert RC.fast_refresh_alarm(800_072, 800_072) is False
    assert RC.fast_refresh_alarm(800_072, 800_090) is False
    assert RC.fast_refresh_alarm(800_072, 800_070, tolerance=2) is False
    # fixed3: R2 cannot be mined before R1 + 36, and the cancel is C2, not C1
    r = RC.tower_response(800_072, 800_036, 2, min_spacing=36)
    assert r["alarm"] is True
    assert r["cancel"] == "C2" and r["lead_blocks"] == 35 and r["confirm_by_height"] == 800_071


def test_the_tower_cancel_spends_the_stage_it_saw_not_the_one_before():
    """C_{k-1} and R_k spend the same outpoint, so C_{k-1} dies when R_k is mined."""
    chain = RC.sign_chain(chain_of(3, min_spacing=36))
    cancels = RC.build_stage_cancels(chain)
    r2 = chain[1]["tx"].inputs[0]
    c1 = cancels[0]["tx"].inputs[0]
    c2 = cancels[1]["tx"].inputs[0]
    assert (r2.prev_txid, r2.prev_vout) == (c1.prev_txid, c1.prev_vout)
    assert (c2.prev_txid, c2.prev_vout) == (chain[1]["tx"].txid(), 0)
    assert all(c["tx"].inputs[0].sequence == V.RBF_SEQUENCE for c in cancels)


def test_default_chain_carries_the_documented_spacing():
    chain = RC.build_chain(B.sha256(b"dep"), 1_000_000, stages=2)
    assert all(st["tx"].inputs[0].sequence == RC.D_MIN_REFRESH for st in chain)


def test_a_spacing_that_reaches_the_delay_is_refused():
    RC.build_chain(B.sha256(b"dep"), 1_000_000, stages=1, min_spacing=V.D_DELAY - 1)
    for bad in (V.D_DELAY, V.D_DELAY + 1, 1000):
        try:
            RC.build_chain(B.sha256(b"dep"), 1_000_000, stages=1, min_spacing=bad)
        except ValueError:
            continue
        raise AssertionError("accepted min_spacing %d >= delay" % bad)


def test_package_fee_and_child_limits():
    chain = chain_of(1)
    child, prevs = RC.build_anchor_child(chain[0], PHONE_UTXO, 303, V.KEYS.fees[0])
    assert child.vsize() <= RC.CHILD_MAX_VSIZE
    assert prevs[0].value == 0                     # the 0-sat anchor
    assert child.outputs[0].value == PHONE_UTXO["value"] - 303
    assert RC.package_fee_needed(chain[0], child, 1.0) == chain[0]["tx"].vsize() + child.vsize()
    # the package is 1 sat/vB at exactly that fee
    vb = chain[0]["tx"].vsize() + child.vsize()
    assert RC.package_fee_needed(chain[0], child, 2.0) == 2 * vb


def test_child_spend_of_a_zero_value_anchor_has_an_empty_witness():
    """A P2A output needs no signature, and policy rejects a non-empty stack."""
    chain = chain_of(1)
    child, _ = RC.build_anchor_child(chain[0], PHONE_UTXO, 303, V.KEYS.fees[0])
    assert child.inputs[0].witness == []


def test_conflicting_tower_cancels_differ_only_in_fee_input_and_signal_rbf():
    chain = chain_of(1)
    cancel = RC.build_stage_cancels(chain, fee_sats=500)[0]
    assert cancel["tx"].inputs[0].sequence == V.RBF_SEQUENCE
    old = RC.build_stage_cancels(chain, sequence=0xFFFFFFFF)[0]
    assert old["tx"].inputs[0].sequence == 0xFFFFFFFF
    assert B.verify_p2tr(old["tx"], 0, old["prevouts"])

    tower_sk = V.KEYS.fees[0]
    tower_spk = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(tower_sk), None)[0])
    dummy = {"txid": B.sha256(b"fee"), "vout": 0, "value": 10_000, "spk": tower_spk}
    vsize = RC.build_tower_cancel(cancel, dummy, tower_sk)[0].vsize()
    assert vsize == 195
    txs = []
    for rate in (10.0, 50.0):
        value = RC.tower_fee_utxo_value(rate, vsize, cancel["fee"])
        assert value == int(rate * vsize) - 500
        utxo = {"txid": B.sha256(b"tower%d" % int(rate)), "vout": 0, "value": value, "spk": tower_spk}
        tx, prevs = RC.build_tower_cancel(cancel, utxo, tower_sk)
        assert tx.inputs[0].witness[0] == cancel["tx"].inputs[0].witness[0]
        assert B.verify_p2tr(tx, 0, prevs) and B.verify_p2tr(tx, 1, prevs)
        assert tx.inputs[0].sequence == tx.inputs[1].sequence == V.RBF_SEQUENCE
        total_fee = (1_000_000 + value) - tx.outputs[0].value
        assert total_fee == cancel["fee"] + value
        assert total_fee / vsize >= rate
        assert tx.vsize() == 195
        txs.append(tx)
    # the two tower versions conflict on the same note outpoint and differ in txid
    assert txs[0].inputs[0].prev_txid == txs[1].inputs[0].prev_txid
    assert txs[0].txid() != txs[1].txid() != cancel["tx"].txid()


def test_tower_availability_rises_with_k():
    assert abs(RC.tower_availability(1, 0.9) - 0.9) < 1e-12
    assert abs(RC.tower_availability(3, 0.9) - 0.999) < 1e-12
    assert RC.tower_availability(5, 0.99) > 0.99999
    assert RC.tower_availability(2, 1.0) == 1.0
    try:
        RC.tower_availability(0, 0.9)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted zero towers")


def test_batched_child_adds_only_the_anchor_input():
    """A payment the phone was making anyway carries R1's anchor for +41 vB,
    instead of a separate 153-vB child. 150 + 41 = 191 vB per refresh."""
    chain = chain_of(1)
    phone_sk = V.KEYS.fees[0]
    phone_spk = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(phone_sk), None)[0])
    merchant = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(V.k("merchant")), None)[0])
    utxo = {"txid": B.sha256(b"pay"), "vout": 0, "value": 200_000, "spk": phone_spk}
    fee, amount = 400, 50_000
    prevs = [B.TxOut(200_000, phone_spk)]
    plain = B.Tx(version=3, locktime=0,
                 inputs=[B.TxIn(utxo["txid"], 0, b"", 0xFFFFFFFF)],
                 outputs=[B.TxOut(amount, merchant), B.TxOut(200_000 - amount - fee, phone_spk)])
    plain.inputs[0].witness = [V.sign_keypath(plain, 0, prevs, phone_sk, hash_type=B.SIGHASH_ALL)]
    combined, cprevs = RC.build_batched_child(chain[0], utxo, merchant, amount, fee, phone_sk)
    assert plain.vsize() == 155 and combined.vsize() == 196
    assert combined.vsize() - plain.vsize() == V.ANCHOR_INPUT_VB == 41
    assert chain[0]["tx"].vsize() + V.ANCHOR_INPUT_VB == 191
    assert combined.inputs[0].witness == []
    assert combined.outputs[0].value == amount and combined.outputs[0].script_pubkey == merchant
    assert combined.outputs[1].value == 200_000 - amount - fee
    assert B.verify_p2tr(combined, 1, cprevs)
    assert combined.vsize() <= RC.CHILD_MAX_VSIZE
    assert RC.package_fee_needed(chain[0], combined, 1.0) == chain[0]["tx"].vsize() + combined.vsize()


def test_long_delay_profiles_build_verifiable_chains():
    for name, delay, refresh in (("weekly", 1008, 504), ("biweekly", 2016, 1008)):
        p = V.vault_profile(name)
        assert (p["delay"], p["refresh_blocks"], p["min_spacing"]) == (delay, refresh, refresh)
        assert p["delay_days"] == delay / 144 and p["refresh_hours"] == refresh / 6
        built = RC.build_chain_for_profile(B.sha256(b"dep"), 1_000_000, name, stages=2)
        note, chain, cancels = built["note"], built["chain"], built["cancels"]
        assert note.delay == delay and note.spk != V.NOTE.spk
        assert all(st["self_verify"] for st in chain)
        assert all(c["self_verify"] for c in cancels)
        assert all(st["tx"].inputs[0].sequence == refresh for st in chain)
        assert all(c["tx"].inputs[0].sequence == V.RBF_SEQUENCE for c in cancels)
        d = RC.refresh_deadline(800_000, delay=delay, margin=1, min_spacing=refresh,
                                prev_height=800_000)
        assert d["feasible"] and d["window_blocks"] == delay - refresh
        assert RC.recommended_min_spacing(refresh, delay=delay) == refresh
        try:
            RC.build_chain(B.sha256(b"dep"), 1_000_000, stages=1, delay=delay, min_spacing=delay)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted spacing == profile delay")
    try:
        RC.recommended_min_spacing(1008)
    except ValueError:
        pass
    else:
        raise AssertionError("a 1008-block refresh fitted inside the 144-block default delay")


def test_profile_maintenance_cost_drops_with_longer_refresh_and_batching():
    std = V.maintenance_cost(72, feerate=100)
    wk = V.maintenance_cost(504, feerate=100)
    bw = V.maintenance_cost(1008, feerate=100)
    assert std["standalone_package"]["vb_per_refresh"] == 303
    assert std["batched_child"]["vb_per_refresh"] == 191
    assert std["saving_vb_per_refresh"] == 112 and std["saving_pct"] == 37.0
    assert std["refreshes_per_year"] == 730.0
    assert wk["refreshes_per_year"] == 104.3 and bw["refreshes_per_year"] == 52.1
    assert wk["standalone_package"]["vb_per_year"] < std["standalone_package"]["vb_per_year"] / 6
    assert bw["batched_child"]["sat_per_year"] < wk["batched_child"]["sat_per_year"]
    assert bw["batched_child"]["sat_per_year"] * 10 < std["standalone_package"]["sat_per_year"]
    assert bw["batched_child"]["sat_per_year"] < 1_000_000      # ~995.9k sat/yr at 100 sat/vB
    assert std["anchor_leak_sat_per_year"] == 0
    legacy = V.maintenance_cost(72, feerate=1, anchor=240)
    assert legacy["anchor_leak_sat_per_year"] == 175_200
    for name in V.VAULT_PROFILES:
        prof = V.vault_profile(name)
        assert prof["stages_for_one_year"] * prof["refresh_blocks"] >= 365 * 144


def test_single_stage_cancels_support_tower_change_and_no_tower_self_rescue():
    chain = chain_of(1, anchor=0)
    cans = RC.build_single_stage_cancels(chain, fee_sats=0)
    c = cans[0]
    assert c["hash_type"] == V.SIGHASH_SINGLE_ANYONECANPAY == 0x83
    assert c["self_verify"] and c["tx"].inputs[0].witness[0][-1] == 0x83
    tower_sk = V.KEYS.fees[0]
    tower_spk = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(tower_sk), None)[0])
    utxo = {"txid": B.sha256(b"stage-tower"), "vout": 0, "value": 10_000, "spk": tower_spk}
    tx, prevs = RC.attach_tower_fee_with_change(c["tx"], utxo, 2_000, tower_spk, tower_sk)
    assert B.verify_p2tr(tx, 0, prevs) and B.verify_p2tr(tx, 1, prevs)
    assert tx.inputs[0].witness[0] == c["tx"].inputs[0].witness[0]
    assert tx.outputs[0].value == 1_000_000 and tx.outputs[1].value == 8_000
    assert 1_000_000 + 10_000 - sum(o.value for o in tx.outputs) == 2_000
    # a 0x83 cancel with an embedded fee is capturable by its holder, so refused
    try:
        RC.build_single_stage_cancels(chain, fee_sats=500)
    except ValueError:
        pass
    else:
        raise AssertionError("a fee-bearing 0x83 stage cancel was accepted")

    backup_sk = V.KEYS.fees[2]
    backup_spk = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(backup_sk), None)[0])
    butxo = {"txid": B.sha256(b"stage-backup"), "vout": 0, "value": 10_000, "spk": backup_spk}
    res = RC.self_rescue_cancel({"tx": chain[0]["tx"], "note_value": chain[0]["value_out"],
                                 "note": V.NOTE}, butxo, 400, backup_sk)
    assert res["cancel_self_verify"] and res["child_self_verify"]
    assert res["cancel"].outputs[0].value == 1_000_000
    assert res["cancel"].outputs[1].script_pubkey == B.p2a_spk()
    assert res["cancel"].outputs[1].value == 0
    assert res["child"].inputs[0].prev_txid == res["cancel"].txid()
    assert res["change"] == 9_600 and res["feerate"] >= 1.0


CASES = [
    test_chain_length_and_value_series,
    test_zero_anchor_keeps_the_note_value,
    test_legacy_240_anchor_leak_is_reproduced,
    test_zero_anchor_output_is_a_zero_value_p2a,
    test_each_stage_spends_the_previous_one,
    test_chain_is_deterministic_from_the_deposit_txid_alone,
    test_every_refresh_signature_verifies,
    test_every_cancel_signs_and_verifies,
    test_cancel_is_anyonecanpay_so_a_tower_can_add_a_fee_input,
    test_note_script_mismatch_is_refused,
    test_chain_that_falls_below_dust_is_refused,
    test_min_spacing_lands_in_every_refresh_input,
    test_min_spacing_still_signs_and_verifies,
    test_min_spacing_rejects_out_of_range_values,
    test_the_tower_cancel_spends_the_stage_it_saw_not_the_one_before,
    test_default_chain_carries_the_documented_spacing,
    test_a_spacing_that_reaches_the_delay_is_refused,
    test_refresh_deadline_leaves_the_asked_for_margin,
    test_refresh_deadline_accounts_for_the_minimum_spacing,
    test_refresh_deadline_never_asks_to_push_before_the_spacing_allows,
    test_chain_horizon_and_the_hot_leaf_reopen,
    test_burn_without_spacing_and_with_spacing,
    test_tower_alarm_fires_on_a_fast_refresh_only,
    test_package_fee_and_child_limits,
    test_child_spend_of_a_zero_value_anchor_has_an_empty_witness,
    test_conflicting_tower_cancels_differ_only_in_fee_input_and_signal_rbf,
    test_tower_availability_rises_with_k,
    test_batched_child_adds_only_the_anchor_input,
    test_long_delay_profiles_build_verifiable_chains,
    test_profile_maintenance_cost_drops_with_longer_refresh_and_batching,
    test_single_stage_cancels_support_tower_change_and_no_tower_self_rescue,
]


def run(verbose: bool = True) -> tuple[int, int]:
    passed = failed = 0
    for case in CASES:
        try:
            case()
        except AssertionError as exc:
            failed += 1
            if verbose:
                print("  FAIL  %-58s %s" % (case.__name__, exc))
        except Exception as exc:                                # noqa: BLE001
            failed += 1
            if verbose:
                print("  ERROR %-58s %r" % (case.__name__, exc))
        else:
            passed += 1
            if verbose:
                print("  ok    %s" % case.__name__)
    return passed, failed


if __name__ == "__main__":
    print("tests/test_refresh.py")
    p, f = run()
    print("%d passed, %d failed" % (p, f))
    sys.exit(1 if f else 0)
