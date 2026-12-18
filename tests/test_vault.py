"""Tests for the vault construction: the float cap, the CSV decision, the
signature chain, and the pinning policy model.

Run directly (`python3 tests/test_vault.py`) or through tests/run_tests.py.
"""
from __future__ import annotations

import contextlib
import io
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import btclib_min as B          # noqa: E402
import vault_proto as V         # noqa: E402


@contextlib.contextmanager
def quiet():
    """The scenario helpers print tables; tests only want the assertions."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        yield buf


def hot_dest():
    return B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(V.k("merchant")), None)[0])


# --------------------------------------------------------------------------- #
def test_deposit_never_issues_more_than_the_cap():
    dep = V.build_deposit()
    vouchers = V.voucher_entries(dep)
    issued = sum(v for _, v in vouchers)
    assert dep["cap"] == dep["note_value"] // 100
    assert issued <= dep["cap"], (issued, dep["cap"])
    assert issued == dep["cap"]              # this build fills it exactly
    for _, value in vouchers:
        assert value <= dep["cap"]


def test_float_policy_blocks_above_the_cap():
    pol = V.FloatPolicy(V.NOTE_VALUE)
    pol.issue(V.NOTE_VALUE // 100)
    for over in (1, 50_000, 1_000_000):
        try:
            pol.issue(over)
        except PermissionError:
            continue
        raise AssertionError("issued %d past the cap" % over)
    assert pol.spend_check(V.NOTE_VALUE // 100) is True
    assert pol.spend_check(V.NOTE_VALUE // 100 + 1) is False
    assert pol.spend_check(10 * V.NOTE_VALUE) is False


def test_csv_boundary_is_exact():
    dep = V.build_deposit()
    note_prev = [B.TxOut(dep["note_value"], V.NOTE.spk)]
    spend = V.spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 1_000, hot_dest())],
                        sequence=V.D_DELAY, version=2)
    sig = V.sign_tapscript_leaf(spend, 0, note_prev, V.KEYS.hot, V.NOTE.leaves[0])
    spend.inputs[0].witness = V.NOTE.witness_hot(sig)

    h = 800_000
    ok, why = V.csv_ok(spend, 0, h, h + V.D_DELAY - 1)
    assert ok is False, why
    ok, why = V.csv_ok(spend, 0, h, h + V.D_DELAY)
    assert ok is True, why
    ok, why = V.csv_ok(spend, 0, h, h + V.D_DELAY + 500)
    assert ok is True, why


def test_cold_path_is_immediate_and_verifies():
    dep = V.build_deposit()
    cancel = V.build_cancel(dep, fee_sats=500)
    assert B.verify_p2tr(cancel, 0, cancel._prevouts)
    assert cancel.vsize() == 137
    # the cold leaf carries no CSV at all, which is why it is the smaller
    # script and the one that can be broadcast immediately
    assert b"\xb2" not in V.NOTE.leaves[1]        # no OP_CSV in the leaf hash
    assert V.leaf_cold_script(V.KEYS.pk(V.KEYS.cold)) == b"\x20" + V.KEYS.pk(V.KEYS.cold) + b"\xac"


def test_cold_signature_survives_an_added_fee_input():
    dep = V.build_deposit()
    plain = V.build_cancel(dep, fee_sats=500)
    cold_sig = plain.inputs[0].witness[0]

    tower_utxo = B.TxOut(
        20_000,
        B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(V.KEYS.fees[0]), None)[0]),
    )
    bumped = V.build_cancel(dep, fee_sats=500, tower_fee_inputs=[(tower_utxo, V.KEYS.fees[0])])
    assert bumped.inputs[0].witness[0] == cold_sig
    assert B.verify_p2tr(bumped, 0, bumped._prevouts)
    assert B.verify_p2tr(bumped, 1, bumped._prevouts)
    assert bumped.vsize() > plain.vsize()


def test_voucher_spend_has_no_delay():
    dep = V.build_deposit()
    vout, value = V.voucher_entries(dep)[0]
    prev = [B.TxOut(value, V.VOUCHER_SPK)]
    tx = V.spend_one(dep["tx"], vout, [B.TxOut(value - 300, hot_dest())],
                     sequence=0xFFFFFFFF, version=3)
    sig = V.sign_tapscript_leaf(tx, 0, prev, V.KEYS.hot, V.VOUCHER_LEAF)
    tx.inputs[0].witness = [sig + b"\x01", V.VOUCHER_SCRIPT, V.VOUCHER_CTRL]
    assert B.verify_p2tr(tx, 0, prev)
    assert tx.vsize() == 129


def test_sweep_moves_the_note_to_a_new_note():
    dep = V.build_deposit()
    note_prev = [B.TxOut(dep["note_value"], V.NOTE.spk)]
    sweep = V.spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 300, V.NOTE.spk)],
                        sequence=0xFFFFFFFF, version=3)
    sig = V.sign_tapscript_leaf(sweep, 0, note_prev, V.KEYS.cold, V.NOTE.leaves[1])
    sweep.inputs[0].witness = V.NOTE.witness_cold(sig)
    assert B.verify_p2tr(sweep, 0, note_prev)
    assert sweep.outputs[0].script_pubkey == V.NOTE.spk
    assert sweep.vsize() == 137


def test_delayed_path_cannot_win_a_fee_race():
    """The measured sizes, and therefore the multiple the cancel would need."""
    dep = V.build_deposit()
    note_prev = [B.TxOut(dep["note_value"], V.NOTE.spk)]
    theft = V.spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 1_000, hot_dest())],
                        sequence=V.D_DELAY, version=2)
    tsig = V.sign_tapscript_leaf(theft, 0, note_prev, V.KEYS.hot, V.NOTE.leaves[0])
    theft.inputs[0].witness = V.NOTE.witness_hot(tsig)
    cancel = V.build_cancel(dep, fee_sats=500)
    f_star = theft.vsize() / cancel.vsize()
    assert theft.vsize() == 138
    assert cancel.vsize() == 137
    assert 0.99 < f_star < 1.01, f_star       # the cold path is the smaller one
    # and once the tower attaches its own input the advantage is gone
    tower_utxo = B.TxOut(
        20_000,
        B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(V.KEYS.fees[0]), None)[0]),
    )
    bumped = V.build_cancel(dep, fee_sats=500, tower_fee_inputs=[(tower_utxo, V.KEYS.fees[0])])
    assert bumped.vsize() / cancel.vsize() > 1.4


def test_the_thief_chooses_his_own_shape():
    """f* is a ratio of sizes, and the thief is not bound to the shape we assumed.

    A 22-byte v0 output instead of a 43-byte P2TR one, or two notes batched into
    one transaction, puts f* back above 1, where no fee bid wins.
    """
    dep = V.build_deposit()
    note_val = dep["note_value"]
    note_prev = [B.TxOut(note_val, V.NOTE.spk)]
    cancel = V.build_cancel(dep, fee_sats=500)

    def theft(output_spk, k):
        prevs = [B.TxOut(note_val, V.NOTE.spk) for _ in range(k)]
        tx = B.Tx(
            version=2,
            locktime=0,
            inputs=[B.TxIn(B.sha256(b"n%d" % i), 0, b"", V.D_DELAY) for i in range(k)],
            outputs=[B.TxOut(note_val * k - 1_000, output_spk)],
        )
        for i in range(k):
            sig = V.sign_tapscript_leaf(tx, i, prevs, V.KEYS.hot, V.NOTE.leaves[0])
            tx.inputs[i].witness = V.NOTE.witness_hot(sig)
        tx._prevouts = prevs
        assert all(B.verify_p2tr(tx, i, prevs) for i in range(k))
        return tx

    small = theft(V.v0_program(b"thief"), 1)
    batched = theft(V.v0_program(b"thief"), 2)
    assert small.vsize() == 126
    assert batched.vsize() == 210
    assert cancel.vsize() / small.vsize() > 1.0        # 1.087
    assert cancel.vsize() / (batched.vsize() / 2) > 1.0  # 1.305


def test_sighash_modes_differ():
    dep = V.build_deposit()
    tx = V.build_cancel(dep, fee_sats=500)
    prevouts = tx._prevouts
    digests = set()
    for ht in (B.SIGHASH_DEFAULT, B.SIGHASH_ALL, B.SIGHASH_NONE, B.SIGHASH_SINGLE,
               0x81, 0x82, 0x83):
        digests.add(B.taproot_sighash(tx, 0, prevouts, ht, ext_flag=0,
                                      leaf_hash=V.NOTE.leaves[1]))
    assert len(digests) >= 6, len(digests)


def test_pinning_before_truc_is_cheap_and_decisive():
    mp = V.Mempool(truc=False)
    assert mp.add("unvault", 160, 800, [], version=2)[0]
    assert mp.add("pin", 1_000, 2_000, ["unvault"], version=2)[0]
    for i in range(24):
        mp.add("pinx%d" % i, 1_000, 1_000, ["unvault"], version=2)
    ok, why = mp.add("cancel", 137, 6_850, ["unvault"], version=2)
    assert ok is False, why
    assert "descendant" in why, why


def test_truc_turns_pinning_into_a_fee_auction():
    mp = V.Mempool(truc=True)
    # a pin that outbids the cancel blocks it
    assert mp.add_package([("unvault", 160, 0, [], 3),
                           ("pin", 1_000, 10_000, ["unvault"], 3)])
    ok, why = mp.add("cancel", 137, 6_850, ["unvault"], version=3)
    assert ok is False, why
    # a cancel that outbids the pin replaces it
    mp2 = V.Mempool(truc=True)
    assert mp2.add_package([("unvault", 160, 0, [], 3),
                            ("pin", 1_000, 2_000, ["unvault"], 3)])
    ok, why = mp2.add("cancel", 137, 2_001, ["unvault"], version=3)
    assert ok is True, why
    assert "sibling evicted" in why, why


def test_v3_child_requires_a_v3_parent():
    mp = V.Mempool(truc=True)
    assert mp.add("parent", 160, 800, [], version=2)[0]
    ok, why = mp.add("child", 137, 6_850, ["parent"], version=3)
    assert ok is False, why
    assert "non-v3 parent" in why, why


def test_full_chain_reports_six_verified_transactions():
    with quiet():
        dep, sizes = V.scenario_full_chain()
    assert len(sizes) == 6, len(sizes)
    assert all(s["verified"] for s in sizes), sizes
    by_name = {s["tx"]: s["vsize"] for s in sizes}
    assert by_name["cancel (cold leaf, 1in/1out)"] == 137
    assert by_name["hot delayed spend (CSV satisfied)"] == 138


def test_cancel_defaults_to_bip125_signalling_sequence():
    """A pre-signed cancel opts into BIP-125 (nSequence 0xFFFFFFFD) so a second
    tower can replace a low-fee cancel by attaching its own fee UTXO; the
    tower's input carries the same sequence so it can be replaced again."""
    dep = V.build_deposit()
    c = V.build_cancel(dep, fee_sats=500)
    assert c.inputs[0].sequence == V.RBF_SEQUENCE == 0xFFFFFFFD
    assert B.verify_p2tr(c, 0, c._prevouts)
    utxo = B.TxOut(20_000, B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(V.KEYS.fees[0]), None)[0]))
    bumped = V.build_cancel(dep, fee_sats=500, tower_fee_inputs=[(utxo, V.KEYS.fees[0])])
    assert bumped.inputs[0].sequence == V.RBF_SEQUENCE
    assert bumped.inputs[1].sequence == V.RBF_SEQUENCE
    assert B.verify_p2tr(bumped, 0, bumped._prevouts)
    assert B.verify_p2tr(bumped, 1, bumped._prevouts)
    old = V.build_cancel(dep, fee_sats=500, sequence=0xFFFFFFFF)
    assert old.inputs[0].sequence == 0xFFFFFFFF and B.verify_p2tr(old, 0, old._prevouts)


def test_2of2_hot_leaf_the_thief_pays_for_two_keys():
    """The optional 2-of-2 hot leaf (phone key + 2FA/secure element key) makes
    the thief's delay-path spend 163 vB instead of 138, so f* drops from
    0.993 to 0.840 - and to 0.907 even with a 22-byte v0 output (1.087 with
    a single hot key)."""
    note2 = V.VaultNote(hot_keys=[V.KEYS.pk(V.KEYS.hot), V.KEYS.pk(V.KEYS.hot2)])
    dep = V.build_deposit(note=note2)
    assert note2.hot_kind == "2-of-2"
    assert note2.spk != V.NOTE.spk
    assert note2.leaves[1] == V.NOTE.leaves[1]          # the cold leaf is unchanged
    prevs = [B.TxOut(dep["note_value"], note2.spk)]
    dest = B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(V.k("merchant")), None)[0])

    steal = V.spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 2_000, dest)],
                        sequence=V.D_DELAY, version=2)
    V.sign_hot_spend(steal, 0, prevs, note2, [V.KEYS.hot, V.KEYS.hot2])
    assert B.verify_p2tr(steal, 0, prevs)
    assert steal.vsize() == 163

    cancel = V.build_cancel(dep, fee_sats=500)
    assert B.verify_p2tr(cancel, 0, cancel._prevouts)
    assert cancel.vsize() == 137
    assert abs(cancel.vsize() / steal.vsize() - 0.840) < 0.002
    assert cancel.vsize() / steal.vsize() < cancel.vsize() / 138      # better than 1-of-1

    # one key alone is not enough; a wrong second key fails as well
    for witness_of in (lambda tx: [V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.hot, note2.leaves[0]) + b"\x01",
                                   note2.s_hot, note2.ctrl_hot],
                       lambda tx: note2.witness_hot_2of2(
                           V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.hot, note2.leaves[0]),
                           V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.fees[1], note2.leaves[0]))):
        bad = V.spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 2_000, dest)],
                          sequence=V.D_DELAY, version=2)
        bad.inputs[0].witness = witness_of(bad)
        try:
            B.verify_p2tr(bad, 0, prevs)
        except (B.ScriptError, ValueError):
            pass
        else:
            raise AssertionError("a 2-of-2 spend passed with one good key")

    # BIP-68 still gates every hot spend
    assert V.csv_ok(steal, 0, 800_000, 800_000 + V.D_DELAY - 1)[0] is False
    assert V.csv_ok(steal, 0, 800_000, 800_000 + V.D_DELAY)[0] is True

    # the thief's 22-byte output shape is 151 vB, still below 1
    steal_v0 = V.spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 2_000, V.v0_program(b"x"))],
                           sequence=V.D_DELAY, version=2)
    V.sign_hot_spend(steal_v0, 0, prevs, note2, [V.KEYS.hot, V.KEYS.hot2])
    assert B.verify_p2tr(steal_v0, 0, prevs)
    assert steal_v0.vsize() == 151
    assert cancel.vsize() / steal_v0.vsize() < 0.92


def test_single_cancel_83_lets_a_tower_add_its_utxo_and_keep_the_change():
    """SIGHASH_SINGLE|ANYONECANPAY (0x83) commits the cold signature to output 0
    and input 0 only: a tower appends its UTXO as input 1 and puts the unspent
    remainder in output 1 as change instead of burning the whole UTXO."""
    dep = V.build_deposit()
    base = V.build_single_cancel(dep, base_fee_sats=0)
    assert base.inputs[0].witness[0][-1] == V.SIGHASH_SINGLE_ANYONECANPAY == 0x83
    assert B.verify_p2tr(base, 0, base._prevouts)
    assert base.vsize() == 137
    assert base.inputs[0].sequence == V.RBF_SEQUENCE
    assert base.outputs[0].value == dep["note_value"]

    tower_sk = V.KEYS.fees[0]
    tower_spk = B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(tower_sk), None)[0])
    utxo = {"txid": B.sha256(b"tower-utxo"), "vout": 0, "value": 10_000, "spk": tower_spk}
    tx, prevs = V.attach_tower_fee_with_change(base, utxo, 2_000, tower_spk, tower_sk)
    assert B.verify_p2tr(tx, 0, prevs) and B.verify_p2tr(tx, 1, prevs)
    assert tx.inputs[0].witness[0] == base.inputs[0].witness[0]   # same cold signature
    assert tx.outputs[0].value == dep["note_value"] and tx.outputs[0].script_pubkey == base.outputs[0].script_pubkey
    assert tx.outputs[1].value == 8_000 and tx.outputs[1].script_pubkey == tower_spk
    assert dep["note_value"] + 10_000 - sum(o.value for o in tx.outputs) == 2_000
    assert tx.inputs[0].sequence == tx.inputs[1].sequence == V.RBF_SEQUENCE
    assert tx.vsize() > base.vsize()

    # SINGLE commits to output 0: changing it breaks the cold signature
    bad = B.Tx(version=tx.version, locktime=tx.locktime,
               inputs=[i.clone() for i in tx.inputs],
               outputs=[B.TxOut(tx.outputs[0].value - 1, tx.outputs[0].script_pubkey),
                        B.TxOut(tx.outputs[1].value + 1, tx.outputs[1].script_pubkey)])
    bad.inputs[0].witness = list(tx.inputs[0].witness)
    bad.inputs[1].witness = list(tx.inputs[1].witness)
    try:
        B.verify_p2tr(bad, 0, prevs)
    except (B.ScriptError, ValueError):
        pass
    else:
        raise AssertionError("a changed output 0 still verified under SIGHASH_SINGLE")

    # output 1 is free: rewriting the change leaves the cold signature valid
    changed = B.Tx(version=tx.version, locktime=tx.locktime,
                   inputs=[i.clone() for i in tx.inputs],
                   outputs=[B.TxOut(tx.outputs[0].value, tx.outputs[0].script_pubkey),
                            B.TxOut(tx.outputs[1].value - 500, tx.outputs[1].script_pubkey)])
    changed.inputs[0].witness = list(tx.inputs[0].witness)
    changed.inputs[1].witness = list(tx.inputs[1].witness)
    assert B.verify_p2tr(changed, 0, prevs)

    # dust change is refused, and so is an ANYONECANPAY|ALL cancel (0x81)
    try:
        V.attach_tower_fee_with_change(base, utxo, 9_700, tower_spk, tower_sk)
    except ValueError:
        pass
    else:
        raise AssertionError("dust tower change was accepted")
    all_cancel = V.build_cancel(dep, fee_sats=500)
    try:
        V.attach_tower_fee_with_change(all_cancel, utxo, 2_000, tower_spk, tower_sk)
    except ValueError:
        pass
    else:
        raise AssertionError("a 0x81 cancel was treated as a single cancel")


def test_tower_change_cancels_are_bip125_replacements_of_each_other():
    dep = V.build_deposit()
    base = V.build_single_cancel(dep, base_fee_sats=0)
    txs = []
    for i, fee in enumerate((2_000, 9_000)):
        sk = V.KEYS.fees[i]
        spk = B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(sk), None)[0])
        utxo = {"txid": B.sha256(b"rep-tower-%d" % i), "vout": 0, "value": 10_000, "spk": spk}
        tx, prevs = V.attach_tower_fee_with_change(base, utxo, fee, spk, sk)
        assert B.verify_p2tr(tx, 0, prevs) and B.verify_p2tr(tx, 1, prevs)
        txs.append(tx)
    a, b = txs
    assert a.inputs[0].prev_txid == b.inputs[0].prev_txid and a.txid() != b.txid()
    fee_a = dep["note_value"] + 10_000 - sum(o.value for o in a.outputs)
    fee_b = dep["note_value"] + 10_000 - sum(o.value for o in b.outputs)
    assert (fee_a, fee_b) == (2_000, 9_000)
    assert b.vsize() == a.vsize()
    # BIP-125: higher absolute fee, no new unconfirmed inputs, every input signals
    assert fee_b > fee_a and fee_b - fee_a > b.vsize() - 1
    assert all(i.sequence <= 0xFFFFFFFD for i in a.inputs + b.inputs)
    assert a.inputs[0].witness[0] == b.inputs[0].witness[0] == base.inputs[0].witness[0]


def test_tiered_cancels_are_a_pre_signed_fee_ladder():
    dep = V.build_deposit()
    tiers = V.build_tiered_cancels(dep, fee_rates=[1, 5, 20, 100])
    assert len(tiers) == 4
    for t in tiers:
        tx = t["tx"]
        assert t["self_verify"] and B.verify_p2tr(tx, 0, tx._prevouts)
        # fee-embedding rungs are ALL|ANYONECANPAY (0x81), not SINGLE|ACP (0x83):
        # a 0x83 rung lets whoever holds it add an input + change output and keep the fee
        assert tx.inputs[0].witness[0][-1] == B.SIGHASH_ALL | B.SIGHASH_ANYONECANPAY
        assert tx.inputs[0].sequence == V.RBF_SEQUENCE
        assert len(tx.inputs) == 1 and len(tx.outputs) == 1
        assert t["fee_sats"] >= t["fee_rate"] * t["vsize"]
        assert t["fee_sats"] == tx._prevouts[0].value - tx.outputs[0].value
        # Core 32.1: the rung must also beat a 138-vB thief at the same nominal
        # rate, which costs +14 sat on top of the thief's fee (incrementalrelayfee
        # 0.1 sat/vB * 137 vB). Every rung carries that buffer.
        assert t["fee_sats"] == V.ladder_rung_fee(t["fee_rate"])
        assert t["replaces_same_rate_thief"] is True
        assert t["weight"] == 546 and t["vsize"] == 137
    fees = [t["fee_sats"] for t in tiers]
    assert fees == [152, 704, 2774, 13814]
    assert fees == sorted(fees) and len(set(fees)) == 4
    assert len({(t["tx"].inputs[0].prev_txid, t["tx"].inputs[0].prev_vout) for t in tiers}) == 1
    for a, b in zip(tiers, tiers[1:]):
        assert b["fee_sats"] > a["fee_sats"] and b["vsize"] == a["vsize"]
    # without the buffer, a rung at the same nominal rate would lose to the thief
    for t in tiers:
        old_style = int(math.ceil(t["fee_rate"] * 137))
        assert old_style < t["min_replace_same_rate_thief"]
        assert t["fee_sats"] == t["min_replace_same_rate_thief"]


def test_ladder_brackets_and_min_replacement_fee_rule():
    """Measured on Core 32.1: min replacement = max(WU-diagram bound, old fee +
    ceil(0.1 sat/vB * new vsize)). For 137-vB rungs the +14-sat bump dominates
    against a 138-vB thief, so each bracket rung is thief_fee + 14 sat."""
    rates = (1, 5, 15, 50, 150, 500)
    dep = V.build_deposit(note_value=1_000_000)
    tiers = V.build_tiered_cancels(dep, fee_rates=rates)
    assert [t["fee_sats"] for t in tiers] == [152, 704, 2084, 6914, 20714, 69014]
    for r, t in zip(rates, tiers):
        thief_fee = int(math.ceil(r * 138))
        assert t["thief_same_rate_fee_sats"] == thief_fee
        assert t["min_replace_same_rate_thief"] == thief_fee + 14
        assert t["fee_sats"] == t["min_replace_same_rate_thief"]
        # the WU diagram alone would need only ceil(thief * 546/551) <= thief_fee
        assert math.ceil(thief_fee * 546 / 551) <= thief_fee
        assert t["replaces_same_rate_thief"] is True
    # the review's 20 sat/vB case (2,760 sat thief) and the f* correction
    assert V.min_replacement_fee(2760, 551, 546, 137) == 2774
    assert V.min_replacement_fee(2760, 551, 949, 238) == 4754
    assert V.min_replacement_fee(2760, 551, 1208, 303) == 6051
    assert abs(4754 / 2760 - 1.7225) < 0.001 and abs(6051 / 2760 - 2.1924) < 0.001
    # ceiling: a thief just above the top bracket (500.01 sat/vB) outruns the ladder
    above = int(math.ceil(500.01 * 138))
    assert V.min_replacement_fee(above, 551, 546, 137) > tiers[-1]["fee_sats"]


def test_ladder_dust_boundary_and_unrelayable_rung():
    """Core 32.1: a 330-sat P2TR output relays, 329 is dust; the builder refuses
    a fee-paying cancel/tier whose cold return would be dust."""
    small = V.build_deposit(note_value=1330)
    ok = V.build_single_cancel(small, base_fee_sats=1000)
    assert ok.outputs[0].value == 330 and B.verify_p2tr(ok, 0, ok._prevouts)
    try:
        V.build_single_cancel(small, base_fee_sats=1001)
    except ValueError as exc:
        assert "dust" in str(exc)
    else:
        raise AssertionError("a 329-sat cold output was built")
    try:
        V.build_tiered_cancels(small, fee_rates=[9])   # 9*138+14 = 1256 -> 74 sat left
    except ValueError as exc:
        assert "dust" in str(exc)
    else:
        raise AssertionError("a dust-output ladder rung was built")
    # a zero-fee cancel of a tiny note is not refused by the dust guard
    tiny = V.build_deposit(note_value=300)
    assert V.build_single_cancel(tiny, base_fee_sats=0).outputs[0].value == 300


def test_min_increment_between_rungs_and_tower_change_cost():
    """Boundary: same-shape rung bump is +14 sat (not +1, not +137); the 0x83
    tower-change cancel is 238 vB (949 WU) and its change boundary is 330 sat."""
    assert V.min_replacement_fee(152, 546, 546, 137) == 166       # +14, measured on Core
    assert V.min_replacement_fee(959, 546, 546, 137) == 973      # probe: 973 accepted, 972 not
    dep = V.build_deposit(note_value=1_000_000)
    base = V.build_single_cancel(dep, base_fee_sats=0)
    tower_sk = V.KEYS.fees[0]
    tower_spk = B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(tower_sk), None)[0])
    utxo = {"txid": B.sha256(b"tower-boundary"), "vout": 0, "value": 10_000, "spk": tower_spk}
    tx, prevs = V.attach_tower_fee_with_change(base, utxo, 9_670, tower_spk, tower_sk)
    assert tx.outputs[1].value == 330 and tx.vsize() == 238 and tx.weight() == 949
    assert B.verify_p2tr(tx, 0, prevs) and B.verify_p2tr(tx, 1, prevs)
    try:
        V.attach_tower_fee_with_change(base, utxo, 9_671, tower_spk, tower_sk)
    except ValueError as exc:
        assert "dust" in str(exc)
    else:
        raise AssertionError("a 329-sat tower change was accepted")
    # cost comparison at a 20 sat/vB thief (2,760 sat): rung 2774 < tower 4754 < package 6051
    assert V.min_replacement_fee(2760, 551, 546, 137) == 2774
    assert V.min_replacement_fee(2760, 551, 949, 238) == 4754
    assert V.min_replacement_fee(2760, 551, 1208, 303) == 6051
    assert 4754 - 2774 == 1980
    # the 0x81 rung with a tower fee input appended is 195 vB / 777 WU (no change)
    top = V.build_tiered_cancels(dep, fee_rates=[100])[0]
    extra_in = B.TxIn(B.sha256(b"tower-fee-in"), 0, sequence=V.RBF_SEQUENCE)
    prev_extra = B.TxOut(10_000, tower_spk)
    armed = B.Tx(version=3, locktime=0,
                 inputs=[i.clone() for i in top["tx"].inputs] + [extra_in],
                 outputs=[top["tx"].outputs[0]])
    ap = list(top["tx"]._prevouts) + [prev_extra]
    armed.inputs[0].witness = list(top["tx"].inputs[0].witness)
    armed.inputs[1].witness = [V.sign_keypath(armed, 1, ap, tower_sk, hash_type=B.SIGHASH_ALL)]
    assert armed.vsize() == 195 and armed.weight() == 777
    assert B.verify_p2tr(armed, 0, ap) and B.verify_p2tr(armed, 1, ap)


def test_ladder_insurance_scenario_rows():
    with quiet():
        out = V.scenario_ladder_insurance()
    rows = out["rows"]
    assert [r["fee_rate"] for r in rows] == [1, 5, 15, 50, 150, 500]
    assert [r["rung_fee_sats"] for r in rows] == [152, 704, 2084, 6914, 20714, 69014]
    assert [r["pre_maturity_sweep_fee_sats"] for r in rows] == [137, 685, 2055, 6850, 20550, 68500]
    assert [r["insurance_overhead_sats"] for r in rows] == [15, 19, 29, 64, 164, 514]
    assert all(r["replaces_same_rate_thief"] for r in rows)
    assert rows[-1]["overpay_factor_for_thief_just_above_this_bracket"] is None
    assert out["at_20_sat_vb"] == {"thief_fee_sats": 2760, "tower_min_fee_sats": 4754,
                                   "tower_f_star": 1.7225, "package_min_fee_sats": 6051,
                                   "package_f_star": 2.1924}


def test_self_rescue_cancel_is_a_no_tower_cpfp_package():
    dep = V.build_deposit()
    backup_sk = V.KEYS.fees[2]
    backup_spk = B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(backup_sk), None)[0])
    utxo = {"txid": B.sha256(b"backup-utxo"), "vout": 0, "value": 10_000, "spk": backup_spk}
    res = V.self_rescue_cancel(dep, utxo, 400, backup_sk)
    cancel, child = res["cancel"], res["child"]
    assert cancel.version == 3 and len(cancel.inputs) == 1 and len(cancel.outputs) == 2
    assert cancel.outputs[0].value == dep["note_value"]
    assert cancel.outputs[1].value == 0 and cancel.outputs[1].script_pubkey == B.p2a_spk()
    assert cancel.inputs[0].witness[0][-1] == V.SIGHASH_SINGLE_ANYONECANPAY
    assert res["cancel_self_verify"] and res["child_self_verify"]
    assert child.version == 3 and len(child.inputs) == 2
    assert child.inputs[0].prev_txid == cancel.txid() and child.inputs[0].prev_vout == 1
    assert child.inputs[0].witness == []
    assert child.outputs[0].value == 9_600 and child.outputs[0].script_pubkey == backup_spk
    assert res["fee_sats"] == 400 and res["change"] == 9_600
    assert res["package_vsize"] == cancel.vsize() + child.vsize()
    assert res["feerate"] >= 1.0 and child.vsize() <= 1_000
    try:
        V.build_single_cancel(dep, base_fee_sats=500, anchor=True)
    except ValueError:
        pass
    else:
        raise AssertionError("a paying cancel carried a 0-sat ephemeral-dust anchor")


def test_kofk_hot_leaf_and_keypath_cancel_drop_f_star():
    """3-of-3 hot leaf: the thief pays for three keys (188 vB) and the cold
    key path makes the cancel 111 vB, so f* = 111/188 = 0.590 (from 0.993)."""
    pks = [V.KEYS.pk(V.KEYS.hot), V.KEYS.pk(V.KEYS.hot2), V.KEYS.pk(V.KEYS.hot3)]
    note3 = V.VaultNote(hot_keys=pks, keypath_key=V.KEYS.pk(V.KEYS.cold))
    assert note3.hot_kind == "3-of-3"
    assert V.leaf_hot_script_kofk(pks[:2], V.D_DELAY) == V.leaf_hot_script_2of2(
        pks[0], pks[1], V.D_DELAY)
    assert note3.s_hot == V.leaf_hot_script_kofk(pks, V.D_DELAY)
    assert len(note3.s_hot) == 107 and note3.s_hot[-1] == B.OP_CHECKSIG
    dep = V.build_deposit(note=note3)
    prevs = [B.TxOut(dep["note_value"], note3.spk)]
    dest = hot_dest()

    steal = V.spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 2_000, dest)],
                        sequence=V.D_DELAY, version=2)
    V.sign_hot_spend(steal, 0, prevs, note3, [V.KEYS.hot, V.KEYS.hot2, V.KEYS.hot3])
    assert B.verify_p2tr(steal, 0, prevs)
    assert steal.vsize() == 188

    # two signatures are not enough, and a wrong third key fails as well
    for label, keys in (("missing", [V.KEYS.hot, V.KEYS.hot2]),
                        ("wrong", [V.KEYS.hot, V.KEYS.hot2, V.KEYS.fees[2]])):
        tx = V.spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 2_000, dest)],
                         sequence=V.D_DELAY, version=2)
        sigs = [V.sign_tapscript_leaf(tx, 0, prevs, sk, note3.leaves[0]) for sk in keys]
        if len(sigs) == 3:
            tx.inputs[0].witness = note3.witness_hot_kofk(sigs)
        else:
            tx.inputs[0].witness = [s + b"\x01" for s in reversed(sigs)] + [note3.s_hot, note3.ctrl_hot]
        try:
            B.verify_p2tr(tx, 0, prevs)
        except (B.ScriptError, ValueError):
            pass
        else:
            raise AssertionError("a 3-of-3 spend passed (%s)" % label)

    # the default NUMS note has no key path to spend
    try:
        V.build_keypath_cancel(V.build_deposit(), fee_sats=500)
    except ValueError:
        pass
    else:
        raise AssertionError("a NUMS note was cancelled through the key path")

    kp = V.build_keypath_cancel(dep, fee_sats=500, note=note3)
    assert kp.vsize() == 111
    assert B.verify_p2tr(kp, 0, kp._prevouts)
    assert len(kp.inputs[0].witness) == 1 and len(kp.inputs[0].witness[0]) == 64
    assert kp.inputs[0].sequence == V.RBF_SEQUENCE
    f_kp = kp.vsize() / steal.vsize()
    assert abs(f_kp - 0.590) < 0.005
    leaf_cancel = V.build_cancel(dep, fee_sats=500, note=note3)
    assert leaf_cancel.vsize() == 137 and B.verify_p2tr(leaf_cancel, 0, leaf_cancel._prevouts)
    assert kp.vsize() / steal.vsize() < leaf_cancel.vsize() / steal.vsize()


# --------------------------------------------------------------------------- #

def test_fee_embedding_rung_cannot_be_captured_by_its_holder():
    """A 0x83 rung with an embedded fee is a bearer coupon (measured on Core 32.1); 0x81 is not."""
    dep = V.build_deposit()
    holder_sk = V.KEYS.fees[0]
    holder_spk = B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(holder_sk), None)[0])
    for ht, capturable in ((V.SIGHASH_SINGLE_ANYONECANPAY, True),
                           (B.SIGHASH_ALL | B.SIGHASH_ANYONECANPAY, False)):
        rung = V.build_tiered_cancels(dep, fee_rates=[100], hash_type=ht)[0]
        tx = rung["tx"]
        extra = B.TxIn(B.sha256(b"holder-utxo"), 0, sequence=V.RBF_SEQUENCE)
        prev_extra = B.TxOut(10_000, holder_spk)
        cap = B.Tx(version=tx.version, locktime=tx.locktime,
                   inputs=[i.clone() for i in tx.inputs] + [extra],
                   outputs=[tx.outputs[0],
                            B.TxOut(10_000 + rung["fee_sats"] - 30, holder_spk)])
        prevs = list(tx._prevouts) + [prev_extra]
        try:
            ok = B.verify_p2tr(cap, 0, prevs)
        except (B.ScriptError, ValueError):
            ok = False
        assert ok is capturable


CASES = [
    test_deposit_never_issues_more_than_the_cap,
    test_float_policy_blocks_above_the_cap,
    test_csv_boundary_is_exact,
    test_cold_path_is_immediate_and_verifies,
    test_cold_signature_survives_an_added_fee_input,
    test_voucher_spend_has_no_delay,
    test_sweep_moves_the_note_to_a_new_note,
    test_delayed_path_cannot_win_a_fee_race,
    test_the_thief_chooses_his_own_shape,
    test_sighash_modes_differ,
    test_pinning_before_truc_is_cheap_and_decisive,
    test_truc_turns_pinning_into_a_fee_auction,
    test_v3_child_requires_a_v3_parent,
    test_full_chain_reports_six_verified_transactions,
    test_cancel_defaults_to_bip125_signalling_sequence,
    test_2of2_hot_leaf_the_thief_pays_for_two_keys,
    test_single_cancel_83_lets_a_tower_add_its_utxo_and_keep_the_change,
    test_tower_change_cancels_are_bip125_replacements_of_each_other,
    test_tiered_cancels_are_a_pre_signed_fee_ladder,
    test_self_rescue_cancel_is_a_no_tower_cpfp_package,
    test_kofk_hot_leaf_and_keypath_cancel_drop_f_star,
    test_fee_embedding_rung_cannot_be_captured_by_its_holder,
    test_ladder_brackets_and_min_replacement_fee_rule,
    test_ladder_dust_boundary_and_unrelayable_rung,
    test_min_increment_between_rungs_and_tower_change_cost,
    test_ladder_insurance_scenario_rows,
]


def run(verbose: bool = True) -> tuple[int, int]:
    passed = failed = 0
    for case in CASES:
        try:
            case()
        except AssertionError as exc:
            failed += 1
            if verbose:
                print("  FAIL  %-52s %s" % (case.__name__, exc))
        except Exception as exc:                                # noqa: BLE001
            failed += 1
            if verbose:
                print("  ERROR %-52s %r" % (case.__name__, exc))
        else:
            passed += 1
            if verbose:
                print("  ok    %s" % case.__name__)
    return passed, failed


if __name__ == "__main__":
    print("tests/test_vault.py")
    p, f = run()
    print("%d passed, %d failed" % (p, f))
    sys.exit(1 if f else 0)

