"""
refresh_chain.py - the pre-signed refresh chain (the fix for review C2), with
the three changes review v2 asked for: a 0-sat P2A anchor (N3), a refresh
deadline that leaves blocks to spare (N2), and a consensus-enforced minimum
refresh spacing plus the tower's fast-refresh rule (N1, N4).

The problem it solves
---------------------
In the base design a refresh spends the note through the cold leaf, so the
cold key has to sign again every refresh interval. With a 1-day delay and a
12-hour refresh that means the "cold" key signs twice a day: it is an online
key with extra steps.

The idea
--------
The note's scriptPubKey never changes across a refresh. A refresh is therefore
a spend of the note output back to *itself*, and a chain of them

    R1: note(V0)  -> note(V1) + P2A(0)
    R2: R1        -> note(V2) + P2A(0)
    R3: R2        -> note(V3) + P2A(0)

is fully determined the moment the deposit output exists: same script, known
value series, known anchor. A Bitcoin txid is the hash of the tx, so the txid
of R1 does not depend on whether R1 has been broadcast, and the txid of R2 does
not depend on R1 being confirmed. The cold key can sign the whole chain once,
at deposit. It is not offline for good: it is needed again to sign the next
chain before this one runs out (see chain_horizon) and to cancel.

How a refresh is pushed without the cold key
--------------------------------------------
Every R_i carries one P2A anchor (BIP-433). The phone keeps a small key-path
UTXO of its own; to refresh it builds a child that spends the anchor plus that
UTXO, pays the fee, and returns the change to itself:

    child: P2A(0) + phone_utxo -> phone_change        (v3, <= 1000 vB)

[R_i, child] is submitted as a 1-parent-1-child package. R_i itself is 0-fee,
which is allowed for a v3 parent only inside the package, and the package
feerate is the child's fee over both vsizes.

The anchor is 0 sat, not 240 (review N3). A 240-sat anchor is not burned - the
child takes it back - but it does move 240 sats per refresh out of the cold
note and into the hot wallet: 175,200 sat a year at a 12-hour refresh, 17.5% of
a 1,000,000-sat note. Core 29+ tests a 0-value output against the dust rule and
allows it as *ephemeral dust* when the transaction pays no fee and the output
is spent by a child in the same package. A refresh is exactly that shape, and
it was measured on Core 32.1 regtest: `submitpackage` answers `success` with a
0-fee parent whose P2A output is 0 sat, and the package mines
(`regtest_e2e_y9.py`, Y9a). So the note value no longer leaks and the note's
amount stays fixed across the whole chain.

What the cold key signs
-----------------------
Per stage, two things, both at deposit time:
    R_i  the refresh (cold leaf, SIGHASH_ALL)
    C_i  the cancel of that stage's output (cold leaf, ANYONECANPAY|ALL, so a
         tower can attach a fee input later)
so every stage of the chain is cancellable with no further cold signature.

Minimum refresh spacing (review N1, the interesting one)
-------------------------------------------------------
A chain of n stages is n chances: whoever holds the hot key *and* the signed
chain - a thief with the phone, or a tower the chain was entrusted to - can
broadcast R1, R2, ... one per block, exhaust the chain in n blocks, and then
only has to wait out the delay once. Three stages means the hot leaf is open
in 147 blocks.

The fix does not need a script change, and it must not have one: the note
script is one scriptPubKey for every stage, so an `older()` in it would delay
the cancel too, which is exactly the fatal C1 problem the delay itself has. It
also does not need OP_CSV in the cold leaf: BIP-68 relative lock-time is a
consensus rule on the *input's* nSequence for every version-2+ transaction,
whether or not the script asks for it. So each R_i is built with

    nSequence = min_spacing          (blocks, BIP-68)

and because R_i spends R_{i-1}'s output, R_i cannot be mined until R_{i-1} is
min_spacing deep. A thief holding the chain can then burn at most one stage per
min_spacing blocks. Measured on Core 32.1 regtest (`regtest_e2e_y9.py`, Y9d:
rejected as `non-BIP68-final` at R1+33 and R1+34, accepted at R1+35 = tip+1
satisfying 36).

Choice of min_spacing. The hottest setting is min_spacing = the refresh
interval: the chain then burns no faster than the owner would have refreshed it
anyway, so a thief cannot run the chain out before its horizon at all. The
honest phone still has room, because it only has to land the refresh somewhere
in [prev_height + min_spacing, prev_height + delay - 1]: with a 72-block
refresh interval and a 144-block delay that is a 72-block window. The default
here is the milder D_MIN_REFRESH = 36 blocks (six hours), which halves the burn
rate for any chain; `recommended_min_spacing()` returns the strong setting.

One side effect: nSequence < 0xFFFFFFFE also makes R_i BIP-125 replaceable.
That is harmless (a replacement still needs the cold leaf or the delay to have
passed) and useful: a refresh that has to be re-priced can be replaced rather
than left to rot. The child is a v3 transaction and is replaceable regardless
of what its nSequence says - measured (Y9b): a second child of the same anchor
with a higher fee replaces the first even though neither signals.

Tower rule (review N1 and N4)
-----------------------------
The consensus spacing bounds the damage; detection ends it. The tower keeps the
schedule, not the money: it knows when the next refresh is *expected* (previous
confirmation + refresh interval). If the next stage is broadcast earlier than
that, a stolen phone is the only explanation, and the tower immediately
broadcasts the pre-signed cancel C_i for the current stage - the cold leaf,
ANYONECANPAY|ALL, attachable fee input, no new signature.

Which cancel (fixed3): when stage k is seen, C_{k-1} is the wrong answer. C_{k-1}
and R_k spend the same outpoint (R_{k-1}:0), so once R_k is mined C_{k-1} is
invalid, and while R_k sits in the mempool C_{k-1} is a one-block fee race
against a package whose child the thief prices. The cancel that works is C_k,
which spends R_k:0. It is valid from the block after R_k, and R_{k+1} cannot be
mined before R_k is min_spacing deep, so the tower has min_spacing - 1 clean
blocks to land C_k (zero with no spacing).

False alarms: the rule cannot tell an owner who refreshes early from a thief.
An owner whose phone pushes a stage anywhere in [prev + min_spacing,
prev + interval) trips it and gets the vault cancelled. The client must
therefore never push before prev + interval - 1 (refresh_deadline does not
on its default margins). With min_spacing = interval an early stage is
impossible and the alarm can never fire: the spacing then does the job alone.
`fast_refresh_alarm()` is that rule in one function; the offline scenario S9
runs it.

The cost of entrusting the chain to a tower (N4, stated, not solved): a party
holding the signed chain can also refuse to let the owner spend normally, by
keeping the chain alive. It is a liveness veto, not a theft. Give the tower the
chain and you give it that too.

Cost per stage: the child's fee (~303 sat at 1 sat/vB for a 303-vB package) and
nothing else; the anchor carries no value any more.
"""
from __future__ import annotations

import json
import os

import btclib_min as B
import vault_proto as V

HERE = os.path.dirname(os.path.abspath(__file__))
ANCHOR = 0                # sat; 0-value P2A (ephemeral dust, Core 29+). Was 240.
LEGACY_ANCHOR = 240       # the value review v2's bundle used; kept for comparison
REFRESH_VERSION = 3       # TRUC, so a 0-fee parent is acceptable inside 1P1C
CHILD_MAX_VSIZE = 1_000   # TRUC child limit
D_MIN_REFRESH = 36        # blocks; recommended minimum spacing between stages
BLOCKS_PER_DAY = 144
P2TR_DUST = 330           # sat; a note output below this is not worth building


# ---------------------------------------------------------------------------------
# building the chain (deposit time, cold key online)
# ---------------------------------------------------------------------------------

def _note_spk(note_spk: bytes | None) -> bytes:
    return V.NOTE.spk if note_spk is None else note_spk


def build_chain(prev_txid: bytes, note_value: int, stages: int = 3,
                note_spk: bytes | None = None, anchor: int = ANCHOR,
                min_spacing: int = D_MIN_REFRESH, delay: int | None = None) -> list[dict]:
    """R1..Rn, each spending the previous output back to the same note script.

    prev_txid is the *internal* byte order txid of the deposit transaction whose
    output 0 is the note. Everything below is a pure function of that.

    min_spacing puts a BIP-68 relative lock-time on every stage's input, so no
    stage can be mined until the previous one is min_spacing blocks deep. That
    is the N1 defence: the hot key cannot be used before the delay has passed,
    so without it a stolen chain burns one stage per block.

    anchor=0 builds the ephemeral-dust P2A output review N3 asked for;
    LEGACY_ANCHOR=240 reproduces the earlier bundle.

    fixed3: the default is D_MIN_REFRESH, as the module text and README say
    (bundle v4 shipped 0, so every chain built without the argument, including
    psbt_export's, had no spacing at all). min_spacing=0 is still accepted to
    reproduce the round-3 transcript. A spacing of `delay` or more is refused:
    the next stage would first be minable in the same block as the hot spend
    of the stage before it, so the honest window [prev + spacing,
    prev + delay - 1] is empty.
    """
    if stages < 1:
        raise ValueError("a chain needs at least one stage")
    if anchor < 0:
        raise ValueError("anchor cannot be negative")
    if min_spacing:
        if min_spacing < 1 or min_spacing >= B.BIP68_DISABLE:
            raise ValueError("min_spacing must be 1..65535 blocks")
        d = V.D_DELAY if delay is None else delay
        if min_spacing >= d:
            raise ValueError(
                f"min_spacing {min_spacing} >= delay {d}: the next stage would only be "
                f"minable together with the hot spend, leaving no honest refresh window")
    spk = _note_spk(note_spk)
    sequence = min_spacing if min_spacing else 0xFFFFFFFF
    chain = []
    spend_txid, spend_vout, value = prev_txid, 0, note_value
    for i in range(1, stages + 1):
        out_value = value - anchor
        if out_value < P2TR_DUST:
            raise ValueError(
                f"stage {i} would leave {out_value} sat in the note, below the "
                f"{P2TR_DUST}-sat taproot dust threshold: {stages} stages of "
                f"{anchor} sat do not fit in a {note_value}-sat note")
        tx = B.Tx(
            version=REFRESH_VERSION,
            locktime=0,
            inputs=[B.TxIn(spend_txid, spend_vout, b"", sequence)],
            outputs=[B.TxOut(out_value, spk), B.TxOut(anchor, B.p2a_spk())],
        )
        chain.append({"stage": i, "tx": tx, "value_in": value, "value_out": out_value,
                      "anchor_vout": 1, "note_vout": 0, "note_spk": spk,
                      "min_spacing": min_spacing})
        spend_txid, spend_vout, value = tx.txid(), 0, out_value
    return chain


def _check_chain_note(chain: list[dict], note) -> None:
    """N6: signing always used V.NOTE's script and leaf whatever spk the caller
    asked for, so a chain built for another note came out with a signature that
    could never verify. Refuse the mismatch instead."""
    for st in chain:
        spk = st.get("note_spk", note.spk)
        if spk != note.spk:
            raise ValueError(
                f"stage {st['stage']} pays to {spk.hex()[:16]}..., but the signer "
                f"only holds the leaf for {note.spk.hex()[:16]}...")


def sign_chain(chain: list[dict], cold_sk: bytes | None = None,
               note=None) -> list[dict]:
    """The cold key's whole job: sign each refresh once, at deposit time."""
    note = note or V.NOTE
    cold_sk = cold_sk or V.KEYS.cold
    _check_chain_note(chain, note)
    for st in chain:
        tx = st["tx"]
        prevs = [B.TxOut(st["value_in"], note.spk)]
        sig = V.sign_tapscript_leaf(tx, 0, prevs, cold_sk, note.leaves[1])
        tx.inputs[0].witness = note.witness_cold(sig)
        st["prevouts"] = prevs
        st["self_verify"] = B.verify_p2tr(tx, 0, prevs)
    return chain


def build_stage_cancels(chain: list[dict], fee_sats: int = 500,
                        cold_sk: bytes | None = None, note=None) -> list[dict]:
    """C_i for every stage: the cancel of that stage's note output.

    Signed ANYONECANPAY|ALL at deposit time, so a tower can add its own fee
    input later and the cold signature stays valid byte for byte.
    """
    note = note or V.NOTE
    cold_sk = cold_sk or V.KEYS.cold
    _check_chain_note(chain, note)
    dest, _ = B.taproot_tweak(KEYS_pk(cold_sk), None)
    dest_spk = B.p2tr_scriptpubkey(dest)
    ht = B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL
    out = []
    for st in chain:
        tx = B.Tx(version=3, locktime=0,
                  inputs=[B.TxIn(st["tx"].txid(), 0, b"", 0xFFFFFFFF)],
                  outputs=[B.TxOut(st["value_out"] - fee_sats, dest_spk)])
        prevs = [B.TxOut(st["value_out"], note.spk)]
        sig = V.sign_tapscript_leaf(tx, 0, prevs, cold_sk, note.leaves[1], hash_type=ht)
        tx.inputs[0].witness = note.witness_cold(sig, ht)
        out.append({"stage": st["stage"], "tx": tx, "fee": fee_sats,
                    "prevouts": prevs, "self_verify": B.verify_p2tr(tx, 0, prevs)})
    return out


def KEYS_pk(sk: bytes) -> bytes:
    return B.xonly_pubkey(sk)


# ---------------------------------------------------------------------------------
# what the phone does, later, with no cold key
# ---------------------------------------------------------------------------------

def build_anchor_child(refresh: dict, phone_utxo: dict, fee_sats: int,
                       phone_sk: bytes) -> tuple[B.Tx, list[B.TxOut]]:
    """Spend R_i's P2A anchor plus one phone UTXO, pay fee_sats, change home.

    phone_utxo: {"txid": bytes(internal), "vout": int, "value": int, "spk": bytes}

    The child is v3, so it is replaceable even though its inputs are final
    (`sequence final`): the next block's fee bump is a second child of the same
    anchor paying more. Measured in Y9b.
    """
    tx = refresh["tx"]
    anchor_value = tx.outputs[refresh["anchor_vout"]].value
    change_spk = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(phone_sk), None)[0])
    child = B.Tx(
        version=REFRESH_VERSION,
        locktime=0,
        inputs=[B.TxIn(tx.txid(), refresh["anchor_vout"], b"", 0xFFFFFFFF),
                B.TxIn(phone_utxo["txid"], phone_utxo["vout"], b"", 0xFFFFFFFF)],
        outputs=[B.TxOut(anchor_value + phone_utxo["value"] - fee_sats, change_spk)],
    )
    prevs = [B.TxOut(anchor_value, B.p2a_spk()), B.TxOut(phone_utxo["value"], phone_utxo["spk"])]
    # A P2A output is witness v1 with a 2-byte program: no signature is
    # required and policy rejects a non-empty witness stack, so the stack is
    # empty on purpose.
    child.inputs[0].witness = []
    child.inputs[1].witness = [V.sign_keypath(child, 1, prevs, phone_sk, hash_type=B.SIGHASH_ALL)]
    assert child.vsize() <= CHILD_MAX_VSIZE, f"TRUC child over {CHILD_MAX_VSIZE} vB"
    return child, prevs


def package_fee_needed(refresh: dict, child: B.Tx, feerate: float = 1.0) -> int:
    """Fee the child has to pay for the package to reach `feerate` sat/vB."""
    return int(-(-feerate * (refresh["tx"].vsize() + child.vsize()) // 1))


def chain_cost(stages: int, anchor: int = ANCHOR, feerate: float = 1.0,
               refresh_vsize: int = 150, child_vsize: int = 153) -> dict:
    """What one whole chain costs, and what one refresh costs at that feerate."""
    package_vb = refresh_vsize + child_vsize
    child_fee = feerate * package_vb
    return {
        "stages": stages,
        "anchor_sat_per_stage": anchor,
        "child_fee_sat_per_stage": round(child_fee, 1),
        "total_sat": round(anchor * stages + child_fee * stages, 1),
        "net_sat_per_stage": round(child_fee, 1),  # the anchor comes back in the change
        "note_value_lost_per_stage_sat": anchor,
        "note_value_lost_per_year_sat": anchor * int(round(365 * BLOCKS_PER_DAY / 72)),
    }


# ---------------------------------------------------------------------------------
# N2: when to send the refresh, and N1: how long the chain lasts
# ---------------------------------------------------------------------------------

def refresh_deadline(hc: int, delay: int = V.D_DELAY, margin: int = 1,
                     min_spacing: int = 0, prev_height: int | None = None) -> dict:
    """Where in the block height range a refresh has to be *mined* and sent.

    The refresh is not final when it is broadcast; it is final when a block
    contains it. The last block that still excludes the thief's delayed spend
    is hc + delay - 1 (the mempool accepts that spend at tip hc + delay - 1, so
    it can only be mined from hc + delay on) - that is the X1 measurement, and
    Y7 shows what happens one block later.

    So: push at a tip that leaves `margin` blocks of slack. margin=0 is the
    last safe tip (hc + delay - 2, mined into hc + delay - 1); margin=42 lands
    on the hc+100 review N2 asks for. With a consensus min_spacing on the
    chain, the stage cannot be mined before prev_height + min_spacing either,
    so the usable window is [prev_height + min_spacing, hc + delay - 1].
    """
    last_safe_block = hc + delay - 1
    # a tx pushed at tip t can only mine in t+1; a margin wider than the
    # delay would put the tip before the note confirmed at all, so clamp it
    push_by = max(hc, last_safe_block - 1 - margin)
    earliest_mine = (prev_height + min_spacing) if (prev_height is not None and min_spacing) else None
    # A stage under the spacing cannot even enter the mempool before
    # earliest_mine - 1 (the node judges BIP-68 against tip+1), so the earliest
    # tip to broadcast is not earlier than that either.
    push_by_effective = push_by if earliest_mine is None else max(push_by, earliest_mine - 1)
    window = None
    feasible = push_by_effective <= last_safe_block - 1
    if earliest_mine is not None:
        window = last_safe_block - earliest_mine + 1
        feasible = feasible and window >= 1
    return {
        "confirmed_at": hc,
        "delay": delay,
        "margin_blocks": margin,
        "push_by_tip": push_by,
        "push_by_tip_effective": push_by_effective,
        "earliest_mine_height": earliest_mine,
        "last_safe_mine_height": last_safe_block,
        "window_blocks": window,
        "feasible": feasible,
    }


def chain_horizon(stages: int, refresh_blocks: int = 72, start_height: int | None = None,
                  delay: int = V.D_DELAY) -> dict:
    """How far one chain reaches, and when the note is exposed if nobody re-signs.

    The chain covers stages x refresh_blocks. When the last stage confirms the
    chain is used up; the note at that point is the last stage's output, whose
    hot leaf opens `delay` blocks later. Signing a new chain inside those
    `delay` blocks is the cold key's one recurring duty (C2 is reduced to one
    signature per horizon, not one per refresh).
    """
    cover = stages * refresh_blocks
    per_year = 365 * BLOCKS_PER_DAY / refresh_blocks
    out = {
        "stages": stages,
        "refresh_blocks": refresh_blocks,
        "cover_blocks": cover,
        "cover_days": round(cover / BLOCKS_PER_DAY, 2),
        "cover_years": round(cover / (365 * BLOCKS_PER_DAY), 3),
        "stages_per_year": round(per_year, 1),
        "cold_resign_window_blocks": delay,
        "cold_resign_window_hours": round(delay * 10 / 60, 1),
    }
    if start_height is not None:
        out["chain_end_height"] = start_height + cover
        out["hot_leaf_reopens_height"] = start_height + cover + delay
    return out


def recommended_min_spacing(refresh_blocks: int = 72) -> int:
    """The strong N1 setting: a burn cannot outrun the horizon.

    With min_spacing = refresh_blocks, a thief's n-stage burn takes n x
    refresh_blocks = the chain's whole horizon, so the chain cannot be run out
    early; the honest window stays [prev + spacing, prev + 143].
    """
    if refresh_blocks < 1:
        raise ValueError("a refresh interval needs at least one block")
    if refresh_blocks > V.D_DELAY - 1:
        raise ValueError(
            f"a {refresh_blocks}-block refresh interval cannot fit inside the "
            f"{V.D_DELAY}-block delay: the stage would only be minable after the hot leaf opened")
    return refresh_blocks


def burn_blocks(stages: int, min_spacing: int = 0, delay: int = V.D_DELAY) -> dict:
    """Blocks for a thief holding the hot key and the whole chain to open the hot
    leaf: one stage per min_spacing (or per block with no spacing), then the
    delay once at the end."""
    per_stage = max(min_spacing, 1)
    blocks = (stages - 1) * per_stage + delay
    return {
        "stages": stages,
        "blocks_per_stage": per_stage,
        "delay": delay,
        "blocks_to_hot_spend": blocks,
        "days_to_hot_spend": round(blocks / BLOCKS_PER_DAY, 2),
        "spacing_enforced_by": "BIP-68 nSequence" if min_spacing else "nothing (one block per stage)",
    }


def fast_refresh_alarm(scheduled_height: int, seen_height: int, tolerance: int = 0) -> bool:
    """The tower rule (N1/N4): a stage earlier than the schedule means a stolen
    phone, and the answer is C_i for the current stage, broadcast at once."""
    return seen_height < scheduled_height - tolerance


def tower_response(scheduled_height: int, seen_height: int, stage: int,
                   min_spacing: int = D_MIN_REFRESH) -> dict:
    """seen_height is the block that mined stage `stage`.

    fixed3: the answer is C_stage (it spends R_stage:0), not C_{stage-1}, which
    conflicts with R_stage and is dead once R_stage is mined. C_stage must
    confirm before R_{stage+1} can, i.e. in [seen + 1, seen + spacing - 1].
    """
    early = fast_refresh_alarm(scheduled_height, seen_height)
    lead = max(min_spacing - 1, 0)
    return {
        "scheduled_height": scheduled_height,
        "seen_height": seen_height,
        "stage_seen": stage,
        "alarm": early,
        "cancel": f"C{stage}" if early else None,
        "lead_blocks": lead if early else None,
        "confirm_by_height": (seen_height + max(min_spacing, 1) - 1) if early else None,
        "action": (f"broadcast pre-signed cancel C{stage} now; "
                   f"{lead} blocks to confirm it before stage {stage + 1} can be mined"
                   if early else "on schedule, nothing to do"),
    }


# ---------------------------------------------------------------------------------
# offline scenario: S9
# ---------------------------------------------------------------------------------

def scenario_refresh_chain():
    V.hr("S9. Pre-signed refresh chain: the cold key signs once, at deposit")
    dep = V.build_deposit()
    chain = sign_chain(build_chain(dep["tx"].txid(), dep["note_value"], stages=3))
    cancels = build_stage_cancels(chain)

    # The txids have to be known at signing time, i.e. before anything is
    # broadcast. Rebuilding the chain from the deposit txid alone must give
    # byte-identical transactions.
    again = sign_chain(build_chain(dep["tx"].txid(), dep["note_value"], stages=3))
    deterministic = all(a["tx"].serialize().hex() == b["tx"].serialize().hex()
                        for a, b in zip(chain, again))

    rows = []
    for st in chain:
        c = cancels[st["stage"] - 1]
        rows.append({
            "stage": st["stage"],
            "txid": st["tx"].txid()[::-1].hex(),
            "value_in": st["value_in"],
            "value_out": st["value_out"],
            "vsize": st["tx"].vsize(),
            "fee": st["value_in"] - st["value_out"] - ANCHOR,
            "anchor_sat": ANCHOR,
            "signature_verifies": st["self_verify"],
            "cancel_txid": c["tx"].txid()[::-1].hex(),
            "cancel_vsize": c["tx"].vsize(),
            "cancel_self_verify": c["self_verify"],
        })
        print(f"  R{st['stage']} {st['tx'].txid()[::-1].hex()[:16]}…  "
              f"{st['value_in']:,} -> {st['value_out']:,} sat (+{ANCHOR} sat P2A), "
              f"{st['tx'].vsize()} vB, sig ok={st['self_verify']}")
        print(f"     C{st['stage']} (pre-signed cancel) {c['tx'].txid()[::-1].hex()[:16]}…  "
              f"{c['tx'].vsize()} vB, sig ok={c['self_verify']}")
    print(f"  chain rebuilt from the deposit txid alone is byte-identical: {deterministic}")
    print(f"  cold signatures needed per stage: 2 (refresh + cancel), all at deposit")
    print(f"  cold signatures needed at refresh time: 0")
    print(f"  note value after 3 stages: {chain[-1]['value_out']:,} sat "
          f"(anchor no longer moves value out of the note)")

    child, _ = build_anchor_child(chain[0], {"txid": B.sha256(b"phone"), "vout": 0,
                                             "value": 100_000,
                                             "spk": B.p2tr_scriptpubkey(
                                                 B.taproot_tweak(B.xonly_pubkey(V.KEYS.fees[0]), None)[0])},
                                  1_000, V.KEYS.fees[0])
    cost = chain_cost(3)
    print(f"  phone child for R1: {child.vsize()} vB, needs {package_fee_needed(chain[0], child)} sat "
          f"at 1 sat/vB for the {chain[0]['tx'].vsize() + child.vsize()} vB package")

    # N2: the deadline, and how much slack it buys
    hc = 800_000
    print(f"\n  N2 refresh_deadline(hc={hc:,}): margin 1 -> push by tip "
          f"{refresh_deadline(hc)['push_by_tip']:,}; margin 42 -> "
          f"{refresh_deadline(hc, margin=42)['push_by_tip']:,} "
          f"(hc+100), last safe block {refresh_deadline(hc)['last_safe_mine_height']:,}")

    # N1: chain length, spacing, and what a thief's burn looks like
    print(f"\n  N1 chain length: {journey_fmt(chain_horizon(730))} covers "
          f"{chain_horizon(730)['cover_years']} years at a 12-hour refresh "
          f"({chain_horizon(730)['stages_per_year']} stages a year)")
    for spacing in (0, D_MIN_REFRESH, 72):
        b = burn_blocks(730, spacing)
        print(f"     min_spacing {spacing:>2} blocks -> one stage per {b['blocks_per_stage']} blocks, "
              f"burn to a hot spend = {b['blocks_to_hot_spend']:,} blocks "
              f"({b['days_to_hot_spend']:,} days), enforced by {b['spacing_enforced_by']}")
    # R1 mined at hc, schedule says R2 at hc+72; with the spacing the thief's
    # earliest R2 is hc+36 (bundle v4 printed hc+5, which BIP-68 forbids)
    tower = tower_response(scheduled_height=hc + 72, seen_height=hc + D_MIN_REFRESH, stage=2,
                           min_spacing=D_MIN_REFRESH)
    print(f"  tower: stage 2 seen at {tower['seen_height']:,} when {tower['scheduled_height']:,} was "
          f"scheduled -> alarm={tower['alarm']}, action: {tower['action']}")

    out = {
        "scenario": "S9_presigned_refresh_chain",
        "deposit_txid": dep["tx"].txid()[::-1].hex(),
        "note_value": dep["note_value"],
        "anchor_sat": ANCHOR,
        "stages": rows,
        "deterministic_rebuild": deterministic,
        "cold_signatures_at_deposit": 2 * len(rows),
        "cold_signatures_at_refresh": 0,
        "child_vsize": child.vsize(),
        "package_vsize_stage1": chain[0]["tx"].vsize() + child.vsize(),
        "package_fee_stage1_1satvb": package_fee_needed(chain[0], child),
        "cost": cost,
        "anchor_leak_per_year_sat": cost["note_value_lost_per_year_sat"],
        "legacy_anchor_leak_per_year_sat": LEGACY_ANCHOR * 730,
        "refresh_deadline": refresh_deadline(hc),
        "chain_horizon_730": chain_horizon(730),
        "burn_no_spacing": burn_blocks(730, 0),
        "burn_min_spacing": burn_blocks(730, D_MIN_REFRESH),
        "tower_rule": tower,
    }
    V.RESULTS.setdefault("scenarios", []).append(out)
    return out


def journey_fmt(h: dict) -> str:
    return f"{h['stages']} stages x {h['refresh_blocks']} blocks = {h['cover_blocks']:,} blocks"


def main():
    scenario_refresh_chain()
    path = os.path.join(HERE, "refresh_chain_results.json")
    with open(path, "w") as f:
        json.dump(V.RESULTS, f, indent=1, ensure_ascii=False)
    print(f"\nwritten: {path}")


if __name__ == "__main__":
    main()
