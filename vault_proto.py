"""
vault_proto.py - Bounded-Exposure Vault (BX-Vault): reference prototype
and attack simulator.

Three questions are answered here with real signatures, real
serialization and real script execution. Nothing is asserted without a
transaction that verifies.

    Q1. Is the loss really clipped at the float when the hot key leaks?
            A note (a 2-leaf taproot output) plus a pre-signed cold cancel,
            handed to K towers. Implemented and verified below.
    Q2. Can an attacker pin the cancel or the sweep with a child
        transaction?
            Mempool policy before and after BIP-431 (TRUC, nVersion=3) is
            modelled here and the cost of the attack is compared.
              Conclusion: TRUC closes the third-party descendant-filling family
              structurally.
               It does nothing at all about a fee race against the key thief.
               Those are different threat models, and a vault design that
               conflates them is wrong about one of them.
    Q3. Is the voucher float cap enforced by code?
            An invariant at deposit time and a check at spend time. Any
            attempt to exceed the cap fails closed.

Dependencies: btclib_min.py only. Pure Python secp256k1, BIP-340,
BIP-341, BIP-342.
Official vectors: test_vectors.py. BIP-340 19 entries, BIP-341 7+7,
66/66 checks.

Run:    python3 vault_proto.py        # every scenario, tables printed
Output: vault_proto_results.json
        BX_NETWORK=1 additionally queries mempool.space. It is off by
        default so a run is reproducible and needs no network.
"""
from __future__ import annotations

import json
import math
import os
import sys

import btclib_min as B

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS: dict = {"scenarios": [], "tx_sizes": [], "network": {}}


def hr(t):
    print("\n" + "=" * 84)
    print(t)
    print("=" * 84)


def kv(**kw):
    for k, v in kw.items():
        print(f"  {k:<34} {v}")


# ======================================================================================
# 1. Keyring. Deterministic, so every run derives the same keys.
# ======================================================================================


def k(seed: str) -> bytes:
    return B.sha256(("BXVAULT/" + seed).encode())


class KeyRing:
    def __init__(self):
        self.cold = k("cold")  # cold side: a MuSig2 2-of-3 in practice, modelled
        # as one key, which is equivalent for the script shapes below
        self.cold2 = k("cold2")  # second MuSig2 key; present, unused
        self.hot = k("hot")
        self.hot2 = k("hot2")  # optional second key of the 2-of-2 hot leaf
        self.hot3 = k("hot3")  # third key of the optional k-of-k hot leaf
        self.towers = [k(f"tower{i}") for i in range(5)]
        self.fees = [k(f"feewallet{i}") for i in range(5)]
        self.user = k("user")  # funding source for the deposit simulation

    def pk(self, sk):
        return B.xonly_pubkey(sk)


KEYS = KeyRing()


# ======================================================================================
# 2. The note script. 2-leaf taproot, NUMS internal key, key path burned.
# ======================================================================================

D_DELAY = 144  # CSV delay in blocks; 144 blocks is about one day

# nSequence of every pre-signed cancel: bit 31 is set, so BIP-68 is disabled
# (the cold leaf has no CSV at all). 0xFFFFFFFD is the BIP-125 opt-in value,
# kept for wallets and older nodes that still look at it. It is NOT what makes
# the cancel replaceable on current nodes:
#   * SignalsOptInRBF() is true when ANY input is <= 0xFFFFFFFD, not every
#     input (src/util/rbf.cpp);
#   * Bitcoin Core 28.0 made full RBF the default and later releases removed
#     -mempoolfullrbf, so on Core 32.1 a conflicting transaction is considered
#     for replacement whatever its sequences say (src/validation.cpp has no
#     opt-in check);
#   * every cancel here is v3 (TRUC, BIP-431), which is replaceable by rule.
# On Core 32.1 a 0xFFFFFFFF cancel is replaced by a 0xFFFFFFFF higher-fee rung.
# The thief's spend is replaceable in the same way, by the same rules.
RBF_SEQUENCE = 0xFFFFFFFD


def leaf_hot_script(hot_pk: bytes, delay: int = D_DELAY) -> bytes:
    """<delay> OP_CSV OP_DROP <hot> OP_CHECKSIG - the hot key spends only after the delay."""
    return B.num_push(delay) + bytes([B.OP_CHECKSEQUENCEVERIFY, B.OP_DROP]) + B.encode_push(hot_pk) + bytes([B.OP_CHECKSIG])


def leaf_hot_script_2of2(hot_pk_a: bytes, hot_pk_b: bytes, delay: int = D_DELAY) -> bytes:
    """<delay> OP_CSV OP_DROP <a> OP_CHECKSIGVERIFY <b> OP_CHECKSIG.

    Optional 2-of-2 hot leaf: the phone key and a second key (a 2FA or secure
    element key). The thief who holds both hot keys still pays for both of them
    on chain: two 64-byte signatures and a 34-byte longer script instead of one,
    which raises his delay-path transaction from 138 vB to 163 vB and lowers
    f* = cancel_vB / theft_vB from 0.993 to 0.840 (measured in S11).
    """
    return (B.num_push(delay) + bytes([B.OP_CHECKSEQUENCEVERIFY, B.OP_DROP])
            + B.encode_push(hot_pk_a) + bytes([B.OP_CHECKSIGVERIFY])
            + B.encode_push(hot_pk_b) + bytes([B.OP_CHECKSIG]))


def leaf_hot_script_kofk(hot_pks: list[bytes], delay: int = D_DELAY) -> bytes:
    """<delay> OP_CSV OP_DROP <k1> OP_CHECKSIGVERIFY ... <kk> OP_CHECKSIG.

    k-of-k hot leaf for any k >= 2 (2-of-2 is the same shape as
    leaf_hot_script_2of2; 3-of-3 is what f* needs to drop below 0.84). The
    thief who holds all k keys pays for every key on chain: each extra key adds
    its 65-byte signature to the witness and a 33-byte push + CHECKSIGVERIFY to
    the script, about 25 vB per key. Witness stack order is bottom-up:
    [sig_k, ..., sig_1, script, control block].
    """
    pks = list(hot_pks)
    if len(pks) < 2:
        raise ValueError("a k-of-k leaf takes at least two keys; use leaf_hot_script for one")
    out = B.num_push(delay) + bytes([B.OP_CHECKSEQUENCEVERIFY, B.OP_DROP])
    for i, pk in enumerate(pks):
        out += B.encode_push(pk) + bytes([B.OP_CHECKSIG if i == len(pks) - 1 else B.OP_CHECKSIGVERIFY])
    return out


def leaf_cold_script(cold_pk: bytes) -> bytes:
    """<cold> OP_CHECKSIG - spendable immediately, for sweep and cancel."""
    return B.encode_push(cold_pk) + bytes([B.OP_CHECKSIG])


def leaf_voucher_script(hot_pk: bytes) -> bytes:
    return B.encode_push(hot_pk) + bytes([B.OP_CHECKSIG])


class VaultNote:
    """The note is one taproot output committing to two leaves: delayed-hot
        and immediate-cold."""

    def __init__(self, delay: int = D_DELAY, hot_keys: list[bytes] | None = None,
                 keypath_key: bytes | None = None):
        """A note is one taproot output committing to two leaves: delayed-hot
        and immediate-cold.

        hot_keys: one key (1-of-1), two (2-of-2) or more (k-of-k), implemented
        as <delay> OP_CSV OP_DROP <k1> OP_CHECKSIGVERIFY ... <kk> OP_CHECKSIG.

        keypath_key: None (the default) burns the key path with the NUMS
        internal key. Give the cold public key to put a real key path on the
        note: only the cold key can then use it, so the hot-key thief still
        pays for the delayed leaf, while the cold wallet's cancel / sweep is a
        1-in/1-out key-path spend at 111 vB (444 WU) instead of 137 vB.
        """
        self.delay = delay
        self.hot_pks = list(hot_keys) if hot_keys else [KEYS.pk(KEYS.hot)]
        if len(self.hot_pks) == 1:
            self.s_hot = leaf_hot_script(self.hot_pks[0], delay)
            self.hot_kind = "1-of-1"
        elif len(self.hot_pks) == 2:
            self.s_hot = leaf_hot_script_2of2(self.hot_pks[0], self.hot_pks[1], delay)
            self.hot_kind = "2-of-2"
        else:
            self.s_hot = leaf_hot_script_kofk(self.hot_pks, delay)
            self.hot_kind = "%d-of-%d" % (len(self.hot_pks), len(self.hot_pks))
        self.s_cold = leaf_cold_script(KEYS.pk(KEYS.cold))
        self.leaves = [B.tapleaf_hash(self.s_hot), B.tapleaf_hash(self.s_cold)]
        self.root, self.paths = B.taproot_tree(self.leaves)
        self.keypath_key = bytes(keypath_key) if keypath_key is not None else None
        self.internal_key = self.keypath_key if self.keypath_key is not None else B.NUMS_INTERNAL_KEY
        self.output_key, self.parity = B.taproot_tweak(self.internal_key, self.root)
        self.spk = B.p2tr_scriptpubkey(self.output_key)
        self.address = B.encode_bech32m("bc", 1, self.output_key)
        self.ctrl_hot = B.control_block(self.internal_key, self.paths[0], self.parity)
        self.ctrl_cold = B.control_block(self.internal_key, self.paths[1], self.parity)

    def witness_cold(self, sig64: bytes, hash_type: int = B.SIGHASH_ALL) -> list[bytes]:
        assert len(sig64) == 64
        return [sig64 + bytes([hash_type]), self.s_cold, self.ctrl_cold]

    def witness_hot(self, sig64: bytes, hash_type: int = B.SIGHASH_ALL) -> list[bytes]:
        assert len(sig64) == 64
        return [sig64 + bytes([hash_type]), self.s_hot, self.ctrl_hot]

    def witness_hot_2of2(self, sig_a64: bytes, sig_b64: bytes,
                         hash_type: int = B.SIGHASH_ALL) -> list[bytes]:
        """Witness for <a> CHECKSIGVERIFY <b> CHECKSIG: the stack is bottom-up,
        so a's signature is on top when the script pushes a's key."""
        assert len(sig_a64) == 64 and len(sig_b64) == 64
        return [sig_b64 + bytes([hash_type]), sig_a64 + bytes([hash_type]),
                self.s_hot, self.ctrl_hot]

    def witness_hot_kofk(self, sigs64: list[bytes],
                         hash_type: int = B.SIGHASH_ALL) -> list[bytes]:
        """Witness for the k-of-k leaf, sigs in hot_pks order [sig_1..sig_k].
        The stack is bottom-up, so the witness list is the reverse order:
        [sig_k, ..., sig_1, script, control block]."""
        if len(sigs64) != len(self.hot_pks):
            raise ValueError("the note has a %s hot leaf but %d signatures were given"
                             % (self.hot_kind, len(sigs64)))
        for s in sigs64:
            assert len(s) == 64
        return [s + bytes([hash_type]) for s in reversed(sigs64)] + [self.s_hot, self.ctrl_hot]


NOTE = VaultNote()
VOUCHER_SCRIPT = leaf_voucher_script(KEYS.pk(KEYS.hot))
VOUCHER_LEAF = B.tapleaf_hash(VOUCHER_SCRIPT)
VOUCHER_ROOT, VOUCHER_PATHS = B.taproot_tree([VOUCHER_LEAF])
VOUCHER_OK, VOUCHER_PAR = B.taproot_tweak(B.NUMS_INTERNAL_KEY, VOUCHER_ROOT)
VOUCHER_SPK = B.p2tr_scriptpubkey(VOUCHER_OK)
VOUCHER_CTRL = B.control_block(B.NUMS_INTERNAL_KEY, [], VOUCHER_PAR)


# ======================================================================================
# 3. Transaction builders
# ======================================================================================


def make_funding(prev_value: int, spk: bytes, version: int = 2) -> B.Tx:
    """A stand-in funding transaction; its outputs become the prevouts the
        spends below are verified against."""
    txin = B.TxIn(B.sha256(b"fake-prevout"), 0, b"", 0xFFFFFFFF)
    tx = B.Tx(version=version, locktime=0, inputs=[txin], outputs=[B.TxOut(prev_value, spk)])
    return tx


def spend_one(
    prev_tx: B.Tx,
    vout: int,
    outputs: list[B.TxOut],
    sequence: int = 0xFFFFFFFF,
    version: int = 2,
) -> B.Tx:
    ti = B.TxIn(prev_tx.txid(), vout, b"", sequence)
    return B.Tx(version=version, locktime=0, inputs=[ti], outputs=outputs)


def sign_tapscript_leaf(tx: B.Tx, idx: int, prevouts: list[B.TxOut], seckey: bytes, leaf_hash: bytes, hash_type=B.SIGHASH_ALL) -> bytes:
    msg = B.taproot_sighash(tx, idx, prevouts, hash_type, ext_flag=1, leaf_hash=leaf_hash)
    return B.schnorr_sign(msg, seckey, b"\x00" * 32)


def sign_hot_spend(tx: B.Tx, idx: int, prevouts: list[B.TxOut], note: "VaultNote",
                   hot_skeys: list[bytes] | None = None,
                   hash_type: int = B.SIGHASH_ALL) -> list[bytes]:
    """Sign one delayed-hot input for a 1-of-1 or 2-of-2 note and set its witness.

    hot_skeys must name the keys in note.hot_pks order. The default is the
    single KEYS.hot for a 1-of-1 note.
    """
    skeys = list(hot_skeys) if hot_skeys is not None else [KEYS.hot]
    if len(skeys) != len(note.hot_pks):
        raise ValueError("the note has a %s hot leaf but %d keys were given"
                         % (note.hot_kind, len(skeys)))
    for sk, pk in zip(skeys, note.hot_pks):
        if B.xonly_pubkey(sk) != pk:
            raise ValueError("hot key does not match the note's leaf")
    sigs = [sign_tapscript_leaf(tx, idx, prevouts, sk, note.leaves[0], hash_type)
            for sk in skeys]
    if len(sigs) == 1:
        tx.inputs[idx].witness = note.witness_hot(sigs[0], hash_type)
    elif len(sigs) == 2:
        tx.inputs[idx].witness = note.witness_hot_2of2(sigs[0], sigs[1], hash_type)
    else:
        tx.inputs[idx].witness = note.witness_hot_kofk(sigs, hash_type)
    return [s + bytes([hash_type]) for s in sigs]


def sign_keypath(tx: B.Tx, idx: int, prevouts: list[B.TxOut], seckey: bytes, merkle_root=None, hash_type=B.SIGHASH_DEFAULT) -> bytes:
    tweaked = B.taproot_tweak_seckey(seckey, merkle_root)
    msg = B.taproot_sighash(tx, idx, prevouts, hash_type, ext_flag=0)
    sig = B.schnorr_sign(msg, tweaked, b"\x00" * 32)
    return sig if hash_type == B.SIGHASH_DEFAULT else sig + bytes([hash_type])


# ======================================================================================
# 4. BIP-68 relative timelocks, judged the way the mempool judges them
# ======================================================================================


def csv_ok(tx: B.Tx, idx: int, prevout_height: int, height: int) -> tuple[bool, str]:
    """Check a CSV(<D>) requirement at a chain height. The clock starts at
        confirmation, not at broadcast."""
    seq = tx.inputs[idx].sequence
    if tx.version < 2:
        return False, "tx version < 2"
    if seq & B.BIP68_DISABLE:
        return False, "sequence disable bit set"
    req = seq & B.BIP68_VALUE_MASK
    elapsed = height - prevout_height
    if seq & B.BIP68_TYPE_FLAG:
        return False, "time-based lock not modeled"
    return (elapsed >= req), f"elapsed {elapsed} vs required {req}"


# ======================================================================================
# 5. Creating the vault: deposit -> one note + voucher float (1% cap)
# ======================================================================================

NOTE_VALUE = 10_000_000  # sats, i.e. 0.1 BTC
FLOAT_CAP_BPS = 100  # 1.00%


DEPOSIT_ANCHOR_SAT = 240   # P2A dust threshold at the default 3 sat/vB dust relay feerate


def build_deposit(note_value: int = NOTE_VALUE, note: "VaultNote | None" = None):
    """User funds -> one note plus several voucher outputs (the float).
        Invariant: float <= 1% of the note."""
    note = note or NOTE
    cap = note_value * FLOAT_CAP_BPS // 10_000
    voucher_each = 50_000
    n_vouchers = cap // voucher_each
    float_total = n_vouchers * voucher_each
    assert float_total <= cap, "float cap violated at build time"

    # In a real wallet the funding input is the user's own key-path P2TR
    # output. A separate key-path UTXO stands in for it here.
    user_out_key, _ = B.taproot_tweak(KEYS.pk(KEYS.user), None)
    fund = make_funding(note_value + float_total + 20_000, B.p2tr_scriptpubkey(user_out_key))

    outs = [B.TxOut(note_value, note.spk)]
    for _ in range(n_vouchers):
        outs.append(B.TxOut(voucher_each, VOUCHER_SPK))
    # P2A anchor (BIP-433): the point where anyone, including a tower, can
    # attach a fee-paying child. fixed3: 240 sat, not 0. A 0-value output is
    # only standard as ephemeral dust, i.e. in a transaction that pays no fee;
    # the deposit pays its own fee, so with a 0-sat anchor Core's default
    # policy (-acceptnonstdtxn=0 on every network) refuses it as dust. The
    # regtest runs never sent the deposit through a mempool (the note was
    # funded by mining to its address), so they could not catch it.
    outs.append(B.TxOut(DEPOSIT_ANCHOR_SAT, B.p2a_spk()))

    dep = spend_one(fund, 0, outs, sequence=0xFFFFFFFF, version=3)  # v3 = TRUC
    prevs = [B.TxOut(fund.outputs[0].value, fund.outputs[0].script_pubkey)]
    sig = sign_keypath(dep, 0, prevs, KEYS.user)  # the user signs their own funds
    dep.inputs[0].witness = [sig]
    dep._prevouts = prevs
    return {
        "fund": fund,
        "tx": dep,
        "note": note,
        "note_value": note_value,
        "n_vouchers": n_vouchers,
        "voucher_each": voucher_each,
        "float_total": float_total,
        "cap": cap,
        "float_bps": 10_000 * float_total / note_value,
    }


def voucher_entries(dep) -> list[tuple[int, int]]:
    """[(vout, value)] for the voucher outputs: everything that is not the
        note and not P2A."""
    out = []
    for i, o in enumerate(dep["tx"].outputs):
        if o.script_pubkey == VOUCHER_SPK:
            out.append((i, o.value))
    return out


# ======================================================================================
# 6. The pre-signed cancel. ANYONECANPAY lets a tower attach a fee input.
# ======================================================================================


def build_cancel(dep, fee_sats: int = 500, tower_fee_inputs: list[tuple[B.TxOut, bytes]] | None = None,
                 sequence: int = RBF_SEQUENCE, note: "VaultNote | None" = None):
    """
    The cancel spends the note through the immediate cold leaf.
    The input is signed SIGHASH_ANYONECANPAY|ALL (0x81), so a tower can
        attach its own UTXO to raise the fee and the cold signature stays
        valid. That is what makes a zero-fee pre-signed cancel distributable.

    The sequence defaults to RBF_SEQUENCE (0xFFFFFFFD): BIP-68 disabled (the
    cold leaf has no CSV) and the BIP-125 opt-in value. A second tower can
    attach a larger fee UTXO and replace this transaction with the same cold
    signature. 0xFFFFFFFF does not make it non-replaceable: the cancel is v3
    (TRUC) and Core 28+ runs full RBF by default.
    """
    note = note or dep.get("note") or NOTE
    note_tx = dep["tx"]
    note_prev = [B.TxOut(dep["note_value"], note.spk)]
    dest_key, _ = B.taproot_tweak(KEYS.pk(KEYS.cold), None)  # cold wallet, key path
    dest_spk = B.p2tr_scriptpubkey(dest_key)

    cancel = spend_one(note_tx, 0, [B.TxOut(dep["note_value"] - fee_sats, dest_spk)], sequence=sequence, version=3)
    prevs = list(note_prev)
    # the cold signature, ANYONECANPAY|ALL
    ht = B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL
    sig = sign_tapscript_leaf(cancel, 0, prevs, KEYS.cold, note.leaves[1], hash_type=ht)
    cancel.inputs[0].witness = note.witness_cold(sig, ht)

    # When the tower attaches its own fee input, the cold signature must
    # survive byte for byte. The tower's input reuses the same sequence for
    # uniformity; replaceability does not depend on it (one input <= 0xFFFFFFFD
    # is enough for SignalsOptInRBF, and v3 / full RBF need none).
    if tower_fee_inputs:
        for (utxo, tower_sk) in tower_fee_inputs:
            prevs.append(utxo)
            ti = B.TxIn(B.sha256(b"tower-fee" + tower_sk), 0, b"", sequence)
            cancel.inputs.append(ti)
        for j, (utxo, tower_sk) in enumerate(tower_fee_inputs, start=1):
            tsig = sign_keypath(cancel, j, prevs, tower_sk, hash_type=B.SIGHASH_ALL)
            cancel.inputs[j].witness = [tsig]
    cancel._prevouts = prevs
    return cancel


# ======================================================================================
# 6b. Zero-burn tower fee: SIGHASH_SINGLE|ANYONECANPAY cancel, tower change,
#     tiered fee ladder, and no-tower self rescue through a P2A anchor (CPFP)
# ======================================================================================

SIGHASH_SINGLE_ANYONECANPAY = B.SIGHASH_SINGLE | B.SIGHASH_ANYONECANPAY  # 0x83
P2TR_DUST_SAT = 330       # measured on Core 32.1: a 330-sat P2TR output relays, 329 is dust

# Replacement rules measured on Bitcoin Core 32.1.0 (regtest, default policy):
#   incrementalrelayfee = 1e-6 BTC/kvB = 0.1 sat/vB (getmempoolinfo).
# A replacement must (a) improve the feerate diagram in weight units and (b)
# pay the old fee plus incrementalrelayfee * its own vsize. For a 137-vB rung
# that second term is ceil(0.1 * 137) = 14 sat, so a rung at the same nominal
# rate as a 138-vB thief (551 WU vs 546 WU) does NOT replace it: 2740 sat vs
# 2760 sat needs 2760 + 14 = 2774 sat. build_tiered_cancels therefore adds the
# buffer below so each rung beats a thief paying that same rate.
INCREMENTAL_RELAY_FEE_SAT_VB = 0.1   # Core 32.1 default incrementalrelayfee
THIEF_HOT_VSIZE = 138                # 1-of-1 delayed-hot theft, 551 WU (measured)
THIEF_HOT_WEIGHT = 551
RUNG_VSIZE = 137                     # cold-leaf 0x81 cancel, 546 WU (measured)
RUNG_WEIGHT = 546
RUNG_REPLACEMENT_BUFFER_SATS = 14    # ceil(0.1 sat/vB * 137 vB) for a 137-vB rung


def min_replacement_fee(old_fee_sats: int, old_weight: int, new_weight: int, new_vsize: int,
                        incremental_sat_vb: float = INCREMENTAL_RELAY_FEE_SAT_VB) -> int:
    """Smallest fee (sat) a replacement must pay on Core 32.1 default policy.

    Two independent rules, both measured (regtest_e2e_ladder.py):
      * feerate diagram in WU: ceil(old_fee * new_weight / old_weight);
      * incremental relay fee: old_fee + ceil(incremental_sat_vb * new_vsize),
        where incrementalrelayfee is 0.1 sat/vB (not 1 sat/vB) on Core 32.1.
    The higher of the two is the threshold.
    """
    if old_fee_sats < 1 or old_weight < 1 or new_weight < 1 or new_vsize < 1:
        raise ValueError("fees and sizes must be positive")
    diagram = max(1, int(math.ceil(old_fee_sats * new_weight / old_weight)))
    bump = old_fee_sats + max(1, int(math.ceil(incremental_sat_vb * new_vsize)))
    return max(diagram, bump)


def ladder_rung_fee(rate: float, vsize: int = RUNG_VSIZE) -> int:
    """Fee (sat) for a rung at `rate` sat/vB that beats a 1-of-1 thief (138 vB,
    551 WU) paying the same nominal rate, plus the incremental-relay buffer.

    A 138-vB thief at r sat/vB pays ceil(r * 138); a 137-vB rung needs that
    plus ceil(0.1 * 137) = 14 sat on Core 32.1. This also covers the plain
    ceil(rate * vsize) target because the buffer and the 1-vB difference are
    both positive. Measured equality at 1/5/15/50/150/500 sat/vB:
    152/704/2084/6914/20714/69014 sat.
    """
    rate = float(rate)
    if rate <= 0:
        raise ValueError("fee_rates must be positive")
    thief_fee = max(1, int(math.ceil(rate * THIEF_HOT_VSIZE)))
    armed = min_replacement_fee(thief_fee, THIEF_HOT_WEIGHT, RUNG_WEIGHT, vsize)
    return max(max(1, int(math.ceil(rate * vsize))), armed)


def _p2tr_key_spk(sk: bytes) -> bytes:
    return B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(sk), None)[0])


def _utxo_parts(utxo) -> tuple[bytes, int, int, bytes]:
    """(txid_internal, vout, value, spk) from a dict, a (txid, vout, TxOut)
    tuple, or a bare TxOut (txid/vout then come from the caller)."""
    if isinstance(utxo, dict):
        txid = utxo["txid"]
        if isinstance(txid, str):
            txid = bytes.fromhex(txid)[::-1]
        return bytes(txid), int(utxo["vout"]), int(utxo["value"]), bytes(utxo["spk"])
    if isinstance(utxo, (tuple, list)) and len(utxo) == 3:
        txid, vout, out = utxo
        if isinstance(txid, str):
            txid = bytes.fromhex(txid)[::-1]
        return bytes(txid), int(vout), int(out.value), bytes(out.script_pubkey)
    raise TypeError("utxo must be {txid, vout, value, spk} or (txid, vout, TxOut)")


def build_single_cancel(dep, base_fee_sats: int = 0, sequence: int = RBF_SEQUENCE,
                        note: "VaultNote | None" = None, dest_spk: bytes | None = None,
                        anchor: bool = False, cold_sk: bytes | None = None,
                        version: int = 3, hash_type: int | None = None) -> B.Tx:
    """Pre-signed single-input cancel: SIGHASH_SINGLE|ANYONECANPAY (0x83)
    when it embeds no fee, SIGHASH_ALL|ANYONECANPAY (0x81) when it does.

    Input 0 is the note (cold leaf); output 0 is the cold return address and
    carries note_value - base_fee_sats. SIGHASH_SINGLE commits the signature to
    output 0 only (the output at the input's own index) and ANYONECANPAY to
    input 0 only. Every output after 0 and every added input is therefore free:

      * a tower (or a rescuer) appends its own UTXO as input 1 and rewrites
        output 1 as its change - attach_tower_fee_with_change() - so the fee
        is paid without burning the whole UTXO (the old ANYONECANPAY|ALL
        build_cancel had one output, committed to all of them, and every sat
        of the tower UTXO went to the fee);
      * anchor=True appends output 1 = 0-sat P2A anchor. With base_fee_sats=0
        that is the 0-fee ephemeral-dust parent of a 1P1C CPFP package that
        self_rescue_cancel() pulls with the cold/backup wallet alone.

    The sequence defaults to RBF_SEQUENCE (0xFFFFFFFD): BIP-68 off (the cold
    leaf has no CSV) and BIP-125 opt-in, so a higher-fee tower/rescuer version
    replaces a lower one.

    hash_type: None means SIGHASH_SINGLE|ANYONECANPAY (0x83) for a 0-fee
    cancel and SIGHASH_ALL|ANYONECANPAY (0x81) for one that embeds a fee
    (base_fee_sats > 0). A 0x83 cancel with an embedded fee is a bearer
    coupon for that fee - whoever holds the signed transaction can add its own
    input and an output 1 that takes the embedded fee back, and the cold
    signature stays valid (measured on Core 32.1: the old 100 sat/vB rung,
    13,700 sat, became a 0.1 sat/vB cancel plus 13,676 sat to the holder, and
    mined). 0x81 fixes the output set, so anyone may still add fee inputs but
    nobody can take fee out. Pass hash_type=0x83 explicitly to get the old
    behaviour.

    A fee-paying cancel whose cold output is below the 330-sat P2TR dust limit
    is refused here: Core 32.1 rejects it with `dust` (measured: 330 relays,
    329 does not; regtest_e2e_ladder.py L6).
    """
    note = note or dep.get("note") or NOTE
    cold_sk = cold_sk or KEYS.cold
    if hash_type is None:
        hash_type = SIGHASH_SINGLE_ANYONECANPAY if base_fee_sats == 0 else (B.SIGHASH_ALL | B.SIGHASH_ANYONECANPAY)
    if hash_type not in (SIGHASH_SINGLE_ANYONECANPAY, B.SIGHASH_ALL | B.SIGHASH_ANYONECANPAY):
        raise ValueError("cancel hash_type must be 0x83 or 0x81")
    if base_fee_sats < 0:
        raise ValueError("base_fee_sats cannot be negative")
    if anchor and base_fee_sats != 0:
        raise ValueError("a 0-sat P2A anchor is only standard as ephemeral dust on a 0-fee parent")
    if dest_spk is None:
        dest_key, _ = B.taproot_tweak(KEYS.pk(cold_sk), None)
        dest_spk = B.p2tr_scriptpubkey(dest_key)
    if base_fee_sats >= dep["note_value"]:
        raise ValueError("base_fee_sats eats the whole note")
    if base_fee_sats > 0 and dep["note_value"] - base_fee_sats < P2TR_DUST_SAT:
        raise ValueError(
            "fee-paying cancel would leave %d sat to cold, below the %d-sat P2TR dust limit"
            % (dep["note_value"] - base_fee_sats, P2TR_DUST_SAT))
    outs = [B.TxOut(dep["note_value"] - base_fee_sats, bytes(dest_spk))]
    if anchor:
        outs.append(B.TxOut(0, B.p2a_spk()))
    cancel = spend_one(dep["tx"], 0, outs, sequence=sequence, version=version)
    prevs = [B.TxOut(dep["note_value"], note.spk)]
    ht = hash_type
    sig = sign_tapscript_leaf(cancel, 0, prevs, cold_sk, note.leaves[1], hash_type=ht)
    cancel.inputs[0].witness = note.witness_cold(sig, ht)
    cancel._prevouts = prevs
    return cancel


def attach_tower_fee_with_change(single_cancel_tx: B.Tx, tower_utxo, fee_sats: int,
                                 tower_change_spk: bytes, tower_sk: bytes | None = None,
                                 sequence: int | None = None) -> tuple[B.Tx, list[B.TxOut]]:
    """Attach a tower's (or rescuer's) UTXO to a SIGHASH_SINGLE|ANYONECANPAY
    cancel and return the unspent remainder to output 1 as change.

    single_cancel_tx: built by build_single_cancel. Its input 0 witness is the
        cold signature with hash type 0x83, copied byte for byte.
    tower_utxo: {txid, vout, value, spk} (txid in internal byte order or a
        hex string) or (txid, vout, TxOut).
    fee_sats: the fee this attachment pays. It is the whole fee of the result
        when the cancel carries no embedded fee; output 1 gets
        tower_utxo.value - fee_sats back, so only fee_sats is spent, not the
        UTXO's full value.
    tower_change_spk: the scriptPubKey that receives the change.
    tower_sk: if given, signs input 1 (key-path SIGHASH_ALL). It must own
        tower_utxo.spk.

    Output 0 is copied unchanged; SINGLE commits the cold signature to it.
    Output 1 is whatever change the tower chose - SINGLE does not commit to
    outputs after index 0, so replacing the cancel's old output 1 (the unused
    0-sat anchor, or nothing) leaves the cold signature valid.
    """
    if len(single_cancel_tx.inputs) < 1 or not single_cancel_tx.inputs[0].witness:
        raise ValueError("single_cancel_tx has no signed note input")
    sig0 = single_cancel_tx.inputs[0].witness[0]
    if len(sig0) != 65 or sig0[-1] != SIGHASH_SINGLE_ANYONECANPAY:
        raise ValueError("the note input must carry a SIGHASH_SINGLE|ANYONECANPAY (0x83) signature")
    txid, vout, value, spk = _utxo_parts(tower_utxo)
    fee_sats = int(fee_sats)
    if fee_sats <= 0:
        raise ValueError("fee_sats must be positive")
    change = value - fee_sats
    if change < P2TR_DUST_SAT:
        raise ValueError("tower change %d sat is below the %d-sat P2TR dust limit"
                         % (change, P2TR_DUST_SAT))
    if tower_sk is not None:
        if _p2tr_key_spk(tower_sk) != spk:
            raise ValueError("tower_sk does not match tower_utxo's key-path P2TR script")
    note_in = single_cancel_tx.inputs[0]
    out0 = single_cancel_tx.outputs[0]
    seq1 = note_in.sequence if sequence is None else sequence
    tx = B.Tx(
        version=single_cancel_tx.version,
        locktime=single_cancel_tx.locktime,
        inputs=[B.TxIn(note_in.prev_txid, note_in.prev_vout, b"", note_in.sequence),
                B.TxIn(txid, vout, b"", seq1)],
        outputs=[B.TxOut(out0.value, out0.script_pubkey),
                 B.TxOut(change, bytes(tower_change_spk))],
    )
    tx.inputs[0].witness = list(single_cancel_tx.inputs[0].witness)
    prevs = [single_cancel_tx._prevouts[0], B.TxOut(value, spk)]
    if tower_sk is not None:
        tx.inputs[1].witness = [sign_keypath(tx, 1, prevs, tower_sk, hash_type=B.SIGHASH_ALL)]
    tx._prevouts = prevs
    return tx, prevs


def build_tiered_cancels(dep, fee_rates=(1, 5, 20, 100), note: "VaultNote | None" = None,
                         dest_spk: bytes | None = None, sequence: int = RBF_SEQUENCE,
                         cold_sk: bytes | None = None,
                         hash_type: int = B.SIGHASH_ALL | B.SIGHASH_ANYONECANPAY) -> list[dict]:
    """A ladder of pre-signed cancels, one per fee rate (sat/vB).

    Each rung is a full 1-in/1-out cancel signed at deposit time over the same
    note outpoint with nSequence 0xFFFFFFFD. Only one can confirm; a higher
    rung replaces a lower one in the mempool, so when the towers are
    unreachable the cold/backup wallet can walk the ladder up without the cold
    key being online.

    Fee per rung = ladder_rung_fee(rate) = ceil(rate * 138) + 14 sat, not
    ceil(rate * 137): on Core 32.1 a replacement must pay the old fee plus
    incrementalrelayfee (0.1 sat/vB) times its own vsize, so a 137-vB rung
    paying the same nominal rate as a 138-vB thief does NOT replace it
    (measured: a 20 sat/vB rung of 2,740 sat fails against a 2,760-sat thief;
    the minimum is 2,774 sat; regtest_e2e_ladder.py). The +14 sat buffer makes
    each rung beat a thief at that same rate: 1/5/15/50/150/500 sat/vB =
    152/704/2084/6914/20714/69014 sat.

    Rungs are signed SIGHASH_ALL|ANYONECANPAY (0x81) by default, not 0x83.
    With 0x83 the embedded fee is not bound to the miner: whoever holds a rung
    can append input 1 + output 1 and keep the rung's fee (measured on Core
    32.1). 0x81 keeps the size (137 vB) and the "anyone can add a fee input"
    property, and removes the capture. hash_type=0x83 restores the old ladder.
    """
    out = []
    for rate in fee_rates:
        rate = float(rate)
        if rate <= 0:
            raise ValueError("fee_rates must be positive")
        fee = ladder_rung_fee(rate)
        tx = None
        for _ in range(5):
            tx = build_single_cancel(dep, base_fee_sats=fee, sequence=sequence, note=note,
                                     dest_spk=dest_spk, cold_sk=cold_sk, anchor=False,
                                     hash_type=hash_type)
            need = ladder_rung_fee(rate, vsize=tx.vsize())
            if need == fee:
                break
            fee = need
        thief_fee = max(1, int(math.ceil(rate * THIEF_HOT_VSIZE)))
        out.append({"fee_rate": rate, "fee_sats": fee, "vsize": tx.vsize(),
                    "weight": tx.weight(),
                    "effective_feerate": fee / tx.vsize(), "tx": tx,
                    "thief_same_rate_fee_sats": thief_fee,
                    "min_replace_same_rate_thief": min_replacement_fee(
                        thief_fee, THIEF_HOT_WEIGHT, RUNG_WEIGHT, tx.vsize()),
                    "replaces_same_rate_thief": fee >= min_replacement_fee(
                        thief_fee, THIEF_HOT_WEIGHT, RUNG_WEIGHT, tx.vsize()),
                    "prevouts": tx._prevouts, "self_verify": B.verify_p2tr(tx, 0, tx._prevouts)})
    return out


def self_rescue_cancel(dep, backup_utxo, fee_sats: int, backup_sk: bytes,
                       note: "VaultNote | None" = None, dest_spk: bytes | None = None,
                       cold_sk: bytes | None = None, change_spk: bytes | None = None) -> dict:
    """No tower is up: the cold/backup wallet pushes its own cancel as a 1P1C
    package and pays the fee from its own UTXO through the P2A anchor.

    Parent (cancel): v3, input 0 note cold leaf signed SIGHASH_SINGLE|
        ANYONECANPAY with 0 base fee, output 0 = cold return (full note value),
        output 1 = 0-sat P2A anchor (ephemeral dust; valid only in a package
        whose child spends it).
    Child: v3, input 0 = the anchor (empty witness, 41 vB), input 1 = the
        backup wallet's UTXO, output 0 = change back to the backup wallet.
        fee_sats is the whole package fee.

    Returns {cancel, child, prevs_cancel, prevs_child, fee_sats,
             package_vsize, feerate, change}.
    """
    txid, vout, value, spk = _utxo_parts(backup_utxo)
    fee_sats = int(fee_sats)
    if fee_sats <= 0:
        raise ValueError("fee_sats must be positive")
    change = value - fee_sats
    if change < P2TR_DUST_SAT:
        raise ValueError("backup change %d sat is below the %d-sat P2TR dust limit"
                         % (change, P2TR_DUST_SAT))
    if _p2tr_key_spk(backup_sk) != spk:
        raise ValueError("backup_sk does not match backup_utxo's key-path P2TR script")
    cancel = build_single_cancel(dep, base_fee_sats=0, note=note, dest_spk=dest_spk,
                                 anchor=True, cold_sk=cold_sk)
    if change_spk is None:
        change_spk = _p2tr_key_spk(backup_sk)
    child = B.Tx(
        version=3, locktime=0,
        inputs=[B.TxIn(cancel.txid(), 1, b"", 0xFFFFFFFF),
                B.TxIn(txid, vout, b"", 0xFFFFFFFF)],
        outputs=[B.TxOut(change, bytes(change_spk))],
    )
    prevs_child = [B.TxOut(0, B.p2a_spk()), B.TxOut(value, spk)]
    child.inputs[0].witness = []
    child.inputs[1].witness = [sign_keypath(child, 1, prevs_child, backup_sk, hash_type=B.SIGHASH_ALL)]
    child._prevouts = prevs_child
    if child.vsize() > 1_000:
        raise ValueError("TRUC child over 1000 vB")
    package_vsize = cancel.vsize() + child.vsize()
    return {
        "cancel": cancel,
        "child": child,
        "prevs_cancel": cancel._prevouts,
        "prevs_child": prevs_child,
        "fee_sats": fee_sats,
        "package_vsize": package_vsize,
        "feerate": fee_sats / package_vsize,
        "change": change,
        "change_spk": bytes(change_spk),
        "cancel_self_verify": B.verify_p2tr(cancel, 0, cancel._prevouts),
        "child_self_verify": B.verify_p2tr(child, 1, prevs_child),
    }


def build_keypath_cancel(dep, fee_sats: int = 500, sequence: int = RBF_SEQUENCE,
                         note: "VaultNote | None" = None, cold_sk: bytes | None = None,
                         dest_spk: bytes | None = None,
                         hash_type: int = B.SIGHASH_DEFAULT) -> B.Tx:
    """The light 1-in/1-out key-path cancel (444 WU = 111 vB).

    Only a note built with keypath_key=<the cold public key> has this path.
    The internal key is then the cold key (not NUMS), so the cold wallet
    sweeps / cancels through the key path without a script or control block:
    one 64-byte signature, no anchor output. The hot-key thief still cannot
    use the key path and must pay for the delayed hot leaf, which is why f*
    drops (111/138 = 0.804 for 1-of-1, 111/163 = 0.681 for 2-of-2,
    111/188 = 0.590 for 3-of-3; 111/187 = 0.594 if the thief signs
    with SIGHASH_DEFAULT, which saves 3 WU on three signatures).

    f* only describes a race in which the cancel's fee can still be chosen
    out of the note at broadcast time, i.e. the cold key is online to sign
    it then. A pre-signed key-path cancel has its fee fixed at signing time.
    """
    note = note or dep.get("note") or NOTE
    cold_sk = cold_sk or KEYS.cold
    if note.keypath_key is None or note.keypath_key != KEYS.pk(cold_sk):
        raise ValueError("this note has no cold key path (internal key is not the cold key)")
    if fee_sats < 0 or fee_sats >= dep["note_value"]:
        raise ValueError("bad fee_sats")
    if dest_spk is None:
        dest_key, _ = B.taproot_tweak(KEYS.pk(cold_sk), None)
        dest_spk = B.p2tr_scriptpubkey(dest_key)
    tx = spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - fee_sats, bytes(dest_spk))],
                   sequence=sequence, version=3)
    prevs = [B.TxOut(dep["note_value"], note.spk)]
    sig = sign_keypath(tx, 0, prevs, cold_sk, merkle_root=note.root, hash_type=hash_type)
    tx.inputs[0].witness = [sig]
    tx._prevouts = prevs
    return tx


# ======================================================================================
# 7. S1: hot key leak, and an attempt to take the delayed-hot path
# ======================================================================================


def scenario_hotkey_leak():
    hr("S1. Hot key leaked -> delayed-hot spend attempt (real BIP-68 decision)")
    dep = build_deposit()
    H_dep = 800_000  # height the note confirmed at
    note_prev = [B.TxOut(dep["note_value"], NOTE.spk)]

    thief_key, _ = B.taproot_tweak(KEYS.pk(KEYS.hot), None)
    thief_spk = B.p2tr_scriptpubkey(thief_key)
    steal = spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 2_000, thief_spk)], sequence=D_DELAY, version=2)
    sig = sign_tapscript_leaf(steal, 0, note_prev, KEYS.hot, NOTE.leaves[0])
    steal.inputs[0].witness = NOTE.witness_hot(sig)
    steal._prevouts = note_prev

    # 1) Is the signature itself valid? Holding the hot key always suffices.
    sig_valid = B.verify_p2tr(steal, 0, note_prev)

    # 2) Mempool acceptance at each chain height (BIP-68)
    rows = []
    for h in (H_dep, H_dep + 1, H_dep + 100, H_dep + 143, H_dep + 144):
        ok, why = csv_ok(steal, 0, H_dep, h)
        rows.append({"height": h, "blocks_since_deposit": h - H_dep, "relayable": ok, "why": why})

    # 3) Measured vbytes: the delayed path against the cancel
    steal_vb = steal.vsize()
    cancel = build_cancel(dep, fee_sats=500)
    cancel_vb = cancel.vsize()

    # 4) Fee race: at equal total fee, feerate is inverse in vbytes
    f_star = cancel_vb / steal_vb

    print(f"  theft tx signature valid (hot key held): {sig_valid}")
    for r in rows:
        print(f"    height {r['height']} (+{r['blocks_since_deposit']:>3}) relayable={r['relayable']}  {r['why']}")
    print(f"  measured vB: theft (delayed) {steal_vb} / cancel (cold) {cancel_vb}")
    print(f"  multiple f* the cancel needs at equal total fee = {f_star:.3f}"
              f"  (f* > 1 means total fee alone can never win)")

    RESULTS["scenarios"].append(
        {
            "id": "S1_hotkey_leak",
            "signature_valid_with_hotkey": sig_valid,
            "relay_by_height": rows,
            "vsize_thief": steal_vb,
            "vsize_cancel": cancel_vb,
            "f_star": f_star,
            "note": "The hot key holder can always produce a delayed-path signature, but BIP-68 keeps it out of the mempool until D blocks have passed.",
        }
    )
    return dep, steal, cancel


# ======================================================================================
# 8. S2: preemptive sweep. The delay buys time to move coins early; it
# does not buy time to react.
# ======================================================================================


def scenario_preemption():
    hr("S2. Preemptive sweep: the window closes only while refresh interval < D (W = D - interval)")
    rows = []
    for interval in (36, 72, 96, 144, 216, 504):
        W = D_DELAY - interval  # negative means the note is already mature
        rows.append(
            {
                "refresh_interval_blocks": interval,
                "refresh_per_year": round(52560 / interval, 1),
                "window_W_blocks": W,
                "window_days": round(W * 10 / 1440, 2),
                "verdict": "SAFE (preemption possible)" if W > 0 else ("BOUNDARY (same-block race)" if W == 0 else "UNSAFE (note already mature)"),
            }
        )
    table = []
    for p_down_per_block in (1e-5, 1e-4, 1e-3):
        for W in (0, 36, 72, 144, 1008):
            p = 0.0 if W == 0 else 1 - (1 - p_down_per_block) ** W
            table.append({"p_down_per_block": p_down_per_block, "W": W, "annual_theft_prob": p})
    print("  Exposure window per refresh interval:")
    for r in rows:
        print(
            f"    interval={r['refresh_interval_blocks']:>4} blocks"
                        f" ({r['refresh_interval_blocks']*10/60:>5.1f} h) -> W={r['window_W_blocks']:>5} blocks"
                        f" ({r['window_days']:>6} d), {r['refresh_per_year']:>5} refreshes/yr  {r['verdict']}"
        )
    print("  Service availability -> annualised theft probability (needs W consecutive down blocks):")
    for r in table:
        print(f"    p_down/block={r['p_down_per_block']:<9} W={r['W']:>4} → {r['annual_theft_prob']:.3g}")
    RESULTS["scenarios"].append({"id": "S2_preemption", "intervals": rows, "availability_table": table})
    return rows


# ======================================================================================
# 9. S3: pinning, before and after TRUC (policy simulator)
# ======================================================================================

# Policy constants of the model below. These are the PRE-31 defaults
# (Core <= 29 for the feerate, Core <= 30 for the limits). Bitcoin
# Core 30.0 lowered -minrelaytxfee and -incrementalrelayfee to 0.1 sat/vB, and
# 31.0 replaced the ancestor/descendant limits with cluster limits (64 tx,
# 101 kvB), removed the CPFP carve-out and judges RBF by the feerate diagram
# (doc/release-notes/release-notes-30.0.md, -31.0.md). The simulator is kept
# as a model of the old rules; what Core 32.1 actually does is measured on a
# node in regtest_e2e_extra.py (X3) and in the post-maturity fee measurements.
MAX_ANCESTORS = 25        # Core <= 30; deprecated in 31 (wallet-only)
MAX_DESCENDANTS = 25      # Core <= 30; deprecated in 31
DESCENDANT_SIZE_LIMIT = 101_000  # vB; Core 31+: cluster size limit 101 kvB
MIN_RELAY_FEERATE = 1.0  # sat/vB; Core 30+: 0.1 sat/vB
CORE32_MIN_RELAY_FEERATE = 0.1   # sat/vB, policy.h DEFAULT_MIN_RELAY_TX_FEE = 100 sat/kvB
CORE32_CLUSTER_COUNT = 64        # policy.h DEFAULT_CLUSTER_LIMIT
CORE32_CLUSTER_KVB = 101         # policy.h DEFAULT_CLUSTER_SIZE_LIMIT_KVB
TRUC_ANCESTOR_LIMIT = 2
TRUC_DESCENDANT_LIMIT = 2
TRUC_MAX_VSIZE = 10_000
TRUC_CHILD_MAX_VSIZE = 1_000
ANCHOR_DUST = 240


class Mempool:
    """A small policy simulator. TRUC is the switch."""
    def __init__(self, truc: bool):
        self.truc = truc
        self.txs: dict[str, dict] = {}
        self._pkg_mode = False

    def add(self, txid: str, vsize: int, fee: int, parents: list[str], version: int = 2) -> tuple[bool, str]:
        if vsize > 400_000:
            return False, "oversize"
        feerate = fee / vsize
        # collect ancestors and descendants
        anc = set()
        stack = list(parents)
        while stack:
            p = stack.pop()
            if p in self.txs and p not in anc:
                anc.add(p)
                stack.extend(self.txs[p]["parents"])
        total_vb = vsize + sum(self.txs[a]["vsize"] for a in anc)
        total_fee = fee + sum(self.txs[a]["fee"] for a in anc)
        # minimum relay fee
        if feerate < MIN_RELAY_FEERATE:
            if self._pkg_mode and self.truc and version == 3:
                pass  # the package-level feerate check already passed
            elif self.truc and version == 3:
                # TRUC: accept when the package clears the minimum feerate
                if total_fee / total_vb < MIN_RELAY_FEERATE:
                    return False, f"min relay (package feerate {total_fee/total_vb:.2f})"
            else:
                return False, f"min relay ({feerate:.2f} sat/vB)"
        # ancestor count
        limit = TRUC_ANCESTOR_LIMIT if (self.truc and version == 3) else MAX_ANCESTORS
        if len(anc) + 1 > limit:
            return False, f"too many ancestors ({len(anc)+1}>{limit})"
        # descendant count and size, checked from the parent side. TRUC allows
        # sibling eviction in place of a rejection.
        evicted = []
        for p in anc:
            desc = self._descendants(p) | {txid}
            dlimit = TRUC_DESCENDANT_LIMIT if (self.truc and self.txs[p]["version"] == 3) else MAX_DESCENDANTS
            if len(desc) + 1 > dlimit:
                # sibling eviction: exactly one existing child, and the new child pays
                # a higher absolute fee
                kids = [t for t, d in self.txs.items() if p in d["parents"]]
                if self.truc and len(kids) == 1 and fee > self.txs[kids[0]]["fee"]:
                    evicted.append(kids[0])
                else:
                    return False, f"too many descendants at {p[:8]} ({len(desc)+1}>{dlimit})" + (
                        " [sibling eviction failed: fee too low]" if self.truc else ""
                    )
            dsize = vsize + sum(self.txs[d]["vsize"] for d in self._descendants(p))
            if dsize > DESCENDANT_SIZE_LIMIT:
                return False, f"descendant size limit at {p[:8]} ({dsize}>{DESCENDANT_SIZE_LIMIT})"
        # TRUC topology rules
        if self.truc and version == 3:
            for p in parents:
                if p in self.txs and self.txs[p]["version"] != 3:
                    return False, "v3 child of non-v3 parent"
            if vsize > (TRUC_CHILD_MAX_VSIZE if anc else TRUC_MAX_VSIZE):
                return False, "v3 size limit"
        for e in evicted:
            self.txs.pop(e, None)
        self.txs[txid] = {"vsize": vsize, "fee": fee, "parents": parents, "version": version}
        return True, ("ok (sibling evicted: " + ",".join(evicted) + ")") if evicted else "ok"

    def add_package(self, pkg: list[tuple[str, int, int, list[str], int]]) -> bool:
        """1P1C package acceptance: the minimum relay fee is judged on parent
                plus child."""
        total_vb = sum(p[1] for p in pkg)
        total_fee = sum(p[2] for p in pkg)
        if total_fee / total_vb < MIN_RELAY_FEERATE:
            return False
        self._pkg_mode = True
        ok_all = True
        try:
            for (txid, vsize, fee, parents, version) in pkg:
                ok, why = self.add(txid, vsize, fee, parents, version)
                ok_all = ok_all and ok
        finally:
            self._pkg_mode = False
        return ok_all

    def _descendants(self, txid: str) -> set[str]:
        out = set()
        for t, d in self.txs.items():
            if txid in d["parents"]:
                out.add(t)
                out |= self._descendants(t)
        return out


# One price for every dollar figure in this file. It is an assumption, not a
# measurement: update it and the date together, or quote sats only.
BTC_USD = 43_899.0
# CoinGecko reading at 18:33 UTC on 2026-12-05 (BTC fell 11.95% that day);
# not a 2026-12-16 close (CoinMarketCap's 12-16 close was $43,981.74).
BTC_USD_DATE = "2026-12-05"


def scenario_pinning():
    hr("S3. Pinning: what a third party pays to block the cancel with a child, before and after TRUC")
    # NOTE (review 2026-12-16): this models a child attached to an unvault-style
    # parent with the pre-cluster limits (25 ancestors/descendants, 101 kvB).
    # Bitcoin Core 31+ uses cluster limits (64 tx / 101 kvB) and has no CPFP
    # carve-out. And in BX-Vault the race is between two spends of the same
    # note: the thief's v2 hot spend is not TRUC, so its descendants are not
    # bounded by the TRUC rules.
    btc_price = BTC_USD
    V = NOTE_VALUE  # the whole note
    CANCEL_FEERATE = 50.0
    cancel_fee = int(137 * CANCEL_FEERATE)

    def run(truc: bool, pin_fee: int):
        """The attacker pins first, then the defender's cancel arrives. Returns
                whether the cancel survived, and the reason."""
        mp = Mempool(truc=truc)
        out = {"truc": truc, "pin_fee": pin_fee}
        if truc:
            # The attacker submits a [0-fee v3 parent, pin child] package, which
            # clears the minimum relay fee as a package.
            ok = mp.add_package([("unvault", 160, 0, [], 3), ("pin", 1000, pin_fee, ["unvault"], 3)])
            out["attack_package_accepted"] = ok
        else:
            ok1, _ = mp.add("unvault", 160, 800, [], version=2)
            ok2, _ = mp.add("pin", 1000, pin_fee, ["unvault"], version=2)
            out["attack_package_accepted"] = ok1 and ok2
        # Without TRUC the attacker keeps filling descendant slots with more
        # children.
        extra = 0
        if not truc:
            for i in range(24):
                ok, why = mp.add(f"pinx{i}", 1000, 1000, ["unvault"], version=2)
                if ok:
                    extra += 1
                else:
                    break
        out["extra_pins"] = extra
        # The cancel: with TRUC it replaces the pin through sibling eviction.
        ok, why = mp.add("cancel", 137, cancel_fee, ["unvault"], version=3 if truc else 2)
        out["cancel_accepted"] = ok
        out["cancel_reason"] = why
        out["pin_cost_to_block_sats"] = (pin_fee + extra * 1000) if not ok else None
        return out

    rows = []
    for truc in (False, True):
        for pin_fee in (2000, 6850, 100_000, V // 2, V + 1):
            rows.append(run(truc, pin_fee))
    print(f"  (cancel fee basis: {int(137*CANCEL_FEERATE):,} sat = {CANCEL_FEERATE:.0f} sat/vB x 137 vB, note value {V:,} sats)")
    print(f"  {'TRUC':<6}{'pin fee':<12}{'atk pkg':<10}{'extra':<7}{'cancel':<9}{'block cost':<14}reason")
    for r in rows:
        print(
            f"  {str(r['truc']):<6}{r['pin_fee']:<12,}{str(r['attack_package_accepted']):<10}{r['extra_pins']:<7}{str(r['cancel_accepted']):<9}"
            f"{(str(r['pin_cost_to_block_sats']) if r['pin_cost_to_block_sats'] else '-'):<14}{r['cancel_reason']}"
        )

    pre = next(r for r in rows if r["truc"] is False and r["pin_fee"] == 2000)
    post_small = next(r for r in rows if r["truc"] is True and r["pin_fee"] == 2000)
    post_mid = next(r for r in rows if r["truc"] is True and r["pin_fee"] == 100_000)
    post_max = next(r for r in rows if r["truc"] is True and r["pin_fee"] == V + 1)
    print("\n  The numbers that matter:")
    print(
        f"  - Before TRUC: a 2,000 sat pin plus 23 extra children (23,000 sat) ="
                f" {pre['pin_cost_to_block_sats']:,} sat "
        f"(~${pre['pin_cost_to_block_sats']/1e8*btc_price:.2f}) is enough to have the cancel"
                f" rejected, and the defender has no way round it."
        f" Attack cost / target = 1:{V/pre['pin_cost_to_block_sats']:.0f}"
    )
    print(
        f"  - After TRUC: the blocking threshold is 'pin fee >= cancel fee'. A"
                f" 2,000 sat pin loses to sibling eviction (cancel accepts={post_small['cancel_accepted']}). "
        f"The defender can raise the cancel fee up to the whole note ({V:,} sat),"
                f" so blocking now needs a pin fee above {V:,} sat."
    )
    print(
        f"  - So the real pin cost moves from {pre['pin_cost_to_block_sats']:,} sat"
                f" (${pre['pin_cost_to_block_sats']/1e8*btc_price:.0f}) to "
        f"{V+1:,} sat (${(V+1)/1e8*btc_price:,.0f}), about {(V+1)/pre['pin_cost_to_block_sats']:.0f}x. "
        f"And that money leaves the attacker's own pocket, unrecovered."
    )
    print(
        "  - TRUC turns a pinning attack that cost $10 of someone else's"
                " money into one that burns the attacker's own.\n"
        "    It does not touch the thief's fee race (S1); only preemptive"
                " sweeping (S2) addresses that. Keep the two apart."
    )
    RESULTS["scenarios"].append(
        {
            "id": "S3_pinning",
            "note_value_sats": V,
            "cancel_fee_sats": cancel_fee,
            "rows": rows,
            "pin_cost_pre_truc_sats": pre["pin_cost_to_block_sats"],
            "pin_cost_post_truc_sats": V + 1,
            "verdict": "TRUC raises the cost of third-party descendant and sibling pinning from 23,000 sat (~$10) to the full note value. A post-theft fee race is a separate threat, answered only by preemptive sweeping.",
        }
    )
    return rows


# ======================================================================================
# 10. S4: enforcing the voucher float cap
# ======================================================================================


class FloatPolicy:
    """The cap on what the hot wallet can spend: an invariant at deposit
        time and a check at spend time. Fails closed."""

    def __init__(self, note_value: int, bps: int = FLOAT_CAP_BPS):
        self.note_value = note_value
        self.cap = note_value * bps // 10_000
        self.issued: list[int] = []

    def issue(self, amount: int) -> None:
        if amount <= 0:
            raise ValueError("amount must be > 0")
        if sum(self.issued) + amount > self.cap:
            raise PermissionError(
                f"float cap exceeded: {sum(self.issued)+amount} > {self.cap} (={self.cap/self.note_value*100:.2f}%)"
            )
        self.issued.append(amount)

    def spend_check(self, amount: int) -> bool:
        return amount <= sum(self.issued)


def scenario_float_cap():
    hr("S4. Enforcing the voucher float cap (maximum loss on hot key theft = the float)")
    dep = build_deposit()
    pol = FloatPolicy(dep["note_value"])
    for _ in range(dep["n_vouchers"]):
        pol.issue(dep["voucher_each"])
    rows = []
    for attempt in (50_000, 50_000, 1_000_000, 5_000_000):
        try:
            pol.issue(attempt)
            rows.append({"attempt": attempt, "result": "issued"})
        except PermissionError as e:
            rows.append({"attempt": attempt, "result": "BLOCKED", "reason": str(e)})
    print(f"  note {dep['note_value']:,} sats, cap {dep['cap']:,} sats (1.00%), issued {sum(pol.issued):,} sats")
    for r in rows:
        print(f"    +{r['attempt']:>10,} sats → {r['result']} {r.get('reason','')}")
    # Spend-time checks: attempts to move more than the float
    print(f"  spend check: 1,000,000 sats -> {pol.spend_check(1_000_000)} (over the cap)")
    print(f"  spend check: {sum(pol.issued):,} sats -> {pol.spend_check(sum(pol.issued))} (within the cap)")
    RESULTS["scenarios"].append(
        {
            "id": "S4_float_cap",
            "note_value": dep["note_value"],
            "cap_sats": dep["cap"],
            "issued_sats": sum(pol.issued),
            "attempts": rows,
        }
    )
    return dep, pol


# ======================================================================================
# 11. The full signing chain: deposit -> cancel -> cancel with a tower fee
# input -> voucher spend -> preemptive sweep
# ======================================================================================


def scenario_full_chain():
    hr("S5. End to end signature verification (deposit -> cancel -> tower fee input -> voucher spend -> sweep)")
    dep = build_deposit()
    sizes = []

    # (a) verify the deposit itself, user key path
    ok_dep = B.verify_p2tr(dep["tx"], 0, dep["tx"]._prevouts)
    sizes.append({"tx": "deposit(v3, 1in/Nout)", "vsize": dep["tx"].vsize(), "vbytes": dep["tx"].vsize(), "verified": ok_dep})

    # (b) the pre-signed cancel: the step where only a signature is prepared
    cancel_plain = build_cancel(dep, fee_sats=500)
    ok_c1 = B.verify_p2tr(cancel_plain, 0, cancel_plain._prevouts)
    cold_sig = cancel_plain.inputs[0].witness[0]

    # (c) the tower attaches its own UTXO to raise the fee. Does the cold
    # signature stay valid?
    tower_utxo = B.TxOut(20_000, B.p2tr_scriptpubkey(B.taproot_tweak(KEYS.pk(KEYS.fees[0]), None)[0]))
    cancel_bumped = build_cancel(dep, fee_sats=500, tower_fee_inputs=[(tower_utxo, KEYS.fees[0])])
    ok_c2 = B.verify_p2tr(cancel_bumped, 0, cancel_bumped._prevouts)
    ok_c3 = B.verify_p2tr(cancel_bumped, 1, cancel_bumped._prevouts)
    sig_unchanged = cancel_bumped.inputs[0].witness[0] == cold_sig
    sizes.append({"tx": "cancel (cold leaf, 1in/1out)", "vsize": cancel_plain.vsize(), "verified": ok_c1})
    sizes.append(
        {
            "tx": "cancel + tower fee input (2in/1out)",
            "vsize": cancel_bumped.vsize(),
            "verified": ok_c2 and ok_c3,
            "cold_sig_unchanged": sig_unchanged,
            "fee_bumped_sats": tower_utxo.value,
            "feerate_sat_vb": round((500 + tower_utxo.value) / cancel_bumped.vsize(), 1),
        }
    )

    # (d) voucher (float) spend: hot key alone, no delay
    v = voucher_entries(dep)[0]
    vprev = [B.TxOut(v[1], VOUCHER_SPK)]
    hot_dest = B.p2tr_scriptpubkey(B.taproot_tweak(KEYS.pk(k("merchant")), None)[0])
    vtx = spend_one(dep["tx"], v[0], [B.TxOut(v[1] - 300, hot_dest)], sequence=0xFFFFFFFF, version=3)
    vsig = sign_tapscript_leaf(vtx, 0, vprev, KEYS.hot, VOUCHER_LEAF)
    vtx.inputs[0].witness = [vsig + b"\x01", VOUCHER_SCRIPT, VOUCHER_CTRL]
    ok_v = B.verify_p2tr(vtx, 0, vprev)
    sizes.append({"tx": "voucher spend (hot, immediate)", "vsize": vtx.vsize(), "verified": ok_v})

    # (e) preemptive sweep: the cold key moves the note to the next note.
    # Note (review): every refresh needs a COLD signature, so a 12-hour
    # refresh schedule means the cold key signs twice a day unless a chain of
    # refreshes is pre-signed (see the review report, section on refresh).
    note_prev = [B.TxOut(dep["note_value"], NOTE.spk)]
    sweep = spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 300, NOTE.spk)], sequence=0xFFFFFFFF, version=3)
    s_sig = sign_tapscript_leaf(sweep, 0, note_prev, KEYS.cold, NOTE.leaves[1])
    sweep.inputs[0].witness = NOTE.witness_cold(s_sig)
    sweep._prevouts = note_prev
    ok_s = B.verify_p2tr(sweep, 0, note_prev)
    sizes.append({"tx": "sweep / refresh (cold -> new note)", "vsize": sweep.vsize(), "verified": ok_s})

    # (f) ordinary use of the delayed-hot path, once CSV is satisfied
    H_dep = 800_000
    dspend = spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 1_000, hot_dest)], sequence=D_DELAY, version=2)
    dsig = sign_tapscript_leaf(dspend, 0, note_prev, KEYS.hot, NOTE.leaves[0])
    dspend.inputs[0].witness = NOTE.witness_hot(dsig)
    ok_d = B.verify_p2tr(dspend, 0, note_prev)
    ok_time, why = csv_ok(dspend, 0, H_dep, H_dep + D_DELAY)
    sizes.append({"tx": "hot delayed spend (CSV satisfied)", "vsize": dspend.vsize(), "verified": ok_d, "csv": why})

    for s in sizes:
        print(f"  {s['tx']:<38} {s['vsize']:>5} vB  verify={s['verified']}  {s.get('csv','')}{s.get('reason','')}")
    print(f"  cold signature unchanged after the fee bump: {sig_unchanged}"
              f" -> a zero-fee pre-signed cancel can be distributed and revived by a tower")
    RESULTS["tx_sizes"] = sizes
    RESULTS["scenarios"].append({"id": "S5_full_chain", "all_verified": all(s["verified"] for s in sizes), "sizes": sizes})
    return dep, sizes


# ======================================================================================
# 11b. S7. Refresh (sweep) cost. This is the operating cost of the
# delayed-hot mode and nothing else.
# ======================================================================================


def scenario_refresh_cost():
    hr("S7. Refresh cost: annual on-chain cost per note, by mode")
    btc = BTC_USD  # assumption, see BTC_USD_DATE
    sat_usd = btc / 1e8
    # One sweep is one note input plus one new note output: 137 vB, measured
    # in S5. Batching does not reduce it, because each note still needs its
    # own input and output.
    per_refresh_vb = 137
    rows = []
    for D_days, interval_h in ((1, 12), (7, 84), (14, 168), (30, 360)):
        n_yr = 365 * 24 / interval_h
        vb_yr = n_yr * per_refresh_vb
        W_h = D_days * 24 - interval_h
        for feerate in (1, 2, 10, 50):
            cost = vb_yr * feerate * sat_usd
            rows.append(
                {
                    "D_days": D_days,
                    "interval_h": interval_h,
                    "W_hours": W_h,
                    "refreshes_per_yr": round(n_yr, 1),
                    "vb_per_yr": round(vb_yr),
                    "feerate": feerate,
                    "cost_usd_yr": round(cost, 2),
                    "pct_of_39usd_price": round(100 * cost / 39, 1),
                }
            )
    print(f"  {'D':>4}{'refresh':>8}{'W':>7}{'n/yr':>7}{'vB/yr':>8}   " + "".join(f"{f:>6}sat/vB" for f in (1, 2, 10, 50)))
    for D_days, interval_h in ((1, 12), (7, 84), (14, 168), (30, 360)):
        sub = [r for r in rows if r["D_days"] == D_days]
        print(
            f"  {D_days:>4}{interval_h:>7}h{sub[0]['W_hours']:>6}h{sub[0]['refreshes_per_yr']:>7}{sub[0]['vb_per_yr']:>8}   "
            + "".join(f"{r['cost_usd_yr']:>8.2f}$" for r in sub)
        )
    print("  -> For a $39/yr product to keep the refresh under 10% of revenue: D=14 days with a weekly refresh is"
              "\n     fine at 1-2 sat/vB ($2-$4), and already 31% at 10 sat/vB.")
    print("  -> Default for ordinary users is delayed-hot OFF (cold approval plus the voucher float), which"
              "\n     costs nothing to refresh. Delayed-hot is an option for people who spend often.")
    RESULTS["scenarios"].append({"id": "S7_refresh_cost", "rows": rows, "per_refresh_vb": per_refresh_vb})
    return rows


# ======================================================================================
# 11b2. S10. Fee-spike maintenance: low-frequency vault profiles and a batched
# refresh child. The default 1-day / 12-hour profile is one point on a curve;
# a long-held note can choose a 7-day or 14-day profile instead, and the phone
# can fold the anchor input into a payment it was making anyway.
# ======================================================================================

BLOCKS_PER_DAY = 144

VAULT_PROFILES = {
    "standard": {"label": "1-day delay / 12 h refresh", "delay": 144, "refresh_blocks": 72},
    "weekly": {"label": "7-day delay / 3.5-day refresh", "delay": 1008, "refresh_blocks": 504},
    "biweekly": {"label": "14-day delay / 7-day refresh", "delay": 2016, "refresh_blocks": 1008},
}

# Measured in refresh_chain.py (S9 / S12): one stage R_i is 150 vB; a standalone
# CPFP child (P2A anchor + one phone key-path UTXO -> change) is 153 vB; folding
# the anchor input into a v3 payment the phone was already making adds 41 vB to
# that payment (32 txid + 4 vout + 1 scriptSig length + 4 sequence).
REFRESH_VB = 150
CHILD_VB = 153
ANCHOR_INPUT_VB = 41
STANDALONE_REFRESH_VB = REFRESH_VB + CHILD_VB           # 303 vB per refresh
BATCHED_REFRESH_VB = REFRESH_VB + ANCHOR_INPUT_VB       # 191 vB per refresh


def vault_profile(name: str) -> dict:
    """A named vault profile with the derived figures the costing needs."""
    try:
        p = dict(VAULT_PROFILES[name])
    except KeyError:
        raise ValueError("unknown vault profile %r (have %s)"
                         % (name, ", ".join(VAULT_PROFILES))) from None
    p["name"] = name
    p["delay_days"] = round(p["delay"] / BLOCKS_PER_DAY, 2)
    p["refresh_hours"] = round(p["refresh_blocks"] * 10 / 60, 1)
    p["min_spacing"] = p["refresh_blocks"]   # the strong setting: burn cannot outrun the horizon
    p["refreshes_per_year"] = round(365 * BLOCKS_PER_DAY / p["refresh_blocks"], 1)
    p["stages_for_one_year"] = -(-365 * BLOCKS_PER_DAY // p["refresh_blocks"])
    p["exposure_window_blocks"] = p["delay"] - p["refresh_blocks"]
    return p


def maintenance_cost(refresh_blocks: int = 72, feerate: float = 1.0,
                     package_vb: int = STANDALONE_REFRESH_VB,
                     batched_vb: int = BATCHED_REFRESH_VB,
                     anchor: int = 0, btc_usd: float | None = None) -> dict:
    """Per-refresh vbytes and the annual cost of keeping a note alive.

    package_vb: one refresh as its own 1P1C package [R_i, child] = 150 + 153.
    batched_vb: the same refresh with the anchor input folded into a v3
                payment the phone was making anyway = 150 + 41; the payment's
                own inputs and outputs are not charged to the refresh.
    The fee is the child's (or the batched payment's) fee at `feerate` sat/vB;
    the 0-sat P2A anchor carries no value, so anchor=0 defaults to no leak.
    """
    if refresh_blocks < 1:
        raise ValueError("a refresh interval needs at least one block")
    if package_vb < 1 or batched_vb < 1:
        raise ValueError("vbytes must be positive")
    refreshes = 365 * BLOCKS_PER_DAY / refresh_blocks
    price = BTC_USD if btc_usd is None else btc_usd

    def one(vb_per_refresh: int) -> dict:
        vb_year = refreshes * vb_per_refresh
        sat_year = vb_year * feerate
        return {
            "vb_per_refresh": vb_per_refresh,
            "sat_per_refresh": round(vb_per_refresh * feerate, 1),
            "vb_per_year": round(vb_year, 1),
            "sat_per_year": round(sat_year, 1),
            "usd_per_year": round(sat_year / 1e8 * price, 2),
        }

    standalone = one(package_vb)
    batched = one(batched_vb)
    return {
        "refresh_blocks": refresh_blocks,
        "refresh_hours": round(refresh_blocks * 10 / 60, 1),
        "refreshes_per_year": round(refreshes, 1),
        "feerate_sat_vb": feerate,
        "anchor_sat_per_refresh": anchor,
        "anchor_leak_sat_per_year": round(anchor * refreshes, 1),
        "standalone_package": standalone,
        "batched_child": batched,
        "saving_vb_per_refresh": package_vb - batched_vb,
        "saving_pct": round(100 * (package_vb - batched_vb) / package_vb, 1),
        "btc_usd_assumption": price,
    }


def scenario_fee_spike_cost():
    hr("S10. Fee-spike maintenance: low-frequency profiles and a batched refresh child")
    print("  Per-refresh vB: standalone 1P1C package = %d (R_i %d + child %d); batched child = %d "
          "(R_i %d + anchor input %d) -> %d vB (%.1f%%) saved per refresh"
          % (STANDALONE_REFRESH_VB, REFRESH_VB, CHILD_VB, BATCHED_REFRESH_VB,
             REFRESH_VB, ANCHOR_INPUT_VB, STANDALONE_REFRESH_VB - BATCHED_REFRESH_VB,
             100 * (STANDALONE_REFRESH_VB - BATCHED_REFRESH_VB) / STANDALONE_REFRESH_VB))
    rows = []
    for name in VAULT_PROFILES:
        p = vault_profile(name)
        for feerate in (1, 10, 100):
            c = maintenance_cost(p["refresh_blocks"], feerate=feerate)
            rows.append({"profile": name, "label": p["label"], "delay": p["delay"],
                         "refresh_blocks": p["refresh_blocks"],
                         "refreshes_per_year": p["refreshes_per_year"],
                         "stages_for_one_year": p["stages_for_one_year"],
                         "exposure_window_blocks": p["exposure_window_blocks"],
                         "min_spacing": p["min_spacing"], **c})
    print(f"  {'profile':<9}{'delay':>6}{'refresh':>8}{'n/yr':>6}{'sat/vB':>7}"
          f"{'package vB/yr':>14}{'package sat/yr':>15}{'batched sat/yr':>15}{'save':>7}")
    for r in rows:
        print(f"  {r['profile']:<9}{r['delay']:>6}{r['refresh_blocks']:>8}{r['refreshes_per_year']:>6.1f}"
              f"{r['feerate_sat_vb']:>7}{r['standalone_package']['vb_per_year']:>14,.0f}"
              f"{r['standalone_package']['sat_per_year']:>15,.0f}"
              f"{r['batched_child']['sat_per_year']:>15,.0f}{r['saving_pct']:>6.1f}%")
    std100 = next(r for r in rows if r["profile"] == "standard" and r["feerate_sat_vb"] == 100)
    wk100 = next(r for r in rows if r["profile"] == "weekly" and r["feerate_sat_vb"] == 100)
    bw100 = next(r for r in rows if r["profile"] == "biweekly" and r["feerate_sat_vb"] == 100)
    print("  -> At 100 sat/vB the standard package costs %.2fM sat/yr (%.2f BTC); the 7-day profile "
          "%.2fM sat/yr (%.0f%% less) and the 14-day profile %.2fM sat/yr (%.0f%% less) with the "
          "batched child.\n     Trade-off: a longer delay keeps the hot leaf locked longer (delay_days) and "
          "the exposure window W = delay - interval grows in blocks (504 / 1,008)."
          % (std100["standalone_package"]["sat_per_year"] / 1e6,
             std100["standalone_package"]["sat_per_year"] / 1e8,
             wk100["batched_child"]["sat_per_year"] / 1e6,
             100 * (1 - wk100["batched_child"]["sat_per_year"] / std100["standalone_package"]["sat_per_year"]),
             bw100["batched_child"]["sat_per_year"] / 1e6,
             100 * (1 - bw100["batched_child"]["sat_per_year"] / std100["standalone_package"]["sat_per_year"])))
    out = {"id": "S10_fee_spike_profiles", "rows": rows,
           "vb": {"refresh": REFRESH_VB, "child": CHILD_VB, "anchor_input": ANCHOR_INPUT_VB,
                  "standalone_package": STANDALONE_REFRESH_VB, "batched": BATCHED_REFRESH_VB},
           "profiles": {n: vault_profile(n) for n in VAULT_PROFILES}}
    RESULTS["scenarios"].append(out)
    return out


# ======================================================================================
# 11c. S8. The fee race compares two transaction shapes, and the thief chooses his
# shape after the cancel is signed. This measures how far the 1 vB result travels.
# ======================================================================================


def v0_program(spk_seed: bytes) -> bytes:
    """A 22-byte witness v0 program. ECDSA is not implemented here; only the size
        of the output matters for the comparison below."""
    return B.p2wpkh_spk(B.sha256(spk_seed)[:20])


def scenario_shape_sensitivity():
    hr("S8. Shape sensitivity: f* is the ratio of two sizes, and the thief picks his")
    print("    (the delay's position sets the input sizes; the outputs are free choices)")
    dep = build_deposit()
    note_val = dep["note_value"]
    note_prev = [B.TxOut(note_val, NOTE.spk)]
    note_txid = dep["tx"].txid()
    cold_dest = B.p2tr_scriptpubkey(B.taproot_tweak(KEYS.pk(KEYS.cold), None)[0])

    def cold_cancel(out_spk, fee=2_000):
        tx = B.Tx(version=3, locktime=0,
                  inputs=[B.TxIn(note_txid, 0, b"", 0xFFFFFFFF)],
                  outputs=[B.TxOut(note_val - fee, out_spk)])
        sig = sign_tapscript_leaf(tx, 0, note_prev, KEYS.cold, NOTE.leaves[1])
        tx.inputs[0].witness = NOTE.witness_cold(sig)
        tx._prevouts = note_prev
        return tx

    def hot_theft(out_spk, k=1, fee=2_000):
        prevs = [B.TxOut(note_val, NOTE.spk) for _ in range(k)]
        ins = [B.TxIn(B.sha256(b"note-%d" % i), 0, b"", D_DELAY) for i in range(k)]
        tx = B.Tx(version=2, locktime=0, inputs=ins,
                  outputs=[B.TxOut(note_val * k - fee, out_spk)])
        for i in range(k):
            sig = sign_tapscript_leaf(tx, i, prevs, KEYS.hot, NOTE.leaves[0])
            tx.inputs[i].witness = NOTE.witness_hot(sig)
        tx._prevouts = prevs
        return tx

    cancel = cold_cancel(cold_dest)
    cancel_v0 = cold_cancel(v0_program(b"cold-dest"))
    shapes = [
        ("cancel, cold leaf -> P2TR", cancel, 1),
        ("cancel, cold leaf -> v0 program", cancel_v0, 1),
        ("theft, 1 note -> P2TR", hot_theft(cold_dest), 1),
        ("theft, 1 note -> v0 program", hot_theft(v0_program(b"thief")), 1),
        ("theft, 2 notes batched -> v0", hot_theft(v0_program(b"thief"), k=2), 2),
        ("theft, 5 notes batched -> v0", hot_theft(v0_program(b"thief"), k=5), 5),
    ]

    rows = []
    print(f"  {'shape':<34}{'vB':>6}{'per note':>10}{'verified':>10}")
    for name, tx, k in shapes:
        ok = all(B.verify_p2tr(tx, i, tx._prevouts) for i in range(k))
        vb = tx.vsize()
        rows.append({"shape": name, "vsize": vb, "per_note": round(vb / k, 2), "verified": ok})
        print(f"  {name:<34}{vb:>6}{vb / k:>10.1f}{str(ok):>10}")

    base = cancel.vsize()
    print()
    print("  f* = cancel vB / theft vB, i.e. the fraction of the note a winning bid costs:")
    for r in rows[2:]:
        f = base / r["per_note"]
        verdict = "a cancel can win, at %.1f%% of the note" % (100 * f) if f < 1 else "no bid wins"
        print(f"    {r['shape']:<34} f* = {f:.3f}   {verdict}")
        r["f_star"] = round(f, 3)

    alt = cancel_v0.vsize() / rows[2]["per_note"]
    print("  With the cancel sent to a v0 program instead (a single cold key rather than")
    print("  a taproot cold wallet), f* is %.3f against the 1-note P2TR theft." % alt)
    print("  -> The delay's position sets the two input sizes and removes the key-path discount.")
    print("     It does not make the cancel smaller than a thief who chooses his own output")
    print("     or batches two notes, and f* >= 1 means no fee bid can win. Anything below 1")
    print("     still costs the note. This is why the defence is the refresh, not the bid.")
    RESULTS["scenarios"].append({"id": "S8_shape_sensitivity", "rows": rows, "cancel_vb_p2tr": base})
    return rows


# ======================================================================================
# 11d. S11. The optional 2-of-2 hot leaf: the thief pays for two keys, so the
# cancel's f* drops below 1 even when the thief picks a 22-byte output.
# ======================================================================================


def scenario_hotkey_2of2():
    hr("S11. Optional 2-of-2 hot leaf (phone key + 2FA/secure element key)")
    note2 = VaultNote(hot_keys=[KEYS.pk(KEYS.hot), KEYS.pk(KEYS.hot2)])
    dep = build_deposit(note=note2)
    note_prev = [B.TxOut(dep["note_value"], note2.spk)]
    dest = B.p2tr_scriptpubkey(B.taproot_tweak(KEYS.pk(k("merchant2")), None)[0])
    v0_dest = v0_program(b"thief-2of2")
    H_dep = 800_000

    def theft(out_spk):
        tx = spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 2_000, out_spk)],
                       sequence=D_DELAY, version=2)
        sign_hot_spend(tx, 0, note_prev, note2, [KEYS.hot, KEYS.hot2])
        tx._prevouts = note_prev
        return tx

    steal = theft(dest)                   # both hot keys compromised: the worst case
    steal_v0 = theft(v0_dest)
    both_ok = B.verify_p2tr(steal, 0, note_prev)
    both_ok_v0 = B.verify_p2tr(steal_v0, 0, note_prev)

    # one key alone, or the wrong second key, has to fail
    def rejects(build_witness):
        tx = spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 2_000, dest)],
                       sequence=D_DELAY, version=2)
        build_witness(tx)
        try:
            B.verify_p2tr(tx, 0, note_prev)
        except (B.ScriptError, ValueError):
            return True
        return False

    def one_sig(tx):
        s = sign_tapscript_leaf(tx, 0, note_prev, KEYS.hot, note2.leaves[0])
        tx.inputs[0].witness = [s + b"\x01", note2.s_hot, note2.ctrl_hot]

    def wrong_second_key(tx):
        sa = sign_tapscript_leaf(tx, 0, note_prev, KEYS.hot, note2.leaves[0])
        sb = sign_tapscript_leaf(tx, 0, note_prev, KEYS.fees[1], note2.leaves[0])
        tx.inputs[0].witness = note2.witness_hot_2of2(sa, sb)

    missing_rejected = rejects(one_sig)
    wrong_rejected = rejects(wrong_second_key)

    cancel = build_cancel(dep, fee_sats=500)
    cancel_ok = B.verify_p2tr(cancel, 0, cancel._prevouts)
    csv_before = csv_ok(steal, 0, H_dep, H_dep + D_DELAY - 1)
    csv_at = csv_ok(steal, 0, H_dep, H_dep + D_DELAY)

    f_p2tr = cancel.vsize() / steal.vsize()
    f_v0 = cancel.vsize() / steal_v0.vsize()
    print(f"  2-of-2 hot leaf: {note2.s_hot.hex()[:44]}… ({len(note2.s_hot)} bytes, delay {note2.delay})")
    print(f"  both-signature theft verifies: P2TR out={both_ok}  v0 out={both_ok_v0}")
    print(f"  one signature rejected: {missing_rejected}; wrong second key rejected: {wrong_rejected}")
    print(f"  measured vB: cancel {cancel.vsize()} | 1-of-1 theft {138} (f*={cancel.vsize()/138:.3f}) | "
          f"2-of-2 theft P2TR {steal.vsize()} (f*={f_p2tr:.3f}) | 2-of-2 theft v0 {steal_v0.vsize()} (f*={f_v0:.3f})")
    print(f"  BIP-68: at hc+{D_DELAY-1} relayable={csv_before[0]} ({csv_before[1]}); at hc+{D_DELAY} "
          f"relayable={csv_at[0]} ({csv_at[1]})")
    print("  -> f* < 1 for the v0 shape too (1.087 with a 1-of-1 hot leaf): the cancel can now "
          "outbid every single-note shape,\n     at %.1f%% of the note instead of %.1f%%. Still not a defence if both hot keys are "
          "stolen; see README." % (100 * f_v0, 100 * 1.087))
    out = {
        "id": "S11_hotkey_2of2",
        "hot_script_hex": note2.s_hot.hex(),
        "note_address": note2.address,
        "both_sigs_verify": both_ok and both_ok_v0,
        "missing_sig_rejected": missing_rejected,
        "wrong_second_key_rejected": wrong_rejected,
        "cancel_vsize": cancel.vsize(),
        "steal_vsize_p2tr": steal.vsize(),
        "steal_vsize_v0": steal_v0.vsize(),
        "f_star_p2tr": round(f_p2tr, 3),
        "f_star_v0": round(f_v0, 3),
        "f_star_1of1_p2tr": round(cancel.vsize() / 138, 3),
        "csv_before_maturity": csv_before,
        "csv_at_maturity": csv_at,
    }
    RESULTS["scenarios"].append(out)
    return out


# ======================================================================================
# 11e. S13. Zero-burn tower fee: SIGHASH_SINGLE|ANYONECANPAY cancel, tower
# change, tiered fee ladder, and no-tower self rescue (P2A anchor + CPFP)
# ======================================================================================

def scenario_zero_burn():
    hr("S13. Zero-burn tower fee: SINGLE|ANYONECANPAY cancel with tower change, ladder, self-rescue")
    dep = build_deposit()
    note_value = dep["note_value"]
    plain = build_single_cancel(dep, base_fee_sats=0)
    ht = plain.inputs[0].witness[0][-1]
    plain_ok = B.verify_p2tr(plain, 0, plain._prevouts)
    print(f"  single cancel: {plain.vsize()} vB, hash type {ht:#04x} (SIGHASH_SINGLE|ANYONECANPAY), "
          f"output 0 = {plain.outputs[0].value:,} sat to cold, sig ok={plain_ok}")

    tower_sk_a, tower_sk_b = KEYS.fees[0], KEYS.fees[1]
    utxo_a = {"txid": B.sha256(b"tower-a-utxo"), "vout": 0, "value": 10_000,
              "spk": _p2tr_key_spk(tower_sk_a)}
    utxo_b = {"txid": B.sha256(b"tower-b-utxo"), "vout": 0, "value": 10_000,
              "spk": _p2tr_key_spk(tower_sk_b)}
    tx_a, prevs_a = attach_tower_fee_with_change(plain, utxo_a, 2_000, _p2tr_key_spk(tower_sk_a), tower_sk_a)
    tx_b, prevs_b = attach_tower_fee_with_change(plain, utxo_b, 9_000, _p2tr_key_spk(tower_sk_b), tower_sk_b)
    ok_a = B.verify_p2tr(tx_a, 0, prevs_a) and B.verify_p2tr(tx_a, 1, prevs_a)
    ok_b = B.verify_p2tr(tx_b, 0, prevs_b) and B.verify_p2tr(tx_b, 1, prevs_b)
    cold_sig = plain.inputs[0].witness[0]
    same_sig = tx_a.inputs[0].witness[0] == cold_sig and tx_b.inputs[0].witness[0] == cold_sig
    fee_a = note_value + utxo_a["value"] - sum(o.value for o in tx_a.outputs)
    fee_b = note_value + utxo_b["value"] - sum(o.value for o in tx_b.outputs)
    change_a = tx_a.outputs[1].value
    change_b = tx_b.outputs[1].value

    # SINGLE commits output 0: changing it breaks the signature; output 1 is free
    tampered = B.Tx(version=tx_a.version, locktime=tx_a.locktime,
                    inputs=[i.clone() for i in tx_a.inputs],
                    outputs=[B.TxOut(tx_a.outputs[0].value - 1, tx_a.outputs[0].script_pubkey),
                             B.TxOut(tx_a.outputs[1].value + 1, tx_a.outputs[1].script_pubkey)])
    tampered.inputs[0].witness = list(tx_a.inputs[0].witness)
    tampered.inputs[1].witness = list(tx_a.inputs[1].witness)
    try:
        B.verify_p2tr(tampered, 0, prevs_a)
        out0_tamper_rejected = False
    except (B.ScriptError, ValueError):
        out0_tamper_rejected = True
    out1_changed = B.Tx(version=tx_a.version, locktime=tx_a.locktime,
                        inputs=[i.clone() for i in tx_a.inputs],
                        outputs=[B.TxOut(tx_a.outputs[0].value, tx_a.outputs[0].script_pubkey),
                                 B.TxOut(tx_a.outputs[1].value - 500, tx_a.outputs[1].script_pubkey)])
    out1_changed.inputs[0].witness = list(tx_a.inputs[0].witness)
    out1_changed.inputs[1].witness = list(tx_a.inputs[1].witness)
    out1_change_ok = B.verify_p2tr(out1_changed, 0, prevs_a)

    print(f"  tower A: UTXO 10,000 sat, fee {fee_a:,} sat -> change {change_a:,} sat back to tower; "
          f"{tx_a.vsize()} vB = {fee_a / tx_a.vsize():.2f} sat/vB; sig ok={ok_a}")
    print(f"  tower B: UTXO 10,000 sat, fee {fee_b:,} sat -> change {change_b:,} sat back to tower; "
          f"{tx_b.vsize()} vB = {fee_b / tx_b.vsize():.2f} sat/vB; sig ok={ok_b}; same cold sig={same_sig}")
    print(f"  old shape burned the whole 10,000-sat UTXO; now tower A spends {fee_a:,} sat "
          f"({100 * fee_a / 10_000:.0f}%) and keeps {change_a:,} sat; BIP-125 replacement +{fee_b - fee_a:,} sat, vsize +0")
    print(f"  SINGLE commits output 0: tampered output 0 rejected={out0_tamper_rejected}; "
          f"output 1 rewritten, cold sig still valid={out1_change_ok}")
    assert ht == SIGHASH_SINGLE_ANYONECANPAY == 0x83 and plain_ok and ok_a and ok_b
    assert same_sig and out0_tamper_rejected and out1_change_ok
    assert fee_a == 2_000 and change_a == 8_000 and fee_b == 9_000 and change_b == 1_000

    # ---- tiered pre-signed ladder ----
    tiers = build_tiered_cancels(dep, fee_rates=[1, 5, 20, 100])
    tier_rows = []
    print("  pre-signed fee ladder (all signed at deposit, same note outpoint, nSequence 0xFFFFFFFD, "
          "SIGHASH_ALL|ANYONECANPAY so the embedded fee cannot be redirected):")
    for t in tiers:
        row = {k: t[k] for k in ("fee_rate", "fee_sats", "vsize", "effective_feerate", "self_verify")}
        tier_rows.append(row)
        print(f"    {t['fee_rate']:>5.1f} sat/vB -> fee {t['fee_sats']:>6,} sat / {t['vsize']} vB "
              f"= {t['effective_feerate']:.2f} sat/vB; verify={t['self_verify']}")
    assert all(t["self_verify"] for t in tiers)
    assert [t["fee_sats"] for t in tiers] == sorted(t["fee_sats"] for t in tiers)
    assert len({(t["tx"].inputs[0].prev_txid, t["tx"].inputs[0].prev_vout) for t in tiers}) == 1
    assert all(t["tx"].inputs[0].sequence == RBF_SEQUENCE for t in tiers)
    assert all(t["tx"].inputs[0].witness[0][-1] == B.SIGHASH_ALL | B.SIGHASH_ANYONECANPAY for t in tiers)

    # ---- no-tower self rescue: 1P1C [cancel(0-fee, P2A 0), child(anchor + backup UTXO)] ----
    backup_sk = KEYS.fees[2]
    backup_utxo = {"txid": B.sha256(b"backup-utxo"), "vout": 0, "value": 10_000,
                   "spk": _p2tr_key_spk(backup_sk)}
    res = self_rescue_cancel(dep, backup_utxo, 400, backup_sk)
    cancel, child = res["cancel"], res["child"]
    anchor_ok = (len(cancel.outputs) == 2 and cancel.outputs[1].value == 0
                 and cancel.outputs[1].script_pubkey == B.p2a_spk())
    child_anchor_ok = child.inputs[0].prev_txid == cancel.txid() and child.inputs[0].prev_vout == 1 \
        and child.inputs[0].witness == []
    print(f"  self-rescue: cancel {cancel.vsize()} vB fee 0 with 0-sat P2A anchor={anchor_ok}; "
          f"child {child.vsize()} vB (anchor 41 vB + backup UTXO, change {res['change']:,} sat); "
          f"package {res['package_vsize']} vB, fee 400 sat = {res['feerate']:.2f} sat/vB; "
          f"sig ok={res['cancel_self_verify'] and res['child_self_verify']}")
    assert anchor_ok and child_anchor_ok
    assert res["cancel_self_verify"] and res["child_self_verify"]
    assert res["fee_sats"] == 400 and res["change"] == 9_600
    assert res["child"].vsize() <= 1_000

    out = {
        "id": "S13_zero_burn_single_anyonecanpay",
        "single_cancel": {"vsize": plain.vsize(), "hash_type": ht, "verify": plain_ok},
        "tower_change": {
            "tower_a": {"utxo": 10_000, "fee_sats": fee_a, "change_sats": change_a,
                        "vsize": tx_a.vsize(), "feerate": round(fee_a / tx_a.vsize(), 3),
                        "verified": ok_a},
            "tower_b": {"utxo": 10_000, "fee_sats": fee_b, "change_sats": change_b,
                        "vsize": tx_b.vsize(), "feerate": round(fee_b / tx_b.vsize(), 3),
                        "verified": ok_b},
            "same_cold_signature": same_sig,
            "output0_tamper_rejected": out0_tamper_rejected,
            "output1_rewrite_still_valid": out1_change_ok,
            "old_shape_burn_sats": 10_000,
        },
        "tiered_ladder": tier_rows,
        "self_rescue": {"cancel_vsize": cancel.vsize(), "child_vsize": child.vsize(),
                        "package_vsize": res["package_vsize"], "fee_sats": res["fee_sats"],
                        "feerate": round(res["feerate"], 3), "change_sats": res["change"],
                        "anchor_0_sat_p2a": anchor_ok,
                        "child_spends_anchor": child_anchor_ok,
                        "verified": res["cancel_self_verify"] and res["child_self_verify"]},
    }
    RESULTS["scenarios"].append(out)
    return out


# ======================================================================================
# 11f. S14. k-of-k hot leaf (3-of-3) and the light key-path cold cancel
# ======================================================================================

def scenario_kofk_keypath():
    hr("S14. k-of-k hot leaf (3-of-3) + pure key-path cold cancel: f* drops to ~0.59")
    note3 = VaultNote(hot_keys=[KEYS.pk(KEYS.hot), KEYS.pk(KEYS.hot2), KEYS.pk(KEYS.hot3)],
                      keypath_key=KEYS.pk(KEYS.cold))
    dep = build_deposit(note=note3)
    prevs = [B.TxOut(dep["note_value"], note3.spk)]
    dest = _p2tr_key_spk(k("merchant3"))
    steal = spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 2_000, dest)],
                      sequence=D_DELAY, version=2)
    sign_hot_spend(steal, 0, prevs, note3, [KEYS.hot, KEYS.hot2, KEYS.hot3])
    steal._prevouts = prevs
    steal_ok = B.verify_p2tr(steal, 0, prevs)

    def rejects(keys_for_sigs):
        tx = spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - 2_000, dest)],
                       sequence=D_DELAY, version=2)
        sigs = [sign_tapscript_leaf(tx, 0, prevs, sk, note3.leaves[0]) for sk in keys_for_sigs]
        if len(sigs) == len(note3.hot_pks):
            tx.inputs[0].witness = note3.witness_hot_kofk(sigs)
        else:
            # fewer signatures than keys: hand-built witness for the failure case
            tx.inputs[0].witness = [s + b"\x01" for s in reversed(sigs)] + [note3.s_hot, note3.ctrl_hot]
        try:
            B.verify_p2tr(tx, 0, prevs)
            return False
        except (B.ScriptError, ValueError):
            return True

    missing_rejected = rejects([KEYS.hot, KEYS.hot2])          # 2 signatures for a 3-of-3 leaf
    wrong_rejected = rejects([KEYS.hot, KEYS.hot2, KEYS.fees[2]])  # wrong third key

    kp = build_keypath_cancel(dep, fee_sats=500, note=note3)
    kp_ok = B.verify_p2tr(kp, 0, kp._prevouts)
    leaf_cancel = build_cancel(dep, fee_sats=500, note=note3)
    leaf_ok = B.verify_p2tr(leaf_cancel, 0, leaf_cancel._prevouts)
    f_kp = kp.vsize() / steal.vsize()
    f_leaf = leaf_cancel.vsize() / steal.vsize()
    print(f"  note3 hot leaf {note3.hot_kind}: script {len(note3.s_hot)} B, "
          f"{note3.s_hot.hex()[:52]}...")
    print(f"  3-of-3 delayed theft: {steal.vsize()} vB, 3 sigs verify={steal_ok}; "
          f"2 sigs rejected={missing_rejected}; wrong key rejected={wrong_rejected}")
    print(f"  key-path cold cancel: {kp.vsize()} vB (1-in/1-out, 64-B sig, no script, no anchor), "
          f"verify={kp_ok}; cold-leaf cancel {leaf_cancel.vsize()} vB verify={leaf_ok}")
    print("  f* = cancel_vB / theft_vB:")
    f_rows = []
    for label, theft_vb, cancel_vb in (("1-of-1", 138, kp.vsize()), ("2-of-2", 163, kp.vsize()),
                                       ("3-of-3", steal.vsize(), kp.vsize())):
        f = cancel_vb / theft_vb
        f_rows.append({"hot_leaf": label, "theft_vsize": theft_vb, "cancel_vsize": cancel_vb,
                       "f_star": round(f, 3)})
        print(f"    {label}: cancel {cancel_vb} vB / theft {theft_vb} vB -> f* = {f:.3f}")
    print(f"  with the old cold-leaf cancel (137 vB): 3-of-3 f* = {f_leaf:.3f}")
    print(f"  -> key-path cancel lifts 1-of-1 f* from 0.993 to {f_rows[0]['f_star']:.3f}, 2-of-2 to "
          f"{f_rows[1]['f_star']:.3f} and 3-of-3 to {f_kp:.3f}; the thief still pays for every key.")
    assert note3.hot_kind == "3-of-3" and steal_ok and missing_rejected and wrong_rejected
    assert kp_ok and leaf_ok and kp.vsize() == 111 and len(kp.inputs[0].witness) == 1
    assert len(kp.inputs[0].witness[0]) == 64
    assert abs(f_kp - 0.59) < 0.01
    out = {
        "id": "S14_kofk_and_keypath_cancel",
        "hot_kind": note3.hot_kind,
        "hot_script_hex": note3.s_hot.hex(),
        "note_address": note3.address,
        "theft_vsize": steal.vsize(),
        "theft_verifies": steal_ok,
        "missing_sig_rejected": missing_rejected,
        "wrong_key_rejected": wrong_rejected,
        "keypath_cancel_vsize": kp.vsize(),
        "keypath_cancel_verifies": kp_ok,
        "cold_leaf_cancel_vsize": leaf_cancel.vsize(),
        "f_star_rows": f_rows,
        "f_star_3of3_leaf_cancel": round(f_leaf, 3),
    }
    RESULTS["scenarios"].append(out)
    return out


# ======================================================================================
# 11g. S15. Pre-maturity move (primary defence) + geometric 0x81 ladder (insurance)
# ======================================================================================

def scenario_ladder_insurance():
    hr("S15. Pre-maturity move + geometric 0x81 ladder: replacement thresholds by bracket")
    dep = build_deposit(note_value=1_000_000)
    note_value = dep["note_value"]
    brackets = (1, 5, 15, 50, 150, 500)
    tiers = build_tiered_cancels(dep, fee_rates=brackets)
    rows = []
    print(f"  note {note_value:,} sat; thief = 1-of-1 delayed-hot spend {THIEF_HOT_VSIZE} vB "
          f"({THIEF_HOT_WEIGHT} WU); rung = 0x81 cold-leaf cancel {RUNG_VSIZE} vB ({RUNG_WEIGHT} WU)")
    print(f"  Core 32.1 incrementalrelayfee {INCREMENTAL_RELAY_FEE_SAT_VB} sat/vB -> a 137-vB rung needs "
          f"thief_fee + {RUNG_REPLACEMENT_BUFFER_SATS} sat; tower-change 238 vB (949 WU), "
          f"self-rescue package 303 vB (1,208 WU)")
    print(f"  {'rate':>6} {'thief':>7} {'rung':>7} {'f*':>6} {'%note':>7} {'tower':>7} {'f*t':>6} "
          f"{'pkg':>7} {'f*p':>6} {'next_rung':>10} {'overpay':>8}")
    for i, (rate, t) in enumerate(zip(brackets, tiers)):
        thief_fee = int(math.ceil(rate * THIEF_HOT_VSIZE))
        rung_fee = t["fee_sats"]
        rung_min = min_replacement_fee(thief_fee, THIEF_HOT_WEIGHT, RUNG_WEIGHT, RUNG_VSIZE)
        tower_min = min_replacement_fee(thief_fee, THIEF_HOT_WEIGHT, 949, 238)
        pkg_min = min_replacement_fee(thief_fee, THIEF_HOT_WEIGHT, 1208, 303)
        next_fee = tiers[i + 1]["fee_sats"] if i + 1 < len(tiers) else None
        thief_just_above = int(math.ceil((rate + 0.01) * THIEF_HOT_VSIZE))
        overpay = (round(next_fee / thief_just_above, 2) if next_fee else None)
        max_thief_rate = (rung_fee - RUNG_REPLACEMENT_BUFFER_SATS) // THIEF_HOT_VSIZE
        sweep_fee = int(math.ceil(rate * RUNG_VSIZE))  # unopposed before maturity: no +14 buffer
        row = {
            "fee_rate": rate, "note_value_sat": note_value,
            "thief_fee_sats": thief_fee, "rung_fee_sats": rung_fee,
            "rung_effective_feerate": round(rung_fee / RUNG_VSIZE, 3),
            "rung_fee_pct_of_note": round(100.0 * rung_fee / note_value, 3),
            "min_replace_same_rate_thief_sats": rung_min,
            "f_star_rung": round(rung_fee / thief_fee, 4),
            "tower_change_min_fee_sats": tower_min,
            "f_star_tower": round(tower_min / thief_fee, 4),
            "self_rescue_package_min_fee_sats": pkg_min,
            "f_star_package": round(pkg_min / thief_fee, 4),
            "pre_maturity_sweep_fee_sats": sweep_fee,
            "insurance_overhead_sats": rung_fee - sweep_fee,
            "next_ladder_rung_fee_sats": next_fee,
            "max_thief_rate_this_rung_beats_sat_vb": max_thief_rate,
            "overpay_factor_for_thief_just_above_this_bracket": overpay,
            "replaces_same_rate_thief": t["replaces_same_rate_thief"],
        }
        rows.append(row)
        print(f"  {rate:>6} {thief_fee:>7,} {rung_fee:>7,} {rung_fee / thief_fee:>6.3f} "
              f"{100.0 * rung_fee / note_value:>6.3f}% {tower_min:>7,} {tower_min / thief_fee:>6.3f} "
              f"{pkg_min:>7,} {pkg_min / thief_fee:>6.3f} "
              f"{('' if next_fee is None else format(next_fee, ',')):>10} "
              f"{('uncovered' if overpay is None else format(overpay, '.2f') + 'x'):>8}")
    print(f"  pre-maturity (tip <= hc+142): the same rung is unopposed, fee ceil(rate*137) = "
          f"{rows[0]['pre_maturity_sweep_fee_sats']:,} .. {rows[-1]['pre_maturity_sweep_fee_sats']:,} sat; "
          f"the +14-sat buffer and the thief-sized fee are only insurance for a missed deadline.")
    assert [t["fee_sats"] for t in tiers] == [152, 704, 2084, 6914, 20714, 69014]
    assert all(t["replaces_same_rate_thief"] for t in tiers)
    assert all(t["tx"].inputs[0].witness[0][-1] == B.SIGHASH_ALL | B.SIGHASH_ANYONECANPAY
               for t in tiers)
    # the review's 20 sat/vB case is between brackets 15 and 50: check the formula at 20
    t20 = min_replacement_fee(2760, THIEF_HOT_WEIGHT, 949, 238)
    p20 = min_replacement_fee(2760, THIEF_HOT_WEIGHT, 1208, 303)
    assert t20 == 4754 and p20 == 6051
    print(f"  review 20 sat/vB case (thief 2,760 sat): tower min {t20:,} sat (f*=1.722), "
          f"1P1C package min {p20:,} sat (f*=2.192); rung-shape min 2,774 sat (f*=1.005)")
    out = {
        "id": "S15_ladder_insurance_and_pre_maturity",
        "note_value_sat": note_value,
        "incremental_relay_fee_sat_vb": INCREMENTAL_RELAY_FEE_SAT_VB,
        "thief_hot_vsize": THIEF_HOT_VSIZE, "thief_hot_weight": THIEF_HOT_WEIGHT,
        "rung_vsize": RUNG_VSIZE, "rung_weight": RUNG_WEIGHT,
        "rung_replacement_buffer_sats": RUNG_REPLACEMENT_BUFFER_SATS,
        "rows": rows,
        "at_20_sat_vb": {"thief_fee_sats": 2760, "tower_min_fee_sats": t20,
                         "tower_f_star": round(t20 / 2760, 4),
                         "package_min_fee_sats": p20,
                         "package_f_star": round(p20 / 2760, 4)},
    }
    RESULTS["scenarios"].append(out)
    return out


# ======================================================================================
# 12. Network checks against mempool.space. Off unless BX_NETWORK=1.
# ======================================================================================


def network_checks():
    hr("S6. Network check (mempool.space mainnet and signet)")
    import urllib.request

    def get(url, timeout=15):
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode())

    out = {}
    try:
        out["mainnet_fees"] = get("https://mempool.space/api/v1/fees/recommended")
        out["mainnet_mempool"] = {
            kk: v for kk, v in get("https://mempool.space/api/mempool").items() if kk != "fee_histogram"
        }
        out["mainnet_tip"] = get("https://mempool.space/api/blocks/tip/height")
        out["signet_fees"] = get("https://mempool.space/signet/api/v1/fees/recommended")
        out["signet_mempool"] = {
            kk: v for kk, v in get("https://mempool.space/signet/api/mempool").items() if kk != "fee_histogram"
        }
        out["signet_tip"] = get("https://mempool.space/signet/api/blocks/tip/height")
        print(f"  mainnet: tip {out['mainnet_tip']:,}, fees {out['mainnet_fees']}, mempool {out['mainnet_mempool']}")
        print(f"  signet : tip {out['signet_tip']:,}, fees {out['signet_fees']}, mempool {out['signet_mempool']}")
    except Exception as e:
        out["error"] = repr(e)
        print("  network error:", e)

    # Submit the cancel to a signet node to see whether parsing and structure
    # checks pass. The prevout does not exist, so an "inputs missing or
    # spent" style error is the expected result and means the serialization
    # is valid.
    # See the note above: a missing-input error is the pass condition.
    try:
        dep = build_deposit()
        cancel = build_cancel(dep, fee_sats=500)
        raw = cancel.serialize().hex()
        req = urllib.request.Request(
            "https://mempool.space/signet/api/tx",
            data=raw.encode(),
            headers={"Content-Type": "text/plain"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                body = r.read().decode()
                out["signet_submit"] = {"status": r.status, "body": body, "raw_len": len(raw)}
        except urllib.error.HTTPError as he:
            body = he.read().decode()
            out["signet_submit"] = {"status": he.code, "body": body, "raw_len": len(raw)}
        print(f"  signet submit (cancel tx, {len(raw)//2} B): HTTP {out['signet_submit']['status']} -> {out['signet_submit']['body'][:160]}")
    except Exception as e:
        out["signet_submit_error"] = repr(e)
        print("  signet submit error:", e)

    RESULTS["network"] = out
    return out


# ======================================================================================
# main
# ======================================================================================


def main():
    print("BX-Vault prototype - note address:", NOTE.address)
    print("voucher address:", B.encode_bech32m("bc", 1, VOUCHER_OK))
    print("note leaves: hot (delayed) / cold (immediate); internal key = NUMS, key path burned")
    dep, steal, cancel = scenario_hotkey_leak()
    scenario_preemption()
    scenario_pinning()
    scenario_float_cap()
    scenario_full_chain()
    scenario_refresh_cost()
    scenario_fee_spike_cost()
    scenario_shape_sensitivity()
    scenario_hotkey_2of2()
    scenario_zero_burn()
    scenario_kofk_keypath()
    scenario_ladder_insurance()
    if os.environ.get("BX_NETWORK") == "1":
        network_checks()
    else:
        print("\nS6. Network check skipped. Set BX_NETWORK=1 to query"
              " mempool.space.")

    with open(os.path.join(HERE, "vault_proto_results.json"), "w") as f:
        json.dump(RESULTS, f, indent=1, ensure_ascii=False)
    print("\nwritten: vault_proto_results.json")


if __name__ == "__main__":
    main()
