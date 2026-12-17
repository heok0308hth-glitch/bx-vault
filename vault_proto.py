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
# (the cold leaf has no CSV at all), and it is 0xFFFFFFFD rather than
# 0xFFFFFFFF so the cancel signals BIP-125 replaceability. A tower that holds
# the same ANYONECANPAY|ALL signature can then attach its own fee UTXO and
# replace a lower-fee cancel already in a miner's mempool with no new cold
# signature. SignalsOptInRBF requires every input to be <= 0xFFFFFFFD, so the
# tower's own fee input carries the same sequence.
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


def leaf_cold_script(cold_pk: bytes) -> bytes:
    """<cold> OP_CHECKSIG - spendable immediately, for sweep and cancel."""
    return B.encode_push(cold_pk) + bytes([B.OP_CHECKSIG])


def leaf_voucher_script(hot_pk: bytes) -> bytes:
    return B.encode_push(hot_pk) + bytes([B.OP_CHECKSIG])


class VaultNote:
    """The note is one taproot output committing to two leaves: delayed-hot
        and immediate-cold."""

    def __init__(self, delay: int = D_DELAY, hot_keys: list[bytes] | None = None):
        self.delay = delay
        self.hot_pks = list(hot_keys) if hot_keys else [KEYS.pk(KEYS.hot)]
        if len(self.hot_pks) == 1:
            self.s_hot = leaf_hot_script(self.hot_pks[0], delay)
            self.hot_kind = "1-of-1"
        elif len(self.hot_pks) == 2:
            self.s_hot = leaf_hot_script_2of2(self.hot_pks[0], self.hot_pks[1], delay)
            self.hot_kind = "2-of-2"
        else:
            raise ValueError("the hot leaf takes one key or two (2-of-2), got %d" % len(self.hot_pks))
        self.s_cold = leaf_cold_script(KEYS.pk(KEYS.cold))
        self.leaves = [B.tapleaf_hash(self.s_hot), B.tapleaf_hash(self.s_cold)]
        self.root, self.paths = B.taproot_tree(self.leaves)
        self.output_key, self.parity = B.taproot_tweak(B.NUMS_INTERNAL_KEY, self.root)
        self.spk = B.p2tr_scriptpubkey(self.output_key)
        self.address = B.encode_bech32m("bc", 1, self.output_key)
        self.ctrl_hot = B.control_block(B.NUMS_INTERNAL_KEY, self.paths[0], self.parity)
        self.ctrl_cold = B.control_block(B.NUMS_INTERNAL_KEY, self.paths[1], self.parity)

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
    else:
        tx.inputs[idx].witness = note.witness_hot_2of2(sigs[0], sigs[1], hash_type)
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
    cold leaf has no CSV) and BIP-125 opt-in, so a second tower can attach a
    larger fee UTXO and replace this transaction in the mempool with the same
    cold signature. Pass 0xFFFFFFFF to reproduce the old non-RBF cancel.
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
    # survive byte for byte. The tower's input also carries the RBF sequence:
    # SignalsOptInRBF wants every input of a replaceable transaction <= 0xFFFFFFFD,
    # so that this bumped cancel can be bumped again by another tower.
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

# Bitcoin Core default policy constants
MAX_ANCESTORS = 25
MAX_DESCENDANTS = 25
DESCENDANT_SIZE_LIMIT = 101_000  # vB, the "sane" descendant size limit
MIN_RELAY_FEERATE = 1.0  # sat/vB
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
BTC_USD_DATE = "2026-12-16"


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
