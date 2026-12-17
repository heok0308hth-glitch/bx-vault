"""
test_conformance.py - the five taproot script rules a verifier written from the
same code as the signer gets wrong, checked against BIP-341/BIP-342 text rather
than against itself.

A verifier that only agrees with its own signer is not a verifier. These cases
are the ones the 2026-12-16 review broke the old code with; each one is a
consensus rule that the official BIP-340/341 vectors do not exercise:

    C1 key path, 65-byte signature with hash_type 0x00   -> must fail
    C2 tapscript, undefined hash_type 0x04               -> must fail
    C3 tapscript, 65-byte signature with hash_type 0x00  -> must fail
    C4 tapscript, invalid non-empty signature, then DROP -> must fail
       (BIP-342: a non-empty signature that does not validate fails the script;
        DROP cannot launder it into a false and then a true)
    C5 tapscript, a valid 5-byte CSV operand             -> must pass

Plus two controls so the file cannot pass by rejecting everything: a normal
key-path spend and a normal tapscript spend must verify.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import btclib_min as B          # noqa: E402

NUMS = B.NUMS_INTERNAL_KEY
RESULTS: list[dict] = []


def record(name, ok, detail=""):
    RESULTS.append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"  {'ok' if ok else 'XX'}    {name}")
    if detail:
        print(f"        {detail}")
    return ok


def leaf_of(script: bytes):
    leaf = B.tapleaf_hash(script)
    root, paths = B.taproot_tree([leaf])
    out_key, parity = B.taproot_tweak(NUMS, root)
    return B.p2tr_scriptpubkey(out_key), B.control_block(NUMS, [], parity), leaf


def tx_spending(spk: bytes, value: int = 100_000):
    prev = B.TxOut(value, spk)
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(B.sha256(b"conformance"), 0, b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(value - 1_000, spk)])
    return tx, [prev]


def expect_fail(name, tx, prevouts, needle=""):
    try:
        B.verify_p2tr(tx, 0, prevouts)
    except (B.ScriptError, ValueError) as exc:
        ok = (needle.lower() in str(exc).lower()) if needle else True
        return record(name, ok, f"rejected: {exc}")
    return record(name, False, "ACCEPTED a transaction consensus rejects")


def expect_pass(name, tx, prevouts):
    try:
        B.verify_p2tr(tx, 0, prevouts)
    except Exception as exc:  # noqa: BLE001
        return record(name, False, f"rejected a valid transaction: {exc}")
    return record(name, True, "accepted")


def main() -> int:
    sk = B.sha256(b"conformance-key")
    pk = B.xonly_pubkey(sk)

    # --- control: a normal key-path spend -------------------------------------
    kp_key, _ = B.taproot_tweak(pk, None)
    kp_spk = B.p2tr_scriptpubkey(kp_key)
    tx, prevs = tx_spending(kp_spk)
    msg = B.taproot_sighash(tx, 0, prevs, B.SIGHASH_DEFAULT, ext_flag=0)
    sig = B.schnorr_sign(msg, B.taproot_tweak_seckey(sk, None), b"\x00" * 32)
    tx.inputs[0].witness = [sig]
    expect_pass("control: key path, 64-byte signature", tx, prevs)

    # C1: key path, 65-byte signature whose hash_type is 0x00 -----------------
    tx1, prevs1 = tx_spending(kp_spk)
    tx1.inputs[0].witness = [sig + b"\x00"]
    expect_fail("C1 key path: 65-byte sig with hash_type 0x00", tx1, prevs1, "0x00")

    # --- control: a normal tapscript spend ------------------------------------
    script_ok = B.encode_push(pk) + bytes([B.OP_CHECKSIG])
    spk_ok, ctrl_ok, leaf_ok = leaf_of(script_ok)
    tx2, prevs2 = tx_spending(spk_ok)
    m2 = B.taproot_sighash(tx2, 0, prevs2, B.SIGHASH_DEFAULT, ext_flag=1, leaf_hash=leaf_ok)
    s2 = B.schnorr_sign(m2, sk, b"\x00" * 32)
    tx2.inputs[0].witness = [s2, script_ok, ctrl_ok]
    expect_pass("control: tapscript, 64-byte signature", tx2, prevs2)

    # C2: tapscript, undefined hash_type 0x04 ---------------------------------
    tx3, prevs3 = tx_spending(spk_ok)
    tx3.inputs[0].witness = [s2 + b"\x04", script_ok, ctrl_ok]
    expect_fail("C2 tapscript: undefined hash_type 0x04", tx3, prevs3)

    # C3: tapscript, 65-byte signature with hash_type 0x00 --------------------
    tx4, prevs4 = tx_spending(spk_ok)
    tx4.inputs[0].witness = [s2 + b"\x00", script_ok, ctrl_ok]
    expect_fail("C3 tapscript: 65-byte sig with hash_type 0x00", tx4, prevs4, "0x00")

    # C4: invalid non-empty signature, then DROP ------------------------------
    # <pk> CHECKSIG DROP TRUE: the old code pushed false, DROPped it, and ended
    # with a true stack. BIP-342 says the script fails instead.
    script_drop = (B.encode_push(pk) + bytes([B.OP_CHECKSIG, B.OP_DROP, 0x51]))
    spk_drop, ctrl_drop, leaf_drop = leaf_of(script_drop)
    tx5, prevs5 = tx_spending(spk_drop)
    bad = bytes([0x11] * 64)                     # well-formed, does not verify
    tx5.inputs[0].witness = [bad, script_drop, ctrl_drop]
    expect_fail("C4 tapscript: invalid non-empty sig, then DROP", tx5, prevs5, "signature")

    # C5: a valid 5-byte CSV operand -----------------------------------------
    # 0x0000000001 is 2^32: it needs five bytes, its BIP-68 value mask is 0, so
    # it is satisfiable by any sequence. The old verifier parsed four bytes and
    # rejected the transaction.
    script_csv = (B.encode_push(b"\x00\x00\x00\x00\x01")
                  + bytes([B.OP_CHECKSEQUENCEVERIFY, B.OP_DROP])
                  + B.encode_push(pk) + bytes([B.OP_CHECKSIG]))
    spk_csv, ctrl_csv, leaf_csv = leaf_of(script_csv)
    tx6, prevs6 = tx_spending(spk_csv)
    # A sequence with the BIP-68 disable bit would make CSV a no-op refusal, so
    # give the input a sequence a real vault note would have.
    tx6.inputs[0].sequence = 0x00000000
    m6 = B.taproot_sighash(tx6, 0, prevs6, B.SIGHASH_DEFAULT, ext_flag=1, leaf_hash=leaf_csv)
    s6 = B.schnorr_sign(m6, sk, b"\x00" * 32)
    tx6.inputs[0].witness = [s6, script_csv, ctrl_csv]
    expect_pass("C5 tapscript: valid 5-byte CSV operand", tx6, prevs6)

    passed = sum(r["ok"] for r in RESULTS)
    print(f"\n{passed} passed, {len(RESULTS) - passed} failed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
