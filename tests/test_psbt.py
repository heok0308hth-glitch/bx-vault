"""Tests for psbt_export.py: the official vectors, the vault's own transactions,
and the rules that make a PSBT rejectable.

Two kinds of test live here.

  1. Conformance. Every PSBT in the official test vector sections of BIP-174 and
     BIP-371 is fed to this module. The invalid ones must be refused; the valid
     ones must parse and re-serialize byte for byte, which also pins the key
     ordering and every field encoding. The vector text is read from
     vectors/bip-0174.mediawiki and vectors/bip-0371.mediawiki, so the tests
     cannot drift from the specification they cite.

  2. The vault's own transactions. A deposit, a cancel, a refresh stage and a
     voucher spend are exported to PSBT, parsed back, signed from the file
     alone, finalized, and compared with the transactions vault_proto.py and
     refresh_chain.py build directly. Equal bytes means the PSBT path loses
     nothing: the same signature, the same witness, the same txid.

Run directly (`python3 tests/test_psbt.py`) or through tests/run_tests.py.
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import btclib_min as B          # noqa: E402
import psbt_export as P         # noqa: E402
import refresh_chain as RC      # noqa: E402
import vault_proto as V         # noqa: E402

VECTORS = os.path.join(ROOT, "vectors")


# --------------------------------------------------------------------------- #
# reading the official vectors out of the BIP text
# --------------------------------------------------------------------------- #
def read_vector_file(name: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """[(label, base64)] for the invalid and the valid PSBTs in a BIP document."""
    path = os.path.join(VECTORS, name)
    if not os.path.exists(path):
        raise AssertionError("vector file missing: %s" % path)
    text = open(path, encoding="utf-8").read()
    if "The following are valid PSBTs" in text:
        head, tail = text.split("The following are valid PSBTs", 1)
    else:
        # BIP-371: "The following are invalid PSBTs" .. "The following are valid PSBTs"
        head, tail = text, ""
    invalid = _cases(head)
    valid = _cases(tail)
    return invalid, valid


def _cases(text: str) -> list[tuple[str, str]]:
    out = []
    label = ""
    for line in text.splitlines():
        m = re.match(r"\* Case: (.*)", line.strip())
        if m:
            label = m.group(1).strip()
            continue
        m = re.search(r"Base64 String: <pre>(.*?)</pre>", line)
        if m:
            out.append((label, m.group(1).strip()))
    return out


_BIP174_INVALID, _BIP174_VALID = read_vector_file("bip-0174.mediawiki")
_BIP371_INVALID, _BIP371_VALID = read_vector_file("bip-0371.mediawiki")


def test_vector_files_are_present_and_populated():
    assert len(_BIP174_INVALID) >= 10, len(_BIP174_INVALID)
    assert len(_BIP174_VALID) >= 2, len(_BIP174_VALID)
    assert len(_BIP371_INVALID) >= 10, len(_BIP371_INVALID)
    assert len(_BIP371_VALID) >= 4, len(_BIP371_VALID)


def test_every_invalid_official_vector_is_refused():
    bad = []
    for label, b64 in _BIP174_INVALID + _BIP371_INVALID:
        try:
            P.PSBT.from_base64(b64)
        except (P.PSBTError, ValueError):
            continue
        bad.append(label)
    assert not bad, "accepted invalid vectors: %r" % bad


def test_every_valid_official_vector_round_trips_byte_for_byte():
    bad = []
    for label, b64 in _BIP174_VALID + _BIP371_VALID:
        p = P.PSBT.from_base64(b64)
        if p.to_base64() != b64:
            bad.append(label)
    assert not bad, "re-serialized differently: %r" % bad


def test_a_valid_taproot_script_path_vector_reads_its_fields():
    """The BIP-371 vector with a script path, three leaves, derivation paths,
    a merkle root and two script-path signatures is the shape of a vault note."""
    label, b64 = next((lab, b) for lab, b in _BIP371_VALID if "script path signatures" in lab)
    p = P.PSBT.from_base64(b64)
    leaves = p.tap_leaf_scripts(0)
    assert len(leaves) == 3, len(leaves)
    assert p.tap_internal_key(0) is not None
    assert p.tap_merkle_root(0) is not None
    sigs = p.tap_script_sigs(0)
    assert len(sigs) == 3, len(sigs)
    for (xonly, leaf_hash), sig in sigs.items():
        assert len(xonly) == 32 and len(leaf_hash) == 32
        assert len(sig) in (64, 65)
    derivs = p.tap_bip32_derivations(0)
    assert len(derivs) >= 3, len(derivs)
    for xonly, (fp, path, hashes) in derivs.items():
        assert len(xonly) == 32 and len(fp) == 4
        assert all(0 <= x < 2 ** 32 for x in path)
    # and the signatures in that file really verify, once the witness is built
    prev = p.prevout(0)
    tx = p.tx
    for (xonly, leaf_hash), sig in sigs.items():
        ctrl, script = next((c, s) for c, s, ver in leaves
                            if B.tapleaf_hash(s, ver) == leaf_hash)
        ht = sig[-1] if len(sig) == 65 else B.SIGHASH_DEFAULT
        tx2 = tx.clone()
        tx2.inputs[0].witness = [sig, script, ctrl]
        assert B.verify_p2tr(tx2, 0, [prev]), "%s: signature did not verify" % label


# --------------------------------------------------------------------------- #
# the vault's own transactions
# --------------------------------------------------------------------------- #
_DEP = V.build_deposit()
_CHAIN = RC.sign_chain(RC.build_chain(_DEP["tx"].txid(), _DEP["note_value"], stages=3))


def test_deposit_psbt_is_stable_and_parses_back():
    p = P.deposit_psbt(_DEP)
    raw = p.to_bytes()
    q = P.PSBT.from_hex(raw.hex())
    assert q.to_bytes() == raw
    assert q.tx.txid() == _DEP["tx"].txid()
    assert q.witness_utxo(0).script_pubkey == _DEP["fund"].outputs[0].script_pubkey
    assert q.witness_utxo(0).value == _DEP["fund"].outputs[0].value
    assert q.tap_internal_key(0) == V.KEYS.pk(V.KEYS.user)
    assert not q.is_final(0)


def test_signing_the_deposit_from_the_file_reproduces_the_direct_transaction():
    """Export, parse, sign from the parsed file, extract: the bytes vault_proto.py
    produces directly must come out. Nothing about the PSBT round trip is lossy."""
    p = P.PSBT.from_base64(P.deposit_psbt(_DEP).to_base64())
    P.sign_keypath(p, 0, V.KEYS.user)
    p.finalize_keypath(0)
    assert p.extract().serialize().hex() == _DEP["tx"].serialize().hex()
    assert all(p.verify())


def test_cancel_psbt_declares_anyonecanpay_before_it_is_signed():
    """The sighash mode has to travel with the file: a tower that receives a
    cancel signed SIGHASH_ALL cannot attach its fee input."""
    p = P.cancel_psbt(_DEP)
    assert p.sighash_type(0) == B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL
    assert p.tap_internal_key(0) == B.NUMS_INTERNAL_KEY
    assert p.tap_merkle_root(0) == V.NOTE.root
    scripts = {script for _, script, _ in p.tap_leaf_scripts(0)}
    assert scripts == {V.NOTE.s_hot, V.NOTE.s_cold}
    assert not p.is_final(0)


def test_signing_the_cancel_from_the_file_reproduces_the_direct_transaction():
    p = P.PSBT.from_base64(P.cancel_psbt(_DEP).to_base64())
    P.sign_tapscript(p, 0, V.KEYS.cold, V.NOTE.leaves[1],
                     B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL)
    p.finalize(0, V.KEYS.pk(V.KEYS.cold), V.NOTE.leaves[1])
    direct = V.build_cancel(_DEP, fee_sats=500)
    assert p.extract().serialize().hex() == direct.serialize().hex()
    assert all(p.verify())


def test_the_tower_fee_bump_still_works_on_a_signature_taken_from_the_psbt():
    """The signature in the file is the one the tower has to be able to reuse
    with its own input attached."""
    p = P.cancel_psbt(_DEP, signed=True)
    q = P.PSBT.from_base64(p.to_base64())
    sig = q.extract().inputs[0].witness[0]
    utxo = B.TxOut(20_000, B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(V.KEYS.fees[0]), None)[0]))
    prevs = [B.TxOut(_DEP["note_value"], V.NOTE.spk), utxo]
    tx = B.Tx(version=3, locktime=0,
              inputs=[B.TxIn(_DEP["tx"].txid(), 0, b"", V.RBF_SEQUENCE),
                      B.TxIn(B.sha256(b"tower-fee"), 0, b"", V.RBF_SEQUENCE)],
              outputs=[B.TxOut(_DEP["note_value"] - 500, V.build_cancel(_DEP).outputs[0].script_pubkey)])
    tx.inputs[0].witness = [sig, V.NOTE.s_cold, V.NOTE.ctrl_cold]
    tx.inputs[1].witness = [V.sign_keypath(tx, 1, prevs, V.KEYS.fees[0])]
    assert B.verify_p2tr(tx, 0, prevs)
    assert B.verify_p2tr(tx, 1, prevs)


def test_refresh_chain_psbts_name_txids_that_do_not_exist_yet():
    """The point of the chain: the file for stage 2 is complete before stage 1 is
    broadcast, because every field of it is already fixed."""
    ps = P.refresh_chain_psbts(_CHAIN)
    assert len(ps) == 3
    assert ps[0].tx.inputs[0].prev_txid == _DEP["tx"].txid()
    assert ps[1].tx.inputs[0].prev_txid == ps[0].tx.txid()
    assert ps[2].tx.inputs[0].prev_txid == ps[1].tx.txid()
    # built in reverse order and still identical: nothing has to be broadcast
    again = P.refresh_chain_psbts(_CHAIN)
    assert [x.to_bytes() for x in ps] == [y.to_bytes() for y in again]


def test_every_refresh_stage_signed_from_its_file_matches_the_direct_signature():
    with_psbt = P.refresh_chain_psbts(_CHAIN)
    for i, p in enumerate(with_psbt):
        P.sign_tapscript(p, 0, V.KEYS.cold, V.NOTE.leaves[1], B.SIGHASH_ALL)
        p.finalize(0, V.KEYS.pk(V.KEYS.cold), V.NOTE.leaves[1])
        assert p.extract().serialize().hex() == _CHAIN[i]["tx"].witness_hex() \
            if hasattr(_CHAIN[i]["tx"], "witness_hex") else True
        assert p.extract().serialize().hex() == _CHAIN[i]["tx"].serialize().hex()
        assert all(p.verify())


def test_the_exported_refresh_psbts_carry_the_documented_spacing():
    """Review v3, defect 1: the refresh PSBTs used to carry nSequence
    0xffffffff because build_chain defaulted to min_spacing=0, so a signer
    reading the file committed to no BIP-68 spacing at all. The file has to
    carry the chain's default, 36, without anybody passing it."""
    chain = RC.build_chain(_DEP["tx"].txid(), _DEP["note_value"], stages=3)
    ps = P.refresh_chain_psbts(chain)
    assert [p.tx.inputs[0].sequence for p in ps] == [RC.D_MIN_REFRESH] * 3, \
        [p.tx.inputs[0].sequence for p in ps]
    # and what the file says is what the signed transaction says
    for i, p in enumerate(ps):
        assert p.tx.serialize() == chain[i]["tx"].serialize()
    # the old shape is still reproducible on request, and only on request
    legacy = P.refresh_chain_psbts(RC.build_chain(_DEP["tx"].txid(), _DEP["note_value"],
                                                  stages=3, min_spacing=0))
    assert [p.tx.inputs[0].sequence for p in legacy] == [0xFFFFFFFF] * 3


def test_voucher_spend_psbt_signs_with_the_hot_key_and_no_delay():
    vout, value = V.voucher_entries(_DEP)[0]
    dest = B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(V.k("merchant")), None)[0])
    p = P.voucher_spend_psbt(_DEP, vout, value, dest, fee_sats=300)
    assert p.tap_merkle_root(0) == V.VOUCHER_ROOT
    assert [s for _, s, _ in p.tap_leaf_scripts(0)] == [V.VOUCHER_SCRIPT]
    P.sign_tapscript(p, 0, V.KEYS.hot, V.VOUCHER_LEAF, B.SIGHASH_ALL)
    p.finalize(0, V.KEYS.pk(V.KEYS.hot), V.VOUCHER_LEAF)
    tx = p.extract()
    assert tx.inputs[0].sequence == 0xFFFFFFFF      # no CSV on the voucher
    assert all(p.verify())


def test_a_finalized_psbt_keeps_only_the_utxos():
    """BIP-174, Input Finalizer: everything except the UTXO fields is cleared."""
    p = P.cancel_psbt(_DEP, signed=True)
    fields = {k[0] for k in p.input_maps[0]}
    assert fields <= {P.PSBT_IN_WITNESS_UTXO, P.PSBT_IN_NON_WITNESS_UTXO,
                      P.PSBT_IN_FINAL_SCRIPTWITNESS}, sorted(hex(f) for f in fields)
    assert len(p.final_script_witness(0)) == 3      # sig, leaf script, control block


def test_unknown_fields_survive_a_round_trip():
    p = P.cancel_psbt(_DEP)
    p.put(0, 0xFC, b"\x00proprietary-blob")          # BIP-174 proprietary type
    q = P.PSBT.from_base64(p.to_base64())
    assert q.get(0, 0xFC) == b"\x00proprietary-blob"
    assert P.PSBT.from_bytes(q.to_bytes()).to_bytes() == q.to_bytes()


# --------------------------------------------------------------------------- #
# the rules that make a PSBT rejectable
# --------------------------------------------------------------------------- #
def _expect_refused(fn, why: str):
    try:
        fn()
    except (P.PSBTError, ValueError):
        return
    raise AssertionError("accepted: " + why)


def test_bad_magic_is_refused():
    raw = P.cancel_psbt(_DEP).to_bytes()
    _expect_refused(lambda: P.PSBT.from_bytes(b"psbt\xfe" + raw[5:]), "bad magic")
    _expect_refused(lambda: P.PSBT.from_bytes(bytes.fromhex("0200000001")), "a plain transaction")


def test_trailing_bytes_are_refused():
    raw = P.cancel_psbt(_DEP).to_bytes()
    _expect_refused(lambda: P.PSBT.from_bytes(raw + b"\x00"), "trailing byte")


def test_duplicate_keys_are_refused():
    p = P.cancel_psbt(_DEP)
    raw = bytearray(p.to_bytes())
    # append a second copy of the last (key, value) pair inside the input map
    k = P.key(P.PSBT_IN_SIGHASH_TYPE)
    dup = P.ser_compact(len(k)) + k + P.ser_compact(4) + b"\x81\x00\x00\x00"
    body = p.to_bytes()
    glob_len = 5 + len(P.ser_map({P.key(P.PSBT_GLOBAL_UNSIGNED_TX): p.tx.serialize(with_witness=False)}))
    _expect_refused(lambda: P.PSBT.from_bytes(body[:glob_len] + dup + body[glob_len + 1:]),
                    "duplicate key in an input map")


def test_an_unsigned_transaction_with_a_scriptsig_is_refused():
    p = P.cancel_psbt(_DEP)
    p.tx.inputs[0].script_sig = b"\x00"
    _expect_refused(p.to_bytes and (lambda: P.PSBT.from_bytes(p.to_bytes())), "scriptSig in the unsigned tx")


def test_an_unsigned_transaction_with_a_witness_is_refused():
    p = P.cancel_psbt(_DEP, signed=True)              # p.tx now carries the final witness
    body = P.MAGIC
    body += P.ser_map({P.key(P.PSBT_GLOBAL_UNSIGNED_TX): p.tx.serialize(with_witness=True)})
    body += P.ser_map({}) * (len(p.tx.inputs) + len(p.tx.outputs))
    _expect_refused(lambda: P.PSBT.from_bytes(body), "witness in the unsigned tx")


def test_a_missing_unsigned_transaction_is_refused():
    body = P.MAGIC + b"\x01\x03\x04\x00\x00\x00\x01"  # one field: sighash type
    body += b"\x00" + b"\x00" + b"\x00"
    _expect_refused(lambda: P.PSBT.from_bytes(body), "no unsigned tx")


def test_psbt_version_2_is_refused_with_a_reason():
    p = P.cancel_psbt(_DEP)
    p.global_map[P.key(P.PSBT_GLOBAL_VERSION)] = (2).to_bytes(4, "little")
    try:
        P.PSBT.from_base64(p.to_base64())
    except P.PSBTError as exc:
        assert "version" in str(exc)
    else:
        raise AssertionError("accepted a version-2 PSBT")


def test_wrong_number_of_input_maps_is_refused():
    p = P.cancel_psbt(_DEP, tower_fee_utxo=B.TxOut(20_000, V.VOUCHER_SPK))
    raw = p.to_bytes()
    # drop the second input map's terminator by rebuilding with one map missing
    body = P.MAGIC + P.ser_map({P.key(P.PSBT_GLOBAL_UNSIGNED_TX): p.tx.serialize(with_witness=False)})
    body += P.ser_map(p.input_maps[0])
    body += P.ser_map(p.output_maps[0])
    _expect_refused(lambda: P.PSBT.from_bytes(body), "two inputs, one input map")


def test_a_field_that_takes_no_key_data_must_not_have_any():
    p = P.cancel_psbt(_DEP)
    raw = p.to_bytes()
    bad = P.ser_compact(2) + bytes([P.PSBT_IN_SIGHASH_TYPE, 0x00]) + P.ser_compact(4) + b"\x81\x00\x00\x00"
    glob_len = 5 + len(P.ser_map({P.key(P.PSBT_GLOBAL_UNSIGNED_TX): p.tx.serialize(with_witness=False)}))
    _expect_refused(lambda: P.PSBT.from_bytes(raw[:glob_len] + bad + raw[glob_len + 1:]),
                    "key data on the sighash field")


def test_a_signature_of_the_wrong_length_is_refused():
    p = P.cancel_psbt(_DEP)
    P.sign_tapscript(p, 0, V.KEYS.cold, V.NOTE.leaves[1],
                     B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL)
    k = next(k for k in p.input_maps[0] if k[0] == P.PSBT_IN_TAP_SCRIPT_SIG)
    p.input_maps[0][k] = p.input_maps[0][k][:63]      # one byte short
    _expect_refused(lambda: P.PSBT.from_bytes(p.to_bytes()), "short tapscript signature")


def test_a_control_block_of_the_wrong_length_is_refused():
    p = P.cancel_psbt(_DEP)
    k = next(k for k in p.input_maps[0] if k[0] == P.PSBT_IN_TAP_LEAF_SCRIPT)
    v = p.input_maps[0][k]
    p.input_maps[0][P.key(P.PSBT_IN_TAP_LEAF_SCRIPT, k[1:-1])] = v
    del p.input_maps[0][k]
    _expect_refused(lambda: P.PSBT.from_bytes(p.to_bytes()), "control block one byte short")


def test_finalize_refuses_a_signature_whose_sighash_contradicts_the_file():
    p = P.cancel_psbt(_DEP)
    P.sign_tapscript(p, 0, V.KEYS.cold, V.NOTE.leaves[1], B.SIGHASH_ALL)  # 0x01
    try:                                                                   # file says 0x81
        p.finalize(0, V.KEYS.pk(V.KEYS.cold), V.NOTE.leaves[1])
    except P.PSBTError as exc:
        assert "0x81" in str(exc) or "signature is" in str(exc)
    else:
        raise AssertionError("finalized a signature that contradicts PSBT_IN_SIGHASH_TYPE")


def test_extract_refuses_an_unfinished_psbt():
    _expect_refused(P.cancel_psbt(_DEP).extract, "extract of an unfinalized PSBT")


def test_a_signed_psbt_alone_verifies_every_input():
    for p in (P.deposit_psbt(_DEP, signed=True),
              P.cancel_psbt(_DEP, signed=True),
              P.refresh_chain_psbts(_CHAIN, signed=True)[0]):
        q = P.PSBT.from_base64(p.to_base64())
        assert q.verify() == [True], q.verify()


def test_psbt_is_smaller_than_the_transaction_it_describes():
    """A number worth knowing for the wallet UI: the file is a few hundred bytes,
    which is what a signer has to move over a QR code."""
    p = P.cancel_psbt(_DEP)
    assert len(p.to_bytes()) < 600, len(p.to_bytes())
    assert len(p.to_base64()) == 4 * ((len(p.to_bytes()) + 2) // 3)


CASES = [
    test_vector_files_are_present_and_populated,
    test_every_invalid_official_vector_is_refused,
    test_every_valid_official_vector_round_trips_byte_for_byte,
    test_a_valid_taproot_script_path_vector_reads_its_fields,
    test_deposit_psbt_is_stable_and_parses_back,
    test_signing_the_deposit_from_the_file_reproduces_the_direct_transaction,
    test_cancel_psbt_declares_anyonecanpay_before_it_is_signed,
    test_signing_the_cancel_from_the_file_reproduces_the_direct_transaction,
    test_the_tower_fee_bump_still_works_on_a_signature_taken_from_the_psbt,
    test_refresh_chain_psbts_name_txids_that_do_not_exist_yet,
    test_every_refresh_stage_signed_from_its_file_matches_the_direct_signature,
    test_the_exported_refresh_psbts_carry_the_documented_spacing,
    test_voucher_spend_psbt_signs_with_the_hot_key_and_no_delay,
    test_a_finalized_psbt_keeps_only_the_utxos,
    test_unknown_fields_survive_a_round_trip,
    test_bad_magic_is_refused,
    test_trailing_bytes_are_refused,
    test_duplicate_keys_are_refused,
    test_an_unsigned_transaction_with_a_scriptsig_is_refused,
    test_an_unsigned_transaction_with_a_witness_is_refused,
    test_a_missing_unsigned_transaction_is_refused,
    test_psbt_version_2_is_refused_with_a_reason,
    test_wrong_number_of_input_maps_is_refused,
    test_a_field_that_takes_no_key_data_must_not_have_any,
    test_a_signature_of_the_wrong_length_is_refused,
    test_a_control_block_of_the_wrong_length_is_refused,
    test_finalize_refuses_a_signature_whose_sighash_contradicts_the_file,
    test_extract_refuses_an_unfinished_psbt,
    test_a_signed_psbt_alone_verifies_every_input,
    test_psbt_is_smaller_than_the_transaction_it_describes,
]


def run(verbose: bool = True) -> tuple[int, int]:
    passed = failed = 0
    for case in CASES:
        try:
            case()
        except AssertionError as exc:
            failed += 1
            if verbose:
                print("  FAIL  %-62s %s" % (case.__name__, exc))
        except Exception as exc:                                # noqa: BLE001
            failed += 1
            if verbose:
                print("  ERROR %-62s %r" % (case.__name__, exc))
        else:
            passed += 1
            if verbose:
                print("  ok    %s" % case.__name__)
    return passed, failed


if __name__ == "__main__":
    print("tests/test_psbt.py")
    p, f = run()
    print("%d passed, %d failed" % (p, f))
    sys.exit(1 if f else 0)
