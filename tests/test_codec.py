"""Tests for smscodec: the 16-byte payload, the 80-byte blob, and what a relay
can and cannot do with it.

Run directly (`python3 tests/test_codec.py`) or through tests/run_tests.py.
"""
from __future__ import annotations

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import btclib_min as B          # noqa: E402
import smscodec as C            # noqa: E402

TRIALS = 20_000
GSM7_BASIC = set(
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ ÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
)

HEIGHT, POS, VOUT = C.EPOCH_BASE_HEIGHT + 80_415, 1_337, 3
FUNDING_VALUE = 2_000_000


def _recipient_seckey() -> bytes:
    return B.sha256(b"smscodec/test/recipient")


def recipient_spk() -> bytes:
    rec_key, _ = B.taproot_tweak(B.xonly_pubkey(_recipient_seckey()), None)
    return B.p2tr_scriptpubkey(rec_key)


# The 32-bit `recipient` field is the scriptPubKey pin, not a sequential id.
RECIPIENT = C.recipient_tag(recipient_spk())


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #
def build_directory():
    """A funding output owned by a phone and one recipient the relay resolves."""
    seckey = B.sha256(b"smscodec/test/sender")
    out_key, _ = B.taproot_tweak(B.xonly_pubkey(seckey), None)
    funding_spk = B.p2tr_scriptpubkey(out_key)

    txid = B.sha256d(b"smscodec/test/funding")
    directory = C.DictDirectory(
        prevouts={(HEIGHT, POS, VOUT): (txid, B.TxOut(FUNDING_VALUE, funding_spk))},
        recipients={RECIPIENT: recipient_spk()},
    )
    return seckey, directory, txid


def sample_payload(**over):
    payload = C.make_payload(confirm_height=HEIGHT, pos_in_block=POS, vout=VOUT,
                             recipient=RECIPIENT, amount_sat=1_900_000)
    payload.update(over)
    return payload


# --------------------------------------------------------------------------- #
# Tests
# --------------------------------------------------------------------------- #
def test_layout_is_exactly_full():
    total = sum(bits for _, bits in C.FIELDS)
    assert total == 128, total
    assert C.PAYLOAD_BYTES * 8 == total
    assert C.BLOB_BYTES == 80


def test_roundtrip_random():
    rng = random.Random(17)
    for _ in range(TRIALS):
        payload = {name: rng.randrange(1 << bits) for name, bits in C.FIELDS}
        payload["version"] = C.BLOB_VERSION
        raw = C.pack(payload)
        assert len(raw) == C.PAYLOAD_BYTES
        assert C.unpack(raw) == payload


def test_two_packers_agree():
    rng = random.Random(23)
    for _ in range(TRIALS):
        payload = {name: rng.randrange(1 << bits) for name, bits in C.FIELDS}
        payload["version"] = C.BLOB_VERSION   # the version bits now pick the layout
        assert C.pack(payload) == C.pack_divmod(payload)


def test_boundaries():
    for name, bits in C.FIELDS:
        low = sample_payload(**{name: 0})
        high = sample_payload(**{name: (1 << bits) - 1})
        assert C.unpack(C.pack(low))[name] == 0
        assert C.unpack(C.pack(high))[name] == (1 << bits) - 1


def test_overflow_rejected_for_every_field():
    for name, bits in C.FIELDS:
        for bad in ((1 << bits), -1):
            try:
                C.pack(sample_payload(**{name: bad}))
            except C.CodecError:
                continue
            raise AssertionError("%s accepted %r" % (name, bad))


def test_neighbouring_outputs_do_not_collide():
    """Naming the output index is what makes two payments to the same block
    distinguishable; a layout without it cannot tell them apart."""
    base = sample_payload()
    seen = set()
    for dv in (-1, 0, 1):
        for dp in (-1, 0, 1):
            for dh in (-1, 0, 1):
                p = dict(base,
                         vout=base["vout"] + dv,
                         pos_in_block=base["pos_in_block"] + dp,
                         height_delta=base["height_delta"] + dh)
                raw = C.pack(p)
                assert raw not in seen, "collision at %+d/%+d/%+d" % (dv, dp, dh)
                seen.add(raw)
    assert len(seen) == 27


def test_armor_fits_one_sms():
    seckey, directory, _txid = build_directory()
    blob = C.sign(sample_payload(), directory, seckey)
    text = C.armor(blob)
    assert len(text) <= C.SMS_MAX_CHARS, len(text)
    assert len(text) == len(C.ARMOR_PREFIX) + 107, len(text)
    bad = sorted(set(text) - GSM7_BASIC)
    assert not bad, bad
    assert C.dearmor(text) == blob


def test_dearmor_tolerates_message_wrapping():
    seckey, directory, _txid = build_directory()
    blob = C.sign(sample_payload(), directory, seckey)
    text = C.armor(blob)
    wrapped = text[:60] + "\n" + text[60:100] + " \n" + text[100:]
    assert C.dearmor(wrapped) == blob


def test_signed_blob_verifies_and_expands():
    seckey, directory, _txid = build_directory()
    payload = sample_payload()
    blob = C.sign(payload, directory, seckey)
    assert len(blob) == C.BLOB_BYTES

    back = C.decode_text(C.armor(blob), directory)
    assert back == payload

    tx = C.build_signed_tx(blob, directory)
    assert B.verify_p2tr(tx, 0, tx._prevouts)
    assert tx.vsize() == 111          # 1-in/1-out P2TR key path
    assert tx.outputs[0].value == payload["amount_sat"]
    assert tx.txid() == C.build_signed_tx(blob, directory).txid()


def test_every_single_bit_flip_is_rejected():
    seckey, directory, _txid = build_directory()
    blob = C.sign(sample_payload(), directory, seckey)
    rejected = 0
    for byte in range(C.BLOB_BYTES):
        for bit in range(8):
            mutated = bytearray(blob)
            mutated[byte] ^= 1 << bit
            try:
                C.verify(bytes(mutated), directory)
            except C.CodecError:
                rejected += 1
    assert rejected == C.BLOB_BYTES * 8, rejected


def test_relay_cannot_redirect_the_payment():
    seckey, directory, _txid = build_directory()
    blob = C.sign(sample_payload(), directory, seckey)

    attacker = B.sha256(b"smscodec/test/attacker")
    attacker_key, _ = B.taproot_tweak(B.xonly_pubkey(attacker), None)
    hostile = C.DictDirectory(
        prevouts=directory.prevouts,
        recipients={9_001: B.p2tr_scriptpubkey(attacker_key)},
    )
    try:
        C.verify(blob, hostile)
    except C.CodecError:
        pass
    else:
        raise AssertionError("a swapped destination script verified")


def test_relay_fee_floor_is_applied():
    seckey, directory, _txid = build_directory()
    payload = sample_payload(amount_sat=FUNDING_VALUE)      # leaves a zero fee
    blob = C.sign(payload, directory, seckey)
    try:
        C.verify(blob, directory, min_feerate=1.0)
    except C.CodecError as exc:
        assert "relay floor" in str(exc), exc
    else:
        raise AssertionError("a zero-fee blob passed the relay floor")

    assert C.verify(blob, directory, min_feerate=0.0) == payload


def test_unknown_outpoint_and_recipient():
    seckey, directory, _txid = build_directory()
    for over in ({"pos_in_block": 1_338}, {"vout": 4}, {"recipient": RECIPIENT ^ 1},
                 {"height_delta": 1}):
        payload = sample_payload(**over)
        try:
            C.sign(payload, directory, seckey)
        except C.CodecError:
            continue
        raise AssertionError("signed an unresolvable payload: %r" % over)


def test_duplicate_payment_is_detected_by_signature():
    seckey, directory, _txid = build_directory()
    payload = sample_payload()
    a = C.sign(payload, directory, seckey)
    b = C.sign(payload, directory, seckey)

    book = C.ReplayBook()
    assert book.accept(a) is True
    assert book.accept(a) is False
    assert book.accept(b) is False, "deterministic signing gave a second free pass"

    other = C.sign(dict(payload, amount_sat=payload["amount_sat"] - 1), directory, seckey)
    assert book.accept(other) is True
    assert len(book) == 2


def test_version_is_carried_and_checked():
    seckey, directory, _txid = build_directory()
    payload = sample_payload(version=3)          # 1 and 2 are both defined now
    blob = C.sign(payload, directory, seckey)
    try:
        C.verify(blob, directory)
    except C.CodecError as exc:
        assert "version" in str(exc), exc
    else:
        raise AssertionError("an unsupported version verified")


def test_amount_above_funding_output_is_refused():
    seckey, directory, _txid = build_directory()
    try:
        C.sign(sample_payload(amount_sat=FUNDING_VALUE + 1), directory, seckey)
    except C.CodecError as exc:
        assert "exceeds" in str(exc), exc
    else:
        raise AssertionError("signed more than the funding output holds")


def v2_payload(**over):
    payload = C.make_payload(confirm_height=HEIGHT, pos_in_block=POS, vout=VOUT,
                             recipient=RECIPIENT, amount_sat=50_000, fee_rate=10)
    payload.update(over)
    return payload


def test_v1_refuses_to_burn_the_coin():
    """Paying a small amount from a big coin in version 1 would burn the rest."""
    seckey, directory, _txid = build_directory()
    small = sample_payload(amount_sat=50_000)
    try:
        C.sign(small, directory, seckey)
    except C.CodecError as exc:
        assert "refusing to sign" in str(exc), exc
    else:
        raise AssertionError("signed a payment that burns 97.5% of the coin")
    blob = C.sign(small, directory, seckey, max_feerate=0)     # forced
    try:
        C.verify(blob, directory)
    except C.CodecError as exc:
        assert "ceiling" in str(exc), exc
    else:
        raise AssertionError("relay accepted a 17,000 sat/vB blob")


def test_v2_layout_and_fee_codes():
    for layout in C.LAYOUTS.values():
        assert sum(b for _, b in layout) == 128
    rates = [C.fee_rate_for_code(c) for c in range(64)]
    assert rates == sorted(rates) and rates[0] == 1 and rates[-1] == 993
    for want in (1, 2, 5, 10, 50, 300, 993):
        assert C.fee_rate_for_code(C.code_for_fee_rate(want)) >= want
    rnd = random.Random(7)
    for _ in range(2_000):
        p = {name: rnd.randrange(1 << bits) for name, bits in C.FIELDS_V2}
        p["version"] = 2
        assert C.unpack(C.pack(p)) == p
        assert C.pack(p) == C.pack_divmod(p)


def test_v2_pays_change_back_and_verifies():
    seckey, directory, _txid = build_directory()
    payload = v2_payload()
    blob = C.sign(payload, directory, seckey)
    assert len(blob) == C.BLOB_BYTES
    assert C.verify(blob, directory) == payload
    tx = C.build_signed_tx(blob, directory)
    assert B.verify_p2tr(tx, 0, tx._prevouts)
    funding_spk = tx._prevouts[0].script_pubkey
    assert [o.value for o in tx.outputs][0] == 50_000
    assert tx.outputs[1].script_pubkey == funding_spk
    fee = FUNDING_VALUE - sum(o.value for o in tx.outputs)
    assert fee == C.fee_rate_for_code(payload["fee_code"]) * tx.vsize()
    assert tx.vsize() == 154, tx.vsize()       # 1-in/2-out P2TR key path


def test_v2_dust_change_goes_to_fee():
    seckey, directory, _txid = build_directory()
    rate = C.fee_rate_for_code(C.code_for_fee_rate(10))
    amount = FUNDING_VALUE - rate * 154 - 100          # change would be 100 sat
    payload = v2_payload(amount_sat=amount)
    tx = C.build_signed_tx(C.sign(payload, directory, seckey), directory)
    assert len(tx.outputs) == 1
    assert FUNDING_VALUE - tx.outputs[0].value == rate * 154 + 100


def test_v2_every_single_bit_flip_is_rejected():
    seckey, directory, _txid = build_directory()
    blob = C.sign(v2_payload(), directory, seckey)
    rejected = 0
    for byte in range(C.BLOB_BYTES):
        for bit in range(8):
            mutated = bytearray(blob)
            mutated[byte] ^= 1 << bit
            try:
                C.verify(bytes(mutated), directory)
            except C.CodecError:
                rejected += 1
    assert rejected == C.BLOB_BYTES * 8, rejected


def test_dearmor_is_strict():
    seckey, directory, _txid = build_directory()
    text = C.armor(C.sign(sample_payload(), directory, seckey))
    body = text[len(C.ARMOR_PREFIX):]
    for bad in (text[:40] + "!" + text[40:], text[:-1] + ("A" if text[-1] != "A" else "B")):
        try:
            blob = C.dearmor(bad)
        except C.CodecError:
            continue
        # the second case may still be canonical if it changed real bits
        assert C.armor(blob) == bad, bad
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    i = alpha.index(body[-1])
    twins = [C.ARMOR_PREFIX + body[:-1] + alpha[(i & ~3) | k] for k in range(4)]
    accepted = []
    for tw in twins:
        try:
            C.dearmor(tw)
            accepted.append(tw)
        except C.CodecError:
            pass
    assert accepted == [text], accepted


# --------------------------------------------------------------------------- #
# Recipient pin: the 32-bit field is recipient_tag(scriptPubKey), not a
# sequential directory index. A directory that re-maps the same id to another
# scriptPubKey is refused before any signature is checked.
# --------------------------------------------------------------------------- #
def test_recipient_tag_is_the_domain_separated_script_pin():
    import struct
    spk = recipient_spk()
    tag = C.recipient_tag(spk)
    assert isinstance(tag, int) and 0 <= tag < (1 << 32)
    assert tag == RECIPIENT
    # the exact construction, pinned independently of the helper
    want = int.from_bytes(B.tagged_hash("bx1/recipient", struct.pack(">I", 0) + spk)[:4], "big")
    assert tag == want
    assert C.recipient_tag(spk) == tag                       # deterministic
    assert C.recipient_tag(spk, b"epoch-1") == int.from_bytes(
        B.tagged_hash("bx1/recipient", struct.pack(">I", 7) + b"epoch-1" + spk)[:4], "big")
    assert C.recipient_tag(spk, b"epoch-1") != tag           # salt rotates the pin
    other = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(B.sha256(b"other")), None)[0])
    assert C.recipient_tag(other) != tag
    assert len({C.recipient_tag(B.p2tr_scriptpubkey(B.taproot_tweak(
        B.xonly_pubkey(B.sha256(b"k%d" % i)), None)[0])) for i in range(20)}) == 20
    try:
        C.recipient_tag(b"")
    except C.CodecError:
        pass
    else:
        raise AssertionError("an empty scriptPubKey produced a pin")


def test_malicious_directory_cannot_swap_the_script_behind_the_same_id():
    """The negative test the review asked for: the directory returns a different
    scriptPubKey for the same 32-bit recipient field. expand_tx / sign / verify
    must refuse it on the pin mismatch, before any signature is checked."""
    seckey, directory, _txid = build_directory()
    payload = sample_payload()
    blob = C.sign(payload, directory, seckey)
    assert len(blob) == 80 and len(C.armor(blob)) == 111
    assert payload["recipient"] == RECIPIENT

    attacker_sk = B.sha256(b"smscodec/test/attacker")
    attacker_spk = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(attacker_sk), None)[0])
    assert C.recipient_tag(attacker_spk) != RECIPIENT
    # same id -> attacker script
    hostile = C.DictDirectory(
        prevouts=directory.prevouts,
        recipients={RECIPIENT: attacker_spk},
    )
    for fn, label in ((lambda: C.expand_tx(payload, hostile), "expand_tx"),
                      (lambda: C.verify(blob, hostile), "verify"),
                      (lambda: C.build_signed_tx(blob, hostile), "build_signed_tx"),
                      (lambda: C.sign(payload, hostile, seckey), "sign")):
        try:
            fn()
        except C.CodecError as exc:
            assert "pin mismatch" in str(exc), (label, exc)
        else:
            raise AssertionError("%s accepted a swapped recipient script" % label)
    # the honest directory still works
    assert C.verify(blob, directory) == payload


def test_sequential_directory_id_is_no_longer_accepted():
    """The old shape (recipient = 1, 2, 3...) is exactly the attack: the phone
    cannot tell which script id 1 names. Such a payload is refused now, even if
    the directory maps id 1 to a real scriptPubKey."""
    seckey, directory, _txid = build_directory()
    sequential = C.DictDirectory(prevouts=directory.prevouts, recipients={1: recipient_spk()})
    payload = C.make_payload(confirm_height=HEIGHT, pos_in_block=POS, vout=VOUT,
                             recipient=1, amount_sat=1_900_000)
    try:
        C.sign(payload, sequential, seckey)
    except C.CodecError as exc:
        assert "pin mismatch" in str(exc), exc
    else:
        raise AssertionError("a sequential recipient id was accepted as a script pin")


def test_recipient_pin_with_epoch_salt_round_trips_and_binds_the_salt():
    seckey, directory, _txid = build_directory()
    spk = recipient_spk()
    salt = b"bx1-epoch-2026Q4"
    tag = C.recipient_tag(spk, salt)
    assert tag != RECIPIENT
    salted = C.DictDirectory(prevouts=directory.prevouts, recipients={tag: spk}, epoch_salt=salt)
    payload = C.make_payload(confirm_height=HEIGHT, pos_in_block=POS, vout=VOUT,
                             recipient_spk=spk, amount_sat=1_900_000, epoch_salt=salt)
    assert payload["recipient"] == tag
    blob = C.sign(payload, salted, seckey)
    assert len(blob) == 80 and len(C.armor(blob)) == 111
    assert C.verify(blob, salted) == payload
    assert C.decode_text(C.armor(blob), salted) == payload
    # the same id under a different salt is a different script binding
    wrong_salt = C.DictDirectory(prevouts=directory.prevouts, recipients={tag: spk}, epoch_salt=b"")
    try:
        C.verify(blob, wrong_salt)
    except C.CodecError as exc:
        assert "pin mismatch" in str(exc), exc
    else:
        raise AssertionError("a blob verified under the wrong epoch salt")


def test_dynamic_seq_salt_binds_the_transaction_seq_and_defeats_precomputed_tables():
    """bind_seq=True mixes the transaction seq into the domain-separated salt:
    the same recipient script under seq 1 and seq 2 pins differently, so a
    2**32 table precomputed for one seq cannot be replayed against another.
    The blob stays 80 bytes / 111 characters (0 bits added on the wire)."""
    import struct
    spk = recipient_spk()
    base = C.recipient_tag(spk)
    t1 = C.recipient_tag(spk, seq=1, bind_seq=True)
    t2 = C.recipient_tag(spk, seq=2, bind_seq=True)
    assert base != t1 and t1 != t2
    assert C.recipient_tag(spk, seq=1, bind_seq=True) == t1          # deterministic
    assert C.recipient_tag(spk, seq=1, bind_seq=False) == base        # opt-in

    # the exact construction, pinned independently of the helper
    ds = C.dynamic_salt(b"epoch-x", 7)
    assert ds == struct.pack(">I", 7) + b"epoch-x" + struct.pack(">I", 7)
    want = int.from_bytes(
        B.tagged_hash("bx1/recipient", struct.pack(">I", len(ds)) + ds + spk)[:4], "big")
    assert C.recipient_tag(spk, b"epoch-x", seq=7, bind_seq=True) == want
    for bad in (-1, 1 << 32):
        try:
            C.recipient_tag(spk, seq=bad, bind_seq=True)
        except C.CodecError:
            pass
        else:
            raise AssertionError("seq out of range accepted: %r" % (bad,))

    # a deterministic per-transaction seq from the funding outpoint
    txid0 = B.sha256(b"smscodec/test/seq-outpoint")
    assert C.seq_for_outpoint(txid0, 0) == C.seq_for_outpoint(txid0, 0)
    assert 0 <= C.seq_for_outpoint(txid0, 0) < (1 << 32)
    assert C.seq_for_outpoint(txid0, 0) != C.seq_for_outpoint(txid0, 1)

    # full round trip under bind_seq against a seq-bound directory
    seckey, directory, txid = build_directory()
    seq = C.seq_for_outpoint(txid, VOUT)
    tag = C.recipient_tag(spk, seq=seq, bind_seq=True)
    assert tag != RECIPIENT
    bound = C.DictDirectory(prevouts=directory.prevouts, recipients={tag: spk},
                            bind_seq=True, seq=seq)
    payload = C.make_payload(confirm_height=HEIGHT, pos_in_block=POS, vout=VOUT,
                             recipient_spk=spk, amount_sat=1_900_000,
                             seq=seq, bind_seq=True)
    assert payload["recipient"] == tag
    blob = C.sign(payload, bound, seckey)
    assert len(blob) == C.BLOB_BYTES == 80
    assert len(C.armor(blob)) == 111
    assert C.verify(blob, bound) == payload
    assert C.decode_text(C.armor(blob), bound) == payload
    assert C.build_signed_tx(blob, bound).vsize() > 0

    # a directory on another seq rejects the same blob before any signature check
    wrong = C.DictDirectory(prevouts=directory.prevouts, recipients={tag: spk},
                            bind_seq=True, seq=seq + 1)
    for fn, label in ((lambda: C.expand_tx(payload, wrong), "expand_tx"),
                      (lambda: C.verify(blob, wrong), "verify"),
                      (lambda: C.build_signed_tx(blob, wrong), "build_signed_tx"),
                      (lambda: C.sign(payload, wrong, seckey), "sign")):
        try:
            fn()
        except C.CodecError as exc:
            assert "pin mismatch" in str(exc), (label, exc)
        else:
            raise AssertionError("%s accepted the blob under another seq" % label)

    # explicit seq/bind_seq arguments work even on a directory without them
    plain = C.DictDirectory(prevouts=directory.prevouts, recipients={tag: spk})
    assert C.verify(blob, plain, seq=seq, bind_seq=True) == payload
    try:
        C.verify(blob, plain, seq=seq + 1, bind_seq=True)
    except C.CodecError as exc:
        assert "pin mismatch" in str(exc), exc
    else:
        raise AssertionError("a blob verified under the wrong explicit seq")


def test_sas_code_checks_the_recipient_once_out_of_band():
    """The one-time bootstrap helper: a 6-digit or 3-word code derived from a
    separate domain, for a human to compare once over a trusted channel."""
    import struct
    spk = recipient_spk()
    code = C.sas_code(spk)
    assert isinstance(code, str) and len(code) == 6 and code.isdigit()
    want = "%06d" % (int.from_bytes(
        B.tagged_hash("bx1/sas", struct.pack(">I", 0) + spk)[:3], "big") % 1_000_000)
    assert code == want
    assert C.sas_code(spk) == code                                # deterministic
    assert C.sas_code(spk, b"epoch-1") != code                    # salt rotates it
    other = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(B.sha256(b"smscodec/test/other")), None)[0])
    assert C.sas_code(other) != code

    words = C.sas_code(spk, word_form=True)
    parts = words.split(" ")
    assert len(parts) == 3 and all(p in C.SAS_WORDS for p in parts)
    digest = B.tagged_hash("bx1/sas", struct.pack(">I", 0) + spk)
    assert words == " ".join(C.SAS_WORDS[b] for b in digest[3:6])
    assert C.sas_code(spk, word_form=True) == words
    assert C.sas_code(other, word_form=True) != words

    # seq binding also rotates the SAS code
    assert C.sas_code(spk, seq=5, bind_seq=True) != C.sas_code(spk, seq=6, bind_seq=True)
    ds = C.dynamic_salt(b"", 5)
    want_seq = "%06d" % (int.from_bytes(
        B.tagged_hash("bx1/sas", struct.pack(">I", len(ds)) + ds + spk)[:3], "big") % 1_000_000)
    assert C.sas_code(spk, seq=5, bind_seq=True) == want_seq
    try:
        C.sas_code(b"")
    except C.CodecError:
        pass
    else:
        raise AssertionError("an empty scriptPubKey produced a SAS code")


# --------------------------------------------------------------------------- #
CASES = [
    test_layout_is_exactly_full,
    test_roundtrip_random,
    test_two_packers_agree,
    test_boundaries,
    test_overflow_rejected_for_every_field,
    test_neighbouring_outputs_do_not_collide,
    test_armor_fits_one_sms,
    test_dearmor_tolerates_message_wrapping,
    test_signed_blob_verifies_and_expands,
    test_every_single_bit_flip_is_rejected,
    test_relay_cannot_redirect_the_payment,
    test_relay_fee_floor_is_applied,
    test_unknown_outpoint_and_recipient,
    test_duplicate_payment_is_detected_by_signature,
    test_version_is_carried_and_checked,
    test_amount_above_funding_output_is_refused,
    test_v1_refuses_to_burn_the_coin,
    test_v2_layout_and_fee_codes,
    test_v2_pays_change_back_and_verifies,
    test_v2_dust_change_goes_to_fee,
    test_v2_every_single_bit_flip_is_rejected,
    test_dearmor_is_strict,
    test_recipient_tag_is_the_domain_separated_script_pin,
    test_malicious_directory_cannot_swap_the_script_behind_the_same_id,
    test_sequential_directory_id_is_no_longer_accepted,
    test_recipient_pin_with_epoch_salt_round_trips_and_binds_the_salt,
    test_dynamic_seq_salt_binds_the_transaction_seq_and_defeats_precomputed_tables,
    test_sas_code_checks_the_recipient_once_out_of_band,
]


def run(verbose: bool = True) -> tuple[int, int]:
    passed = failed = 0
    for case in CASES:
        try:
            case()
        except AssertionError as exc:
            failed += 1
            if verbose:
                print("  FAIL  %-48s %s" % (case.__name__, exc))
        except Exception as exc:                                # noqa: BLE001
            failed += 1
            if verbose:
                print("  ERROR %-48s %r" % (case.__name__, exc))
        else:
            passed += 1
            if verbose:
                print("  ok    %s" % case.__name__)
    return passed, failed


if __name__ == "__main__":
    print("tests/test_codec.py")
    p, f = run()
    print("%d passed, %d failed" % (p, f))
    sys.exit(1 if f else 0)
