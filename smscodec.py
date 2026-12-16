"""smscodec.py - an 80-byte, single-SMS payment blob for non-custodial
spending on a feature phone.

A phone with no data connection but with GSM coverage can send 160 characters
of text. If a completed, signed transaction can be described in that space,
then someone with a feature phone can pay on-chain without a server holding
their key: the phone emits the blob, a relay expands it into a transaction and
broadcasts it, and the relay cannot redirect a single satoshi because the
signature already covers every field the transaction will contain.

The blob is

    payload (16 bytes) || BIP-340 signature (64 bytes)  =  80 bytes
    "bx1:" + base64url, no padding                     = 111 characters

and the 16-byte payload is exactly full:

    field           bits   what it names
    version            2   blob version, currently 1
    height_delta      20   confirmation height - EPOCH_BASE_HEIGHT
    pos_in_block      22   index of the funding transaction in its block
    vout              12   index of the funding output in that transaction
    recipient         32   recipient id in the relay directory
    amount_sat        40   exact amount the recipient receives
    ----------------------
    total            128

There is no fee field and no counter. The fee is whatever the funding output
holds above amount_sat, so declaring it separately would only create a value
that could disagree with the transaction. A feature phone also cannot be
trusted to keep a monotonic counter, so a replay is detected by the signature
itself: one signed payment, one broadcast.

Everything in the payload is either covered by the signature (all of it except
the version byte, which is checked) or rejected outright. That is the property
the tests pin down: every single-bit change to an 80-byte blob fails.

The signature is the BIP-341 key-path sighash of the transaction the relay
will build, so verification needs nothing beyond the blob and the directory:
the public key that must have signed comes from the funding output's own
scriptPubKey.

Limits, stated plainly:

  * The relay needs an index from (height, position, vout) to a funding
    transaction. Sharing that index is the privacy cost: the directory learns
    which outpoint you spend. Paying a recipient id instead of an address
    keeps the recipient out of the blob, not the sender.
  * Heights count from EPOCH_BASE_HEIGHT, a protocol parameter both sides must
    agree on. 20 bits is about 20 years of blocks.
  * pos_in_block is 22 bits and vout is 12, so the practical limits (4.2M
    transactions per block, 4096 outputs) are not reached today.
  * amount_sat is 40 bits: one blob moves at most 10,995.11627775 BTC.
  * The signature covers the whole transaction, so a relay cannot shave the
    fee, change the destination or split the output. It can refuse to
    broadcast; that is censorship, not theft.

Run `python3 smscodec.py` for a demo that signs a payment, prints the SMS
text, expands the blob back into a transaction and verifies it.
"""
from __future__ import annotations

import base64
import os
import sys

import btclib_min as B

# --------------------------------------------------------------------------- #
# Layout
# --------------------------------------------------------------------------- #
FIELDS: list[tuple[str, int]] = [
    ("version", 2),
    ("height_delta", 20),
    ("pos_in_block", 22),
    ("vout", 12),
    ("recipient", 32),
    ("amount_sat", 40),
]
PAYLOAD_BYTES = 16
SIG_BYTES = 64
BLOB_BYTES = PAYLOAD_BYTES + SIG_BYTES

BLOB_VERSION = 1
EPOCH_BASE_HEIGHT = 900_000
ARMOR_PREFIX = "bx1:"
SMS_MAX_CHARS = 160            # GSM 03.38, one short message
MAX_POS_IN_BLOCK = (1 << 22) - 1
MAX_VOUT = (1 << 12) - 1
MAX_AMOUNT_SAT = (1 << 40) - 1

assert sum(bits for _, bits in FIELDS) == PAYLOAD_BYTES * 8


class CodecError(ValueError):
    """Any blob that does not decode to a valid, verifiable payment."""


# --------------------------------------------------------------------------- #
# Bit-exact payload
# --------------------------------------------------------------------------- #
def pack(payload: dict) -> bytes:
    """Pack the payload fields into 16 bytes. Raises on any out-of-range value."""
    acc = 0
    for name, bits in FIELDS:
        if name not in payload:
            raise CodecError("missing field: %s" % name)
        v = int(payload[name])
        if v < 0 or v >= (1 << bits):
            raise CodecError("%s out of range: %d not in [0, 2**%d)" % (name, v, bits))
        acc = (acc << bits) | v
    return acc.to_bytes(PAYLOAD_BYTES, "big")


def unpack(raw: bytes) -> dict:
    """Unpack 16 bytes into the payload fields."""
    if len(raw) != PAYLOAD_BYTES:
        raise CodecError("payload must be %d bytes, got %d" % (PAYLOAD_BYTES, len(raw)))
    acc = int.from_bytes(raw, "big")
    out = {}
    for name, bits in reversed(FIELDS):
        out[name] = acc & ((1 << bits) - 1)
        acc >>= bits
    return out


def pack_divmod(payload: dict) -> bytes:
    """A second, independently ordered packer, used only to prove bit-exactness."""
    acc = 0
    shift = 0
    for name, bits in reversed(FIELDS):
        v = int(payload[name])
        if v < 0 or v >= (1 << bits):
            raise CodecError("%s out of range" % name)
        acc += v << shift
        shift += bits
    return acc.to_bytes(PAYLOAD_BYTES, "big")


def absolute_height(payload: dict) -> int:
    return EPOCH_BASE_HEIGHT + payload["height_delta"]


def make_payload(confirm_height: int, pos_in_block: int, vout: int, recipient: int,
                 amount_sat: int, version: int = BLOB_VERSION) -> dict:
    """Build a payload dict from human-meaningful values."""
    if confirm_height < EPOCH_BASE_HEIGHT:
        raise CodecError("height below EPOCH_BASE_HEIGHT (%d)" % EPOCH_BASE_HEIGHT)
    return {
        "version": version,
        "height_delta": confirm_height - EPOCH_BASE_HEIGHT,
        "pos_in_block": pos_in_block,
        "vout": vout,
        "recipient": recipient,
        "amount_sat": amount_sat,
    }


# --------------------------------------------------------------------------- #
# Rebuilding the transaction from a payload
# --------------------------------------------------------------------------- #
class Directory:
    """What the relay has to know. Two lookups, nothing else.

    prevout(height, pos_in_block, vout) -> (txid_32B, TxOut)
    script_for(recipient_id)            -> scriptPubKey bytes
    """

    def prevout(self, height: int, pos_in_block: int, vout: int):
        raise NotImplementedError

    def script_for(self, recipient: int) -> bytes:
        raise NotImplementedError


class DictDirectory(Directory):
    """A Directory backed by two dictionaries. Used by the tests and the demo."""

    def __init__(self, prevouts: dict, recipients: dict):
        self.prevouts = prevouts          # (height, pos, vout) -> (txid, TxOut)
        self.recipients = recipients      # recipient id -> scriptPubKey

    def prevout(self, height: int, pos_in_block: int, vout: int):
        try:
            return self.prevouts[(height, pos_in_block, vout)]
        except KeyError:
            raise CodecError("unknown outpoint: height=%d pos=%d vout=%d"
                             % (height, pos_in_block, vout)) from None

    def script_for(self, recipient: int) -> bytes:
        try:
            return self.recipients[recipient]
        except KeyError:
            raise CodecError("unknown recipient id: %d" % recipient) from None


def expand_tx(payload: dict, directory: Directory) -> tuple[B.Tx, B.TxOut]:
    """Build the transaction a payload describes.

    One input (the named funding output), one output (the recipient, for the
    exact amount in the payload), version 2 with RBF signalling, no locktime.
    The fee is whatever the funding output holds above amount_sat.
    """
    height = absolute_height(payload)
    txid, prevout = directory.prevout(height, payload["pos_in_block"], payload["vout"])
    dest = directory.script_for(payload["recipient"])

    amount = payload["amount_sat"]
    if amount > prevout.value:
        raise CodecError("amount %d exceeds the funding output (%d sat)"
                         % (amount, prevout.value))

    tx = B.Tx(version=2, locktime=0)
    tx.inputs.append(B.TxIn(txid, payload["vout"], sequence=0xFFFFFFFD))
    tx.outputs.append(B.TxOut(amount, dest))
    # A placeholder witness of the final size. BIP-341 does not commit to the
    # witness, so the sighash is unaffected, and vsize is then the size of the
    # transaction that will actually be broadcast.
    tx.inputs[0].witness = [bytes(SIG_BYTES)]
    tx._prevouts = [prevout]
    return tx, prevout


def sighash_for(tx: B.Tx, prevout: B.TxOut) -> bytes:
    return B.taproot_sighash(tx, 0, [prevout], B.SIGHASH_DEFAULT)


# --------------------------------------------------------------------------- #
# Signing and verifying
# --------------------------------------------------------------------------- #
def sign(payload: dict, directory: Directory, seckey: bytes) -> bytes:
    """Return the 80-byte blob for this payload.

    The funding output must be a P2TR key-path output of `seckey`; the tweak is
    applied here, exactly as a wallet would.
    """
    tx, prevout = expand_tx(payload, directory)
    msg = sighash_for(tx, prevout)
    tweaked = B.taproot_tweak_seckey(seckey, None)
    sig = B.schnorr_sign(msg, tweaked)
    return pack(payload) + sig


def _output_key(script_pubkey: bytes) -> bytes:
    if len(script_pubkey) != 34 or script_pubkey[0] != 0x51 or script_pubkey[1] != 0x20:
        raise CodecError("funding output is not P2TR")
    return script_pubkey[2:]


def verify(blob: bytes, directory: Directory, min_feerate: float = 1.0) -> dict:
    """Verify a blob against the directory and return the decoded payload.

    Nothing outside the blob and the directory is needed: the public key that
    must have signed it is the one committed to by the funding output the blob
    names. `min_feerate` is the relay's own policy floor, applied to the fee
    the blob implies.
    """
    if len(blob) != BLOB_BYTES:
        raise CodecError("blob must be %d bytes, got %d" % (BLOB_BYTES, len(blob)))
    payload = unpack(blob[:PAYLOAD_BYTES])
    sig = blob[PAYLOAD_BYTES:]
    if payload["version"] != BLOB_VERSION:
        raise CodecError("unsupported blob version: %d" % payload["version"])

    tx, prevout = expand_tx(payload, directory)
    msg = sighash_for(tx, prevout)
    if not B.schnorr_verify(msg, _output_key(prevout.script_pubkey), sig):
        raise CodecError("signature does not cover this payment")

    fee = prevout.value - payload["amount_sat"]
    effective = fee / tx.vsize()
    if effective < min_feerate:
        raise CodecError("fee %d sat gives %.2f sat/vB, below the relay floor of %.2f"
                         % (fee, effective, min_feerate))
    return payload


def build_signed_tx(blob: bytes, directory: Directory) -> B.Tx:
    """The transaction a relay would broadcast for this blob, witness included."""
    payload = unpack(blob[:PAYLOAD_BYTES])
    tx, _ = expand_tx(payload, directory)
    tx.inputs[0].witness = [blob[PAYLOAD_BYTES:]]
    return tx


# --------------------------------------------------------------------------- #
# Armour: what actually goes into the SMS
# --------------------------------------------------------------------------- #
def armor(blob: bytes) -> str:
    if len(blob) != BLOB_BYTES:
        raise CodecError("blob must be %d bytes" % BLOB_BYTES)
    body = base64.urlsafe_b64encode(blob).decode().rstrip("=")
    text = ARMOR_PREFIX + body
    if len(text) > SMS_MAX_CHARS:
        raise CodecError("armoured blob does not fit one SMS (%d chars)" % len(text))
    return text


def dearmor(text: str) -> bytes:
    t = text.strip().replace(" ", "").replace("\n", "")
    if t.lower().startswith(ARMOR_PREFIX):
        t = t[len(ARMOR_PREFIX):]
    padding = "=" * (-len(t) % 4)
    try:
        blob = base64.urlsafe_b64decode(t + padding)
    except Exception as exc:                                   # noqa: BLE001
        raise CodecError("not a valid bx1 blob: %s" % exc) from None
    if len(blob) != BLOB_BYTES:
        raise CodecError("decoded %d bytes, expected %d" % (len(blob), BLOB_BYTES))
    return blob


def decode_text(text: str, directory: Directory, min_feerate: float = 1.0) -> dict:
    """One call for the relay: SMS text in, verified payload out."""
    return verify(dearmor(text), directory, min_feerate=min_feerate)


# --------------------------------------------------------------------------- #
# Replay
# --------------------------------------------------------------------------- #
class ReplayBook:
    """Remembers signatures a relay has already seen.

    One signed payment is one broadcast, so the signature is the natural key.
    The book saves a relay the cost of re-expanding and re-checking a captured
    SMS; the transaction would be rejected as a double spend anyway.
    """

    def __init__(self):
        self._seen: set[bytes] = set()

    def accept(self, blob: bytes) -> bool:
        sig = blob[PAYLOAD_BYTES:]
        if sig in self._seen:
            return False
        self._seen.add(sig)
        return True

    def __len__(self) -> int:
        return len(self._seen)


# --------------------------------------------------------------------------- #
# Demo
# --------------------------------------------------------------------------- #
def _demo() -> int:
    sep = "=" * 78
    print(sep)
    print("smscodec: an 80-byte payment in one SMS")
    print(sep)

    print("\nLayout (fields sum to exactly %d bits):" % (PAYLOAD_BYTES * 8))
    for name, bits in FIELDS:
        print("  %-14s %3d bits" % (name, bits))
    print("  %-14s %3d bits  -> payload %d B + signature %d B = %d B"
          % ("total", sum(b for _, b in FIELDS), PAYLOAD_BYTES, SIG_BYTES, BLOB_BYTES))

    # A phone wallet's funding output, and a recipient the relay can resolve.
    seckey = B.sha256(b"smscodec/demo/sender")
    out_key, _ = B.taproot_tweak(B.xonly_pubkey(seckey), None)
    funding_spk = B.p2tr_scriptpubkey(out_key)
    print("\nfunding address:  ", B.encode_bech32m("bc", 1, out_key))

    rec_seckey = B.sha256(b"smscodec/demo/recipient")
    rec_key, _ = B.taproot_tweak(B.xonly_pubkey(rec_seckey), None)
    rec_spk = B.p2tr_scriptpubkey(rec_key)
    print("recipient address:", B.encode_bech32m("bc", 1, rec_key))

    funding_value = 2_000_000
    txid = B.sha256d(b"demo funding tx")
    height, pos, vout = EPOCH_BASE_HEIGHT + 80_415, 1_337, 0
    directory = DictDirectory(
        prevouts={(height, pos, vout): (txid, B.TxOut(funding_value, funding_spk))},
        recipients={9_001: rec_spk},
    )

    amount = 1_900_000
    payload = make_payload(confirm_height=height, pos_in_block=pos, vout=vout,
                           recipient=9_001, amount_sat=amount)
    blob = sign(payload, directory, seckey)
    text = armor(blob)

    tx = build_signed_tx(blob, directory)
    fee = funding_value - amount
    print("\nblob       : %d bytes" % len(blob))
    print("SMS text   : %s" % text)
    print("length     : %d characters (limit %d)" % (len(text), SMS_MAX_CHARS))
    print("expanded tx: %d vB, %d sat fee = %.2f sat/vB"
          % (tx.vsize(), fee, fee / tx.vsize()))

    # The relay side: text in, verified payload out, transaction accepted.
    back = decode_text(text, directory)
    ok = B.verify_p2tr(tx, 0, tx._prevouts)
    print("re-decoded : %s" % {k: back[k] for k in ("amount_sat", "vout")})
    print("tx verifies: %s" % ok)
    print("rebuilt txid: %s" % tx.txid().hex())

    print("\ntamper checks:")
    broken = bytearray(blob)
    broken[PAYLOAD_BYTES] ^= 0x01
    print("  flipped one signature bit  ->", _try(verify, bytes(broken), directory))
    richer = dict(payload, amount_sat=amount + 1)
    print("  asked for one more satoshi ->",
          _try(verify, pack(richer) + blob[PAYLOAD_BYTES:], directory))
    poorer = dict(payload, amount_sat=amount - 1)
    print("  quietly paid one less      ->",
          _try(verify, pack(poorer) + blob[PAYLOAD_BYTES:], directory))

    book = ReplayBook()
    print("\nreplay     : first %s, second %s"
          % (book.accept(blob), book.accept(blob)))
    print(sep)
    return 0 if ok else 1


def _try(fn, *args):
    try:
        fn(*args)
        return "accepted (unexpected)"
    except CodecError as exc:
        return "rejected: %s" % exc


if __name__ == "__main__":
    sys.exit(_demo())
