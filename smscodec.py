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
    recipient         32   recipient scriptPubKey pin (recipient_tag(spk))
    amount_sat        40   exact amount the recipient receives
    ----------------------
    total            128

The 32-bit `recipient` field is not a sequential directory index. It is a
deterministic 32-bit pin of the recipient's scriptPubKey:

    recipient_tag(script_pubkey, epoch_salt=b"", seq=0, bind_seq=False) -> uint32
      = first 4 bytes of tagged_hash("bx1/recipient",
            len(salt) as 4-byte big-endian || salt || script_pubkey)

If the relay's directory maps that number to a different scriptPubKey (or a
malicious directory tries to swap the script it hands the phone), the pin does
not match and expand_tx / verify / sign refuse before any signature is checked.
That is what stops a directory from re-mapping the same id to another script.
The 32-bit pin is the most that fits in the 80-byte budget: finding a script
with the same pin takes about 2**32 hash trials, so this is a consistency check
against re-indexing, not a 256-bit commitment. A phone still has to learn the
intended recipient's scriptPubKey (and its own coin) from a channel the
directory does not control; the pin is what lets it check what the directory
returns. `epoch_salt` lets a protocol epoch rotate the pin mapping without
changing the layout.

Rainbow-table hardening: bind_seq=True mixes a per-transaction `seq` (a 32-bit
counter/nonce, e.g. seq_for_outpoint(funding txid, vout)) into the hashed salt
through dynamic_salt(epoch_salt, seq) = len(salt)||salt||seq. The same address
under seq=1 and seq=2 pins to different values, so a 2**32 collision table an
attacker precomputed for one seq is useless for the next payment. The blob is
still 80 bytes / 111 characters - not a single bit was added to the wire.
`epoch_salt` and `seq` travel outside the blob (directory policy / per-payment
context) and are not secret; seq only makes precomputation non-transferable.
A targeted grind after seq is known still takes 2**32 trials, so the real fix
is to bootstrap the recipient script once through an authenticated channel: the
6-digit / 3-word sas_code(script_pubkey, epoch_salt) helper gives a human a
short out-of-band check of that one-time binding (1e-6 / 2^-24 false accept).

Version 1 has no fee field and no change output: the fee is whatever the
funding output holds above amount_sat. That is only safe when the payment
amount is the whole coin minus a sensible fee. Paying 50,000 sat from a
2,000,000 sat coin would burn 1,950,000 sat to miners, and version 1 has no
way to say otherwise. Version 2 (the default from this revision) therefore
takes 6 bits from pos_in_block, which never needed 22 (a block holds at most
about 16,700 transactions, so 16 bits is enough), and spends them on a fee
rate code. The relay then adds a change output back to the funding script:

    version 2 layout          bits
    version                      2   = 2
    height_delta                20
    pos_in_block                16
    fee_code                     6   fee rate = max(1, (code*code + 3) // 4) sat/vB
    vout                        12
    recipient                   32
    amount_sat                  40   = 128

The change goes back to the same scriptPubKey the coin came from. That reuses
the address, which is a privacy cost, but a feature phone holding one key has
no other script to send it to. If the change would be below the P2TR dust
limit (330 sat), it is dropped and added to the fee, by rule, so the
transaction is still fully determined by the payload.

Both versions refuse a fee above max_feerate (1,000 sat/vB by default) on the
relay side and on the signing side, so a mistyped amount cannot silently pay
miners most of the coin.

A replay needs no counter: once the coin is spent, the same blob describes a
transaction that spends a spent output, and every node rejects it. The
ReplayBook below only saves a relay the work of finding that out again.

Everything in the payload is either covered by the signature (all of it except
the version bits, which are checked) or rejected outright. That is the property
the tests pin down: every single-bit change to an 80-byte blob fails.

The signature is the BIP-341 key-path sighash of the transaction the relay
will build, so verification needs nothing beyond the blob and the directory:
the public key that must have signed comes from the funding output's own
scriptPubKey.

Limits, stated plainly:

  * The relay needs an index from (height, position, vout) to a funding
    transaction. Sharing that index is the privacy cost: the directory learns
    which outpoint you spend. Paying a recipient pin instead of an address
    keeps the recipient out of the blob, not the sender.
  * The recipient field is a 32-bit hash pin of the recipient scriptPubKey
    (recipient_tag). It stops a directory from mapping an id to a different
    script, but 32 bits is not collision-resistant: a chosen attacker script
    can be ground until its pin matches in about 2**32 tries. It is a check
    against re-indexing inside the 128-bit budget, not a 256-bit commitment.
  * Heights count from EPOCH_BASE_HEIGHT, a protocol parameter both sides must
    agree on. 20 bits is about 20 years of blocks.
  * pos_in_block is 22 bits and vout is 12, so the practical limits (4.2M
    transactions per block, 4096 outputs) are not reached today.
  * amount_sat is 40 bits: one blob moves at most 10,995.11627775 BTC.
  * The signature covers the whole transaction, so a relay cannot shave the
    fee, change the destination or split the output. It can refuse to
    broadcast; that is censorship, not theft.
  * That guarantee only holds if the PHONE built the sighash from a correct
    view of its own coin and of the recipient's script. A phone with no data
    connection has to learn both from somewhere. If it learns them from the
    same directory the relay uses, that directory can make the phone sign a
    payment to the wrong script. The recipient script and the coin list have
    to reach the phone by a channel the directory does not control.
  * SMS is not encrypted end to end. The carrier, and anyone who can read the
    carrier's logs, sees the outpoint, the amount and the recipient id, tied
    to the sender's phone number.

Run `python3 smscodec.py` for a demo that signs a payment, prints the SMS
text, expands the blob back into a transaction and verifies it.
"""
from __future__ import annotations

import base64
import os
import struct
import sys

import btclib_min as B

# --------------------------------------------------------------------------- #
# Layout
# --------------------------------------------------------------------------- #
FIELDS_V1: list[tuple[str, int]] = [
    ("version", 2),
    ("height_delta", 20),
    ("pos_in_block", 22),
    ("vout", 12),
    ("recipient", 32),
    ("amount_sat", 40),
]
FIELDS_V2: list[tuple[str, int]] = [
    ("version", 2),
    ("height_delta", 20),
    ("pos_in_block", 16),
    ("fee_code", 6),
    ("vout", 12),
    ("recipient", 32),
    ("amount_sat", 40),
]
LAYOUTS = {1: FIELDS_V1, 2: FIELDS_V2}
FIELDS = FIELDS_V1            # kept for callers that read the original layout
PAYLOAD_BYTES = 16
SIG_BYTES = 64
BLOB_BYTES = PAYLOAD_BYTES + SIG_BYTES

BLOB_VERSION = 1              # original layout, still accepted
BLOB_VERSION_CHANGE = 2       # layout with a fee rate and a change output
SUPPORTED_VERSIONS = (1, 2)
P2TR_DUST_SAT = 330
DEFAULT_MAX_FEERATE = 1_000.0  # sat/vB; above this the fee is almost surely a mistake
EPOCH_BASE_HEIGHT = 900_000
ARMOR_PREFIX = "bx1:"
SMS_MAX_CHARS = 160            # GSM 03.38, one short message
MAX_POS_IN_BLOCK = (1 << 22) - 1
MAX_VOUT = (1 << 12) - 1
MAX_AMOUNT_SAT = (1 << 40) - 1
RECIPIENT_TAG_DOMAIN = "bx1/recipient"
RECIPIENT_TAG_BYTES = 4
SEQ_DOMAIN = "bx1/seq"
SAS_DOMAIN = "bx1/sas"
SAS_DIGITS = 1_000_000
# 16 x 16 = 256 short words, indexed by one byte (three words = 24 bits, the
# same rough strength as six decimal digits ~20 bits).
SAS_HEADS = ("amber", "brisk", "coral", "dusky", "ember", "frost", "grain", "hazel",
             "ivory", "jolly", "kelp", "linen", "mossy", "noble", "olive", "pearl")
SAS_TAILS = ("arch", "bark", "cove", "dawn", "fern", "glade", "hive", "isle",
             "jade", "kite", "lark", "moon", "nest", "onyx", "peak", "reef")
SAS_WORDS = tuple("%s-%s" % (h, t) for h in SAS_HEADS for t in SAS_TAILS)
assert len(SAS_WORDS) == 256

for _layout in LAYOUTS.values():
    assert sum(bits for _, bits in _layout) == PAYLOAD_BYTES * 8
    assert _layout[0] == ("version", 2)


def fee_rate_for_code(code: int) -> int:
    """sat/vB for a 6-bit fee code. Integer only, so every implementation agrees.
    0..63 maps to 1, 1, 1, 3, 4, 7, 10, 13, 16, ... 900, 930, 961, 993."""
    if not 0 <= code < 64:
        raise CodecError("fee_code out of range: %d" % code)
    return max(1, (code * code + 3) // 4)


def code_for_fee_rate(rate: float) -> int:
    """Smallest code whose rate is at least `rate` sat/vB."""
    for code in range(64):
        if fee_rate_for_code(code) >= rate:
            return code
    raise CodecError("fee rate %.1f sat/vB is above the largest code (993)" % rate)


def _layout(version: int):
    try:
        return LAYOUTS[version]
    except KeyError:
        raise CodecError("unsupported blob version: %d" % version) from None


class CodecError(ValueError):
    """Any blob that does not decode to a valid, verifiable payment."""


# --------------------------------------------------------------------------- #
# Recipient pin
# --------------------------------------------------------------------------- #
def dynamic_salt(epoch_salt: bytes = b"", seq: int = 0) -> bytes:
    """len(epoch_salt) (4 B BE) || epoch_salt || seq (4 B BE).

    Mixing a per-transaction `seq` into the salt makes the pin a function of
    (scriptPubKey, epoch_salt, seq): a table of 2**32 script->pin pairs built
    for one seq no longer matches a payment under another seq.
    """
    if not isinstance(epoch_salt, (bytes, bytearray)):
        raise CodecError("epoch_salt must be bytes")
    try:
        s = int(seq)
    except (TypeError, ValueError):
        raise CodecError("seq must be a 32-bit integer") from None
    if s < 0 or s >= (1 << 32):
        raise CodecError("seq out of range: %d not in [0, 2**32)" % s)
    salt = bytes(epoch_salt)
    return struct.pack(">I", len(salt)) + salt + struct.pack(">I", s)


def seq_for_outpoint(txid: bytes, vout: int = 0) -> int:
    """A deterministic per-transaction seq derived from the funding outpoint.

    txid is the consensus (internal) byte order, or a 64-char hex string.
    Both phone and relay derive the same seq from the outpoint they already
    have; an attacker cannot precompute a universal table for it.
    """
    if isinstance(txid, str):
        txid = bytes.fromhex(txid)[::-1]
    if not isinstance(txid, (bytes, bytearray)) or len(txid) != 32:
        raise CodecError("txid must be 32 bytes")
    if int(vout) < 0 or int(vout) >= (1 << 32):
        raise CodecError("vout out of range")
    msg = bytes(txid) + struct.pack("<I", int(vout))
    return int.from_bytes(B.tagged_hash(SEQ_DOMAIN, msg)[:4], "big")


def recipient_tag(script_pubkey: bytes, epoch_salt: bytes = b"", seq: int = 0,
                  bind_seq: bool = False) -> int:
    """Deterministic 32-bit pin of a recipient scriptPubKey.

    The 32-bit `recipient` payload field carries this value instead of a
    sequential directory id. A relay (and the phone before it signs) checks
    recipient_tag(directory.script_for(recipient), epoch_salt, seq, bind_seq)
    == recipient and refuses the payment if the directory returns a different
    scriptPubKey.

    The preimage is length-prefixed so an epoch salt cannot be shifted into the
    script: tagged_hash("bx1/recipient", len(salt) (4-byte big-endian) || salt
    || script_pubkey)[:4], read as a big-endian unsigned 32-bit integer.
    With bind_seq=True the salt is dynamic_salt(epoch_salt, seq), so the tag
    also commits to the transaction seq without changing the 80-byte blob.
    bind_seq defaults to False: existing tags (seq=0, un-salted dynamics) are
    unchanged for old blobs/directories.
    """
    if not isinstance(script_pubkey, (bytes, bytearray)) or len(script_pubkey) == 0:
        raise CodecError("recipient scriptPubKey must be non-empty bytes")
    if not isinstance(epoch_salt, (bytes, bytearray)):
        raise CodecError("epoch_salt must be bytes")
    salt = dynamic_salt(epoch_salt, seq) if bind_seq else bytes(epoch_salt)
    msg = struct.pack(">I", len(salt)) + salt + bytes(script_pubkey)
    return int.from_bytes(B.tagged_hash(RECIPIENT_TAG_DOMAIN, msg)[:RECIPIENT_TAG_BYTES], "big")


def sas_code(script_pubkey: bytes, epoch_salt: bytes = b"", seq: int = 0,
             bind_seq: bool = False, word_form: bool = False) -> str:
    """Short out-of-band check code for the one-time recipient bootstrap.

    Domain-separated from the pin: tagged_hash("bx1/sas", len(salt)||salt||
    script_pubkey). Default is six decimal digits (first 3 digest bytes mod
    1,000,000, zero-padded); word_form=True is three space-separated words from
    the 256-word list, one per digest byte 3..5 (24 bits). A user compares this
    once over a trusted channel (phone screen vs. merchant/ATM receipt) to
    confirm the scriptPubKey the directory serves is the intended one. It is a
    1-in-10**6 (digits) / 2**-24 (words) check, not an authentication protocol;
    if the comparison channel itself is compromised it can be relayed.
    """
    if not isinstance(script_pubkey, (bytes, bytearray)) or len(script_pubkey) == 0:
        raise CodecError("recipient scriptPubKey must be non-empty bytes")
    if not isinstance(epoch_salt, (bytes, bytearray)):
        raise CodecError("epoch_salt must be bytes")
    salt = dynamic_salt(epoch_salt, seq) if bind_seq else bytes(epoch_salt)
    msg = struct.pack(">I", len(salt)) + salt + bytes(script_pubkey)
    digest = B.tagged_hash(SAS_DOMAIN, msg)
    if word_form:
        return " ".join(SAS_WORDS[b] for b in digest[3:6])
    return "%06d" % (int.from_bytes(digest[:3], "big") % SAS_DIGITS)


# --------------------------------------------------------------------------- #
# Bit-exact payload
# --------------------------------------------------------------------------- #
def pack(payload: dict) -> bytes:
    """Pack the payload fields into 16 bytes. Raises on any out-of-range value.
    The layout is chosen by payload["version"]; an unknown version is packed
    with the version-1 layout so that tests can build such blobs."""
    acc = 0
    layout = LAYOUTS.get(int(payload.get("version", BLOB_VERSION)), FIELDS_V1)
    for name, bits in layout:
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
    version = acc >> (PAYLOAD_BYTES * 8 - 2)
    out = {}
    for name, bits in reversed(LAYOUTS.get(version, FIELDS_V1)):
        out[name] = acc & ((1 << bits) - 1)
        acc >>= bits
    return out


def pack_divmod(payload: dict) -> bytes:
    """A second, independently ordered packer, used only to prove bit-exactness."""
    acc = 0
    shift = 0
    layout = LAYOUTS.get(int(payload.get("version", BLOB_VERSION)), FIELDS_V1)
    for name, bits in reversed(layout):
        v = int(payload[name])
        if v < 0 or v >= (1 << bits):
            raise CodecError("%s out of range" % name)
        acc += v << shift
        shift += bits
    return acc.to_bytes(PAYLOAD_BYTES, "big")


def absolute_height(payload: dict) -> int:
    return EPOCH_BASE_HEIGHT + payload["height_delta"]


def make_payload(confirm_height: int, pos_in_block: int, vout: int,
                 recipient: int | None = None,
                 amount_sat: int = 0, version: int | None = None,
                 fee_rate: float | None = None,
                 recipient_spk: bytes | None = None,
                 epoch_salt: bytes = b"",
                 seq: int = 0, bind_seq: bool = False) -> dict:
    """Build a payload dict from human-meaningful values.

    Give `fee_rate` (sat/vB) to get a version-2 payload with a change output.
    Without it the payload is version 1, as before.

    The `recipient` field is a 32-bit recipient_tag() pin. Pass `recipient_spk`
    instead of `recipient` to compute it from the scriptPubKey directly;
    pass seq and bind_seq=True to mix a per-transaction seq into the salt
    (dynamic_salt), which makes precomputed pin tables non-transferable.
    """
    if recipient is None:
        if recipient_spk is None:
            raise CodecError("make_payload needs recipient or recipient_spk")
        recipient = recipient_tag(recipient_spk, epoch_salt, seq=seq, bind_seq=bind_seq)
    if confirm_height < EPOCH_BASE_HEIGHT:
        raise CodecError("height below EPOCH_BASE_HEIGHT (%d)" % EPOCH_BASE_HEIGHT)
    if version is None:
        version = BLOB_VERSION_CHANGE if fee_rate is not None else BLOB_VERSION
    if version == BLOB_VERSION_CHANGE:
        return {
            "version": version,
            "height_delta": confirm_height - EPOCH_BASE_HEIGHT,
            "pos_in_block": pos_in_block,
            "fee_code": code_for_fee_rate(1.0 if fee_rate is None else fee_rate),
            "vout": vout,
            "recipient": recipient,
            "amount_sat": amount_sat,
        }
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

    `recipient_salt` is the optional protocol epoch salt the pin was computed
    with (b"" by default); expand_tx checks recipient_tag(script) against the
    payload's `recipient` field and refuses a mismatch. `bind_seq` + `seq`
    enable the per-transaction seq binding (dynamic_salt) for that directory.
    """

    recipient_salt: bytes = b""
    bind_seq: bool = False
    recipient_seq: int = 0

    def prevout(self, height: int, pos_in_block: int, vout: int):
        raise NotImplementedError

    def script_for(self, recipient: int) -> bytes:
        raise NotImplementedError


class DictDirectory(Directory):
    """A Directory backed by two dictionaries. Used by the tests and the demo."""

    def __init__(self, prevouts: dict, recipients: dict, epoch_salt: bytes = b"",
                 bind_seq: bool = False, seq: int = 0):
        self.prevouts = prevouts          # (height, pos, vout) -> (txid, TxOut)
        self.recipients = recipients      # recipient pin -> scriptPubKey
        self.recipient_salt = bytes(epoch_salt)
        self.bind_seq = bool(bind_seq)
        self.recipient_seq = int(seq)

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


def _pin_settings(directory: Directory, epoch_salt: bytes | None,
                  seq: int | None, bind_seq: bool | None) -> tuple[bytes, int, bool]:
    """Resolve salt, seq and bind_seq: explicit argument first, then the directory."""
    salt = (getattr(directory, "recipient_salt", b"") if epoch_salt is None
            else bytes(epoch_salt))
    s = getattr(directory, "recipient_seq", 0) if seq is None else int(seq)
    bind = getattr(directory, "bind_seq", False) if bind_seq is None else bool(bind_seq)
    return salt, s, bind


def expand_tx(payload: dict, directory: Directory, epoch_salt: bytes | None = None,
              seq: int | None = None, bind_seq: bool | None = None) -> tuple[B.Tx, B.TxOut]:
    """Build the transaction a payload describes.

    One input (the named funding output), one output (the recipient, for the
    exact amount in the payload), version 2 with RBF signalling, no locktime.
    The fee is whatever the funding output holds above amount_sat.

    The recipient pin is checked right here, before the caller signs or
    verifies: the directory's scriptPubKey must hash to the 32-bit `recipient`
    field, otherwise no transaction is built at all. With bind_seq=True the
    hash is recipient_tag(dest, salt, seq, bind_seq=True).
    """
    height = absolute_height(payload)
    txid, prevout = directory.prevout(height, payload["pos_in_block"], payload["vout"])
    dest = directory.script_for(payload["recipient"])
    salt, s, bind = _pin_settings(directory, epoch_salt, seq, bind_seq)
    pin = recipient_tag(dest, salt, seq=s, bind_seq=bind)
    if pin != payload["recipient"]:
        raise CodecError(
            "recipient pin mismatch: payload carries %d but the directory's scriptPubKey pins to %d"
            % (payload["recipient"], pin))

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

    if payload.get("version") == BLOB_VERSION_CHANGE:
        # Version 2: change back to the funding script at the coded fee rate.
        rate = fee_rate_for_code(payload["fee_code"])
        tx.outputs.append(B.TxOut(0, prevout.script_pubkey))
        fee = rate * tx.vsize()
        change = prevout.value - amount - fee
        if change >= P2TR_DUST_SAT:
            tx.outputs[1].value = change
        else:
            tx.outputs.pop()                  # dust change goes to the fee, by rule
            if prevout.value - amount < rate * tx.vsize():
                raise CodecError("funding output %d sat cannot pay %d sat plus the fee "
                                 "at %d sat/vB" % (prevout.value, amount, rate))
    return tx, prevout


def sighash_for(tx: B.Tx, prevout: B.TxOut) -> bytes:
    return B.taproot_sighash(tx, 0, [prevout], B.SIGHASH_DEFAULT)


# --------------------------------------------------------------------------- #
# Signing and verifying
# --------------------------------------------------------------------------- #
def _fee_of(tx: B.Tx, prevout: B.TxOut) -> int:
    return prevout.value - sum(o.value for o in tx.outputs)


def sign(payload: dict, directory: Directory, seckey: bytes,
         max_feerate: float = DEFAULT_MAX_FEERATE,
         epoch_salt: bytes | None = None,
         seq: int | None = None, bind_seq: bool | None = None) -> bytes:
    """Return the 80-byte blob for this payload.

    The funding output must be a P2TR key-path output of `seckey`; the tweak is
    applied here, exactly as a wallet would. Refuses to sign a payment whose
    fee rate is above `max_feerate`, the usual sign of a mistyped amount, and
    refuses a directory whose scriptPubKey does not match the recipient pin.
    """
    tx, prevout = expand_tx(payload, directory, epoch_salt=epoch_salt, seq=seq, bind_seq=bind_seq)
    fee = _fee_of(tx, prevout)
    if max_feerate and fee / tx.vsize() > max_feerate:
        raise CodecError("refusing to sign: fee %d sat is %.0f sat/vB, above %.0f. "
                         "Use a version-2 payload with a fee rate, or pay the whole coin"
                         % (fee, fee / tx.vsize(), max_feerate))
    msg = sighash_for(tx, prevout)
    tweaked = B.taproot_tweak_seckey(seckey, None)
    sig = B.schnorr_sign(msg, tweaked)
    return pack(payload) + sig


def _output_key(script_pubkey: bytes) -> bytes:
    if len(script_pubkey) != 34 or script_pubkey[0] != 0x51 or script_pubkey[1] != 0x20:
        raise CodecError("funding output is not P2TR")
    return script_pubkey[2:]


def verify(blob: bytes, directory: Directory, min_feerate: float = 1.0,
           max_feerate: float = DEFAULT_MAX_FEERATE,
           epoch_salt: bytes | None = None,
           seq: int | None = None, bind_seq: bool | None = None) -> dict:
    """Verify a blob against the directory and return the decoded payload.

    Nothing outside the blob and the directory is needed: the public key that
    must have signed it is the one committed to by the funding output the blob
    names. `min_feerate` is the relay's own policy floor, applied to the fee
    the blob implies. `max_feerate` is a ceiling: a blob that would pay far
    more than any block needs is refused instead of broadcast (0 disables it).
    A directory whose resolved scriptPubKey does not match the 32-bit
    recipient pin is refused inside expand_tx, before signature verification.
    """
    if len(blob) != BLOB_BYTES:
        raise CodecError("blob must be %d bytes, got %d" % (BLOB_BYTES, len(blob)))
    payload = unpack(blob[:PAYLOAD_BYTES])
    sig = blob[PAYLOAD_BYTES:]
    if payload["version"] not in SUPPORTED_VERSIONS:
        raise CodecError("unsupported blob version: %d" % payload["version"])

    tx, prevout = expand_tx(payload, directory, epoch_salt=epoch_salt, seq=seq, bind_seq=bind_seq)
    msg = sighash_for(tx, prevout)
    if not B.schnorr_verify(msg, _output_key(prevout.script_pubkey), sig):
        raise CodecError("signature does not cover this payment")

    fee = _fee_of(tx, prevout)
    effective = fee / tx.vsize()
    if effective < min_feerate:
        raise CodecError("fee %d sat gives %.2f sat/vB, below the relay floor of %.2f"
                         % (fee, effective, min_feerate))
    if max_feerate and effective > max_feerate:
        raise CodecError("fee %d sat gives %.0f sat/vB, above the relay ceiling of %.0f"
                         % (fee, effective, max_feerate))
    return payload


def build_signed_tx(blob: bytes, directory: Directory,
                    epoch_salt: bytes | None = None,
                    seq: int | None = None, bind_seq: bool | None = None) -> B.Tx:
    """The transaction a relay would broadcast for this blob, witness included."""
    payload = unpack(blob[:PAYLOAD_BYTES])
    if payload["version"] not in SUPPORTED_VERSIONS:
        raise CodecError("unsupported blob version: %d" % payload["version"])
    tx, _ = expand_tx(payload, directory, epoch_salt=epoch_salt, seq=seq, bind_seq=bind_seq)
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


_B64URL = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def dearmor(text: str) -> bytes:
    """Strict decoding: whitespace from message wrapping is removed, anything
    else outside the base64url alphabet is refused, and the text must be the
    one canonical encoding of the blob (no stray trailing bits)."""
    t = "".join(text.split())
    if t.lower().startswith(ARMOR_PREFIX):
        t = t[len(ARMOR_PREFIX):]
    bad = set(t) - _B64URL
    if bad:
        raise CodecError("not a valid bx1 blob: unexpected characters %r" % "".join(sorted(bad)))
    padding = "=" * (-len(t) % 4)
    try:
        blob = base64.urlsafe_b64decode(t + padding)
    except Exception as exc:                                   # noqa: BLE001
        raise CodecError("not a valid bx1 blob: %s" % exc) from None
    if len(blob) != BLOB_BYTES:
        raise CodecError("decoded %d bytes, expected %d" % (len(blob), BLOB_BYTES))
    if base64.urlsafe_b64encode(blob).decode().rstrip("=") != t:
        raise CodecError("not a valid bx1 blob: non-canonical encoding")
    return blob


def decode_text(text: str, directory: Directory, min_feerate: float = 1.0,
                epoch_salt: bytes | None = None,
                seq: int | None = None, bind_seq: bool | None = None) -> dict:
    """One call for the relay: SMS text in, verified payload out."""
    return verify(dearmor(text), directory, min_feerate=min_feerate, epoch_salt=epoch_salt,
                  seq=seq, bind_seq=bind_seq)


# --------------------------------------------------------------------------- #
# Replay
# --------------------------------------------------------------------------- #
class ReplayBook:
    """Remembers signatures a relay has already seen.

    This is a cache, not a defence: what stops a replay is that the coin is
    already spent, so nodes reject the same transaction a second time. The
    book only saves a relay the cost of re-expanding and re-checking a
    captured SMS.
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
    rec_tag = recipient_tag(rec_spk)
    print("recipient pin:", rec_tag, " (recipient_tag of the recipient scriptPubKey)")
    directory = DictDirectory(
        prevouts={(height, pos, vout): (txid, B.TxOut(funding_value, funding_spk))},
        recipients={rec_tag: rec_spk},
    )

    amount = 1_900_000
    payload = make_payload(confirm_height=height, pos_in_block=pos, vout=vout,
                           recipient=rec_tag, amount_sat=amount)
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

    # Version 2: a small payment from the same coin, with change.
    small = make_payload(confirm_height=height, pos_in_block=pos, vout=vout,
                         recipient=rec_tag, amount_sat=50_000, fee_rate=10)
    blob2 = sign(small, directory, seckey)
    tx2 = build_signed_tx(blob2, directory)
    fee2 = funding_value - sum(o.value for o in tx2.outputs)
    print("\nversion 2  : pay 50,000 sat from the 2,000,000 sat coin at %d sat/vB"
          % fee_rate_for_code(small["fee_code"]))
    print("  SMS text : %s (%d characters)" % (armor(blob2), len(armor(blob2))))
    print("  outputs  : %s" % ", ".join("%d sat" % o.value for o in tx2.outputs))
    print("  fee      : %d sat for %d vB, verifies: %s"
          % (fee2, tx2.vsize(), B.verify_p2tr(tx2, 0, tx2._prevouts)))
    v1_small = make_payload(confirm_height=height, pos_in_block=pos, vout=vout,
                            recipient=rec_tag, amount_sat=50_000)
    print("  the same payment as version 1 ->", _try(sign, v1_small, directory, seckey))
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
