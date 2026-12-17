"""
psbt_export.py - BIP-174 PSBT export and import for the BX-Vault transactions.

The vault's transactions are built by code in this repository, which is fine
for a prototype and useless for a user with a hardware wallet. A PSBT is the
interchange format that lets a wallet that is not this repository hold the key:
the transaction is described in full, the signature is produced elsewhere, and
the result comes back to be broadcast.

What this module does
---------------------
    export:  vault_proto.py / refresh_chain.py transactions  ->  PSBT
    import:  PSBT  ->  the same transaction, signatures verified
    sign:    an already-exported PSBT  ->  a signature inside it
             (the role an external signer plays; used by the tests)

The four transactions that matter here are all taproot, and three of them are
script-path spends of the note, so the fields are those of BIP-371 as well as
BIP-174:

    deposit          key path   witness_utxo, tap_internal_key
    cancel           cold leaf  witness_utxo, tap_internal_key, tap_merkle_root,
                                tap_leaf_script (control block), sighash type 0x81
    refresh stage Ri cold leaf  the same, sighash type 0x01
    voucher spend    hot leaf   the same, against the voucher script

Why the sighash type is written into the file
---------------------------------------------
The cancel is signed ANYONECANPAY|ALL so a tower can attach a fee input later.
A signer that signs SIGHASH_ALL instead produces a signature that verifies
against nothing the tower can broadcast, and the failure only shows up when the
user most needs it. PSBT_IN_SIGHASH_TYPE is a statement of intent, and the
finalizer is required to refuse a signature that does not match it (BIP-174,
Input Finalizer). So the mode travels with the transaction.

What this module deliberately does not do
-----------------------------------------
* No derivation paths (tap_bip32_derivation). The keys here are derived from
  hashes, not from a seed, so there is no path to write down. A real wallet
  fills this field, and it is what lets a hardware signer recognise a key as
  its own; the field is supported on import, not invented on export.
* No PSBTv2 (BIP-370). The global version field is read, and only 0 is
  accepted; the vault's transactions are small enough that version 0 is right.
* No MuSig2, so a cold side that is really 2-of-3 in production is one key here.
* No fee estimation. The transaction sizes are measured, the fee is the
  caller's.

Tested against
--------------
The official test vectors are in vectors/ and are read by tests/test_psbt.py:
every invalid PSBT in BIP-174 and BIP-371 must be refused, and every valid one
must re-serialize byte for byte. `psbt_node_check.py` then hands the exported
PSBTs to Bitcoin Core 32.1 (`decodepsbt`, `finalizepsbt`) and compares the
result with this module's own extraction.
"""
from __future__ import annotations

import base64
import json
import os
import struct

import btclib_min as B

MAGIC = b"psbt\xff"

# --- BIP-174 global types ---------------------------------------------------------
PSBT_GLOBAL_UNSIGNED_TX = 0x00
PSBT_GLOBAL_XPUB = 0x01
PSBT_GLOBAL_VERSION = 0xFB
PSBT_GLOBAL_PROPRIETARY = 0xFC

# --- BIP-174 / BIP-371 input types ------------------------------------------------
PSBT_IN_NON_WITNESS_UTXO = 0x00
PSBT_IN_WITNESS_UTXO = 0x01
PSBT_IN_PARTIAL_SIG = 0x02
PSBT_IN_SIGHASH_TYPE = 0x03
PSBT_IN_REDEEM_SCRIPT = 0x04
PSBT_IN_WITNESS_SCRIPT = 0x05
PSBT_IN_BIP32_DERIVATION = 0x06
PSBT_IN_FINAL_SCRIPTSIG = 0x07
PSBT_IN_FINAL_SCRIPTWITNESS = 0x08
PSBT_IN_POR_COMMITMENT = 0x09
PSBT_IN_RIPEMD160 = 0x0A
PSBT_IN_SHA256 = 0x0B
PSBT_IN_HASH160 = 0x0C
PSBT_IN_HASH256 = 0x0D
PSBT_IN_PREVIOUS_TXID = 0x0E
PSBT_IN_OUTPUT_INDEX = 0x0F
PSBT_IN_SEQUENCE = 0x10
PSBT_IN_REQUIRED_TIME_LOCKTIME = 0x11
PSBT_IN_REQUIRED_HEIGHT_LOCKTIME = 0x12
PSBT_IN_TAP_KEY_SIG = 0x13
PSBT_IN_TAP_SCRIPT_SIG = 0x14
PSBT_IN_TAP_LEAF_SCRIPT = 0x15
PSBT_IN_TAP_BIP32_DERIVATION = 0x16
PSBT_IN_TAP_INTERNAL_KEY = 0x17
PSBT_IN_TAP_MERKLE_ROOT = 0x18

# --- BIP-174 / BIP-371 output types -----------------------------------------------
PSBT_OUT_REDEEM_SCRIPT = 0x00
PSBT_OUT_WITNESS_SCRIPT = 0x01
PSBT_OUT_BIP32_DERIVATION = 0x02
PSBT_OUT_AMOUNT = 0x03
PSBT_OUT_SCRIPT = 0x04
PSBT_OUT_TAP_INTERNAL_KEY = 0x05
PSBT_OUT_TAP_TREE = 0x06
PSBT_OUT_TAP_BIP32_DERIVATION = 0x07

TAPSCRIPT_LEAF_VERSION = B.LEAF_VERSION_TAPSCRIPT  # 0xc0


class PSBTError(ValueError):
    """A PSBT that is not valid under BIP-174 / BIP-371, or that this module
    cannot represent."""


# ---------------------------------------------------------------------------------
# key-value map codec
# ---------------------------------------------------------------------------------

def key(type_: int, keydata: bytes = b"") -> bytes:
    """A PSBT key: one type byte, then optional key data."""
    return bytes([type_]) + keydata


def ser_compact(n: int) -> bytes:
    return B.compact_size(n)


def ser_map(kv: dict[bytes, bytes]) -> bytes:
    """Serialize one key-value map, in the order the map holds its keys.

    BIP-174 requires keys to be unique, not ordered, and the official vectors
    are not all sorted. Preserving the order a file was read in is what makes a
    parse and a re-serialize byte-identical; the exporters below happen to add
    fields in ascending type order, which is also what Bitcoin Core writes.
    """
    out = bytearray()
    for k in kv:
        if not k:
            raise PSBTError("a key cannot be empty")
        out += ser_compact(len(k)) + k
        out += ser_compact(len(kv[k])) + kv[k]
    out += b"\x00"
    return bytes(out)


def read_map(raw: bytes, off: int) -> tuple[dict[bytes, bytes], int]:
    kv: dict[bytes, bytes] = {}
    while True:
        if off >= len(raw):
            raise PSBTError("truncated map: no terminator")
        klen, off = B.read_compact_size(raw, off)
        if klen == 0:
            return kv, off
        if off + klen > len(raw):
            raise PSBTError("truncated key")
        k = raw[off:off + klen]
        off += klen
        if off >= len(raw):
            raise PSBTError("truncated value length")
        vlen, off = B.read_compact_size(raw, off)
        if off + vlen > len(raw):
            raise PSBTError("truncated value")
        v = raw[off:off + vlen]
        off += vlen
        if k in kv:
            raise PSBTError("duplicate key %s in one map" % k.hex())
        kv[k] = v


def ser_txout(out: B.TxOut) -> bytes:
    return struct.pack("<q", out.value) + ser_compact(len(out.script_pubkey)) + out.script_pubkey


def parse_txout(raw: bytes) -> B.TxOut:
    if len(raw) < 8:
        raise PSBTError("witness utxo shorter than 8 bytes")
    value = struct.unpack_from("<q", raw, 0)[0]
    slen, off = B.read_compact_size(raw, 8)
    if off + slen != len(raw):
        raise PSBTError("witness utxo script length does not match the value")
    return B.TxOut(value, raw[off:])


def ser_witness(stack: list[bytes]) -> bytes:
    out = bytearray(ser_compact(len(stack)))
    for item in stack:
        out += ser_compact(len(item)) + item
    return bytes(out)


def parse_witness(raw: bytes) -> list[bytes]:
    n, off = B.read_compact_size(raw, 0)
    stack = []
    for _ in range(n):
        ln, off = B.read_compact_size(raw, off)
        if off + ln > len(raw):
            raise PSBTError("truncated witness item")
        stack.append(raw[off:off + ln])
        off += ln
    if off != len(raw):
        raise PSBTError("trailing bytes after the witness stack")
    return stack


# ---------------------------------------------------------------------------------
# the PSBT itself
# ---------------------------------------------------------------------------------

class PSBT:
    """A BIP-174 (version 0) PSBT.

    The key-value maps are kept exactly as bytes, so an unknown or unsupported
    field survives a parse and a re-serialize untouched. Everything typed is
    read and written through the accessors below.
    """

    def __init__(self, tx: B.Tx | None = None):
        self.tx: B.Tx | None = tx
        self.global_map: dict[bytes, bytes] = {}
        self.input_maps: list[dict[bytes, bytes]] = [{} for _ in tx.inputs] if tx else []
        self.output_maps: list[dict[bytes, bytes]] = [{} for _ in tx.outputs] if tx else []

    # -- serialization ------------------------------------------------------------
    def to_bytes(self) -> bytes:
        if self.tx is None:
            raise PSBTError("no unsigned transaction")
        out = bytearray(MAGIC)
        glob = dict(self.global_map)
        glob[key(PSBT_GLOBAL_UNSIGNED_TX)] = self.tx.serialize(with_witness=False)
        out += ser_map(glob)
        for m in self.input_maps:
            out += ser_map(m)
        for m in self.output_maps:
            out += ser_map(m)
        return bytes(out)

    def to_base64(self) -> str:
        return base64.b64encode(self.to_bytes()).decode()

    def to_hex(self) -> str:
        return self.to_bytes().hex()

    @classmethod
    def from_bytes(cls, raw: bytes) -> "PSBT":
        if not raw.startswith(MAGIC):
            raise PSBTError("not a PSBT: magic %r" % raw[:5])
        off = len(MAGIC)
        glob, off = read_map(raw, off)
        utx = glob.get(key(PSBT_GLOBAL_UNSIGNED_TX))
        if utx is None:
            raise PSBTError("no PSBT_GLOBAL_UNSIGNED_TX")
        try:
            tx = B.Tx.deserialize(utx)
        except Exception as exc:                                    # noqa: BLE001
            raise PSBTError("unsigned transaction does not parse: %s" % exc) from None
        if utx != tx.serialize(with_witness=False):
            raise PSBTError("the unsigned transaction is not in non-witness serialization")
        p = cls.__new__(cls)
        p.tx = tx
        p.global_map = glob
        p.input_maps = []
        p.output_maps = []
        for _ in range(len(tx.inputs)):
            m, off = read_map(raw, off)
            p.input_maps.append(m)
        for _ in range(len(tx.outputs)):
            m, off = read_map(raw, off)
            p.output_maps.append(m)
        if off != len(raw):
            raise PSBTError("trailing bytes: %d != %d" % (off, len(raw)))
        p.validate()
        return p

    @classmethod
    def from_base64(cls, text: str) -> "PSBT":
        return cls.from_bytes(base64.b64decode("".join(text.split()), validate=True))

    @classmethod
    def from_hex(cls, text: str) -> "PSBT":
        return cls.from_bytes(bytes.fromhex("".join(text.split())))

    # -- validation ---------------------------------------------------------------
    def validate(self) -> "PSBT":
        """Every rule this module can check without executing a script."""
        if self.tx is None:
            raise PSBTError("no unsigned transaction")
        # BIP-174: the unsigned transaction must have no signatures in it.
        if self.tx.serialize(with_witness=False) != self.tx.serialize(with_witness=True):
            raise PSBTError("the unsigned transaction carries witnesses")
        for i, ti in enumerate(self.tx.inputs):
            if ti.script_sig:
                raise PSBTError("input %d has a scriptSig in the unsigned transaction" % i)
            if ti.witness:
                raise PSBTError("input %d has a witness in the unsigned transaction" % i)
        if key(PSBT_GLOBAL_VERSION) in self.global_map:
            v = self.global_map[key(PSBT_GLOBAL_VERSION)]
            if len(v) != 4:
                raise PSBTError("global version must be 4 bytes")
            if struct.unpack("<I", v)[0] != 0:
                raise PSBTError("PSBT version %d is not supported (version 0 only)"
                                % struct.unpack("<I", v)[0])
        if len(self.input_maps) != len(self.tx.inputs):
            raise PSBTError("%d input maps for %d inputs"
                            % (len(self.input_maps), len(self.tx.inputs)))
        if len(self.output_maps) != len(self.tx.outputs):
            raise PSBTError("%d output maps for %d outputs"
                            % (len(self.output_maps), len(self.tx.outputs)))
        for i, m in enumerate(self.input_maps):
            for k, v in m.items():
                _check_input_field(i, k, v, self.tx)
        for i, m in enumerate(self.output_maps):
            for k, v in m.items():
                _check_output_field(i, k, v)
        return self

    # -- generic access -----------------------------------------------------------
    def get(self, i: int, type_: int, keydata: bytes = b"") -> bytes | None:
        return self.input_maps[i].get(key(type_, keydata))

    def put(self, i: int, type_: int, value: bytes, keydata: bytes = b"") -> None:
        self.input_maps[i][key(type_, keydata)] = value

    def out_get(self, i: int, type_: int, keydata: bytes = b"") -> bytes | None:
        return self.output_maps[i].get(key(type_, keydata))

    def out_put(self, i: int, type_: int, value: bytes, keydata: bytes = b"") -> None:
        self.output_maps[i][key(type_, keydata)] = value

    # -- UTXOs --------------------------------------------------------------------
    def set_witness_utxo(self, i: int, out: B.TxOut) -> None:
        self.put(i, PSBT_IN_WITNESS_UTXO, ser_txout(out))

    def witness_utxo(self, i: int) -> B.TxOut | None:
        raw = self.get(i, PSBT_IN_WITNESS_UTXO)
        return None if raw is None else parse_txout(raw)

    def set_non_witness_utxo(self, i: int, tx: B.Tx) -> None:
        self.put(i, PSBT_IN_NON_WITNESS_UTXO, tx.serialize())

    def non_witness_utxo(self, i: int) -> B.Tx | None:
        raw = self.get(i, PSBT_IN_NON_WITNESS_UTXO)
        if raw is None:
            return None
        try:
            return B.Tx.deserialize(raw)
        except Exception as exc:                                    # noqa: BLE001
            raise PSBTError("non-witness utxo does not parse: %s" % exc) from None

    def prevout(self, i: int) -> B.TxOut:
        """The output this input spends, from whichever UTXO field carries it."""
        w = self.witness_utxo(i)
        if w is not None:
            return w
        nw = self.non_witness_utxo(i)
        if nw is not None:
            ti = self.tx.inputs[i]
            if nw.txid() != ti.prev_txid:
                raise PSBTError("non-witness utxo at input %d is not the prevout" % i)
            if ti.prev_vout >= len(nw.outputs):
                raise PSBTError("non-witness utxo has no output %d" % ti.prev_vout)
            return nw.outputs[ti.prev_vout]
        raise PSBTError("input %d has no UTXO, so its signature cannot be checked" % i)

    def prevouts(self) -> list[B.TxOut]:
        return [self.prevout(i) for i in range(len(self.tx.inputs))]

    def amount(self, i: int) -> int:
        """What an input is worth, or a PSBTError when the UTXO is absent."""
        return self.prevout(i).value

    # -- taproot fields -----------------------------------------------------------
    def set_tap_internal_key(self, i: int, xonly: bytes) -> None:
        if len(xonly) != 32:
            raise PSBTError("tap internal key must be 32 bytes")
        self.put(i, PSBT_IN_TAP_INTERNAL_KEY, xonly)

    def tap_internal_key(self, i: int) -> bytes | None:
        return self.get(i, PSBT_IN_TAP_INTERNAL_KEY)

    def set_tap_merkle_root(self, i: int, root: bytes) -> None:
        if len(root) != 32:
            raise PSBTError("tap merkle root must be 32 bytes")
        self.put(i, PSBT_IN_TAP_MERKLE_ROOT, root)

    def tap_merkle_root(self, i: int) -> bytes | None:
        return self.get(i, PSBT_IN_TAP_MERKLE_ROOT)

    def add_tap_leaf_script(self, i: int, control_block: bytes, script: bytes,
                            leaf_version: int = TAPSCRIPT_LEAF_VERSION) -> None:
        """BIP-371 stores the leaf as <script> <leaf version>, with no length in
        front: the value's length is the script's length plus one."""
        self.put(i, PSBT_IN_TAP_LEAF_SCRIPT, script + bytes([leaf_version]), control_block)

    def tap_leaf_scripts(self, i: int) -> list[tuple[bytes, bytes, int]]:
        """[(control block, script, leaf version)] in the order the map holds them."""
        out = []
        for k, v in self.input_maps[i].items():
            if k[0] == PSBT_IN_TAP_LEAF_SCRIPT:
                if len(v) < 2:
                    raise PSBTError("tap leaf script too short to hold a script and a version")
                out.append((k[1:], v[:-1], v[-1]))
        return out

    def set_tap_script_sig(self, i: int, xonly: bytes, leaf_hash: bytes, sig: bytes) -> None:
        self.put(i, PSBT_IN_TAP_SCRIPT_SIG, sig, xonly + leaf_hash)

    def tap_script_sigs(self, i: int) -> dict[tuple[bytes, bytes], bytes]:
        out = {}
        for k, v in self.input_maps[i].items():
            if k[0] == PSBT_IN_TAP_SCRIPT_SIG:
                out[(k[1:33], k[33:65])] = v
        return out

    def add_tap_bip32_derivation(self, i: int, xonly: bytes, fingerprint: bytes,
                                 path: list[int], hashes: list[bytes] | None = None) -> None:
        """Only used when importing a wallet's PSBT; this module never invents one."""
        if len(xonly) != 32:
            raise PSBTError("tap derivation key must be 32 bytes")
        hashes = hashes or []
        value = ser_compact(len(hashes)) + b"".join(hashes) + fingerprint
        value += b"".join(struct.pack("<I", p) for p in path)
        self.put(i, PSBT_IN_TAP_BIP32_DERIVATION, value, xonly)

    def tap_bip32_derivations(self, i: int) -> dict[bytes, tuple[bytes, list[int], list[bytes]]]:
        out = {}
        for k, v in self.input_maps[i].items():
            if k[0] != PSBT_IN_TAP_BIP32_DERIVATION:
                continue
            n, off = B.read_compact_size(v, 0)
            hashes = [v[off + 32 * j:off + 32 * (j + 1)] for j in range(n)]
            off += 32 * n
            fp = v[off:off + 4]
            path = [struct.unpack_from("<I", v, off + 4 + 4 * j)[0] for j in range((len(v) - off - 4) // 4)]
            out[k[1:]] = (fp, path, hashes)
        return out

    def set_sighash_type(self, i: int, hash_type: int) -> None:
        self.put(i, PSBT_IN_SIGHASH_TYPE, struct.pack("<I", hash_type))

    def sighash_type(self, i: int) -> int | None:
        raw = self.get(i, PSBT_IN_SIGHASH_TYPE)
        return None if raw is None else struct.unpack("<I", raw)[0]

    # -- finalization -------------------------------------------------------------
    def set_final_script_witness(self, i: int, stack: list[bytes]) -> None:
        self.put(i, PSBT_IN_FINAL_SCRIPTWITNESS, ser_witness(stack))
        self.tx.inputs[i].witness = list(stack)

    def final_script_witness(self, i: int) -> list[bytes] | None:
        raw = self.get(i, PSBT_IN_FINAL_SCRIPTWITNESS)
        return None if raw is None else parse_witness(raw)

    def is_final(self, i: int) -> bool:
        return (self.final_script_witness(i) is not None
                or self.get(i, PSBT_IN_FINAL_SCRIPTSIG) is not None)

    def all_final(self) -> bool:
        return all(self.is_final(i) for i in range(len(self.tx.inputs)))

    def finalize(self, i: int, xonly: bytes, leaf_hash: bytes) -> None:
        """Turn one tapscript signature into a final witness, and drop the
        fields the finalizer is required to clear (BIP-174 keeps only the
        UTXO and unknown fields)."""
        sig = self.tap_script_sigs(i).get((xonly, leaf_hash))
        if sig is None:
            raise PSBTError("input %d has no tapscript signature for %s"
                            % (i, leaf_hash.hex()[:16]))
        want = self.sighash_type(i)
        if want is not None and len(sig) == 65 and sig[-1] != want & 0xFF:
            raise PSBTError("input %d: signature is 0x%02x, PSBT says 0x%02x"
                            % (i, sig[-1], want))
        leaf = None
        for ctrl, script, ver in self.tap_leaf_scripts(i):
            if B.tapleaf_hash(script, ver) == leaf_hash:
                leaf = (ctrl, script)
                break
        if leaf is None:
            raise PSBTError("input %d has no tap leaf script for leaf %s"
                            % (i, leaf_hash.hex()[:16]))
        ctrl, script = leaf
        stack = [sig, script, ctrl]
        keep = {key(PSBT_IN_NON_WITNESS_UTXO), key(PSBT_IN_WITNESS_UTXO)}
        keep |= {k for k in self.input_maps[i] if k[0] >= 0x70}  # proprietary/unknown high
        self.input_maps[i] = {k: v for k, v in self.input_maps[i].items() if k in keep}
        self.set_final_script_witness(i, stack)

    def finalize_keypath(self, i: int) -> None:
        sig = self.get(i, PSBT_IN_TAP_KEY_SIG)
        if sig is None:
            raise PSBTError("input %d has no key-path signature" % i)
        keep = {key(PSBT_IN_NON_WITNESS_UTXO), key(PSBT_IN_WITNESS_UTXO)}
        keep |= {k for k in self.input_maps[i] if k[0] >= 0x70}
        self.input_maps[i] = {k: v for k, v in self.input_maps[i].items() if k in keep}
        self.set_final_script_witness(i, [sig])

    # -- extraction ---------------------------------------------------------------
    def extract(self) -> B.Tx:
        """The network-serialized transaction, once every input is final."""
        if not self.all_final():
            raise PSBTError("not every input is final")
        tx = self.tx.clone()
        for i in range(len(tx.inputs)):
            tx.inputs[i].script_sig = self.get(i, PSBT_IN_FINAL_SCRIPTSIG) or b""
            w = self.final_script_witness(i)
            tx.inputs[i].witness = list(w) if w is not None else []
        return tx

    def verify(self) -> list[bool]:
        """Verify every finalized input against its own UTXO field with the
        taproot rules in btclib_min. One boolean per input."""
        tx = self.tx.clone()
        for i in range(len(tx.inputs)):
            tx.inputs[i].script_sig = self.get(i, PSBT_IN_FINAL_SCRIPTSIG) or b""
            w = self.final_script_witness(i)
            tx.inputs[i].witness = list(w) if w is not None else []
        prevs = self.prevouts()
        return [B.verify_p2tr(tx, i, prevs) for i in range(len(tx.inputs))]


# ---------------------------------------------------------------------------------
# field-level validation, used by PSBT.validate()
# ---------------------------------------------------------------------------------

_NO_KEYDATA_GLOBAL = {PSBT_GLOBAL_UNSIGNED_TX, PSBT_GLOBAL_VERSION}
_NO_KEYDATA_IN = {
    PSBT_IN_NON_WITNESS_UTXO, PSBT_IN_WITNESS_UTXO, PSBT_IN_SIGHASH_TYPE,
    PSBT_IN_REDEEM_SCRIPT, PSBT_IN_WITNESS_SCRIPT, PSBT_IN_FINAL_SCRIPTSIG,
    PSBT_IN_FINAL_SCRIPTWITNESS, PSBT_IN_POR_COMMITMENT, PSBT_IN_RIPEMD160,
    PSBT_IN_SHA256, PSBT_IN_HASH160, PSBT_IN_HASH256, PSBT_IN_PREVIOUS_TXID,
    PSBT_IN_OUTPUT_INDEX, PSBT_IN_SEQUENCE, PSBT_IN_REQUIRED_TIME_LOCKTIME,
    PSBT_IN_REQUIRED_HEIGHT_LOCKTIME, PSBT_IN_TAP_KEY_SIG,
    PSBT_IN_TAP_INTERNAL_KEY, PSBT_IN_TAP_MERKLE_ROOT,
}
_NO_KEYDATA_OUT = {
    PSBT_OUT_REDEEM_SCRIPT, PSBT_OUT_WITNESS_SCRIPT, PSBT_OUT_AMOUNT,
    PSBT_OUT_SCRIPT, PSBT_OUT_TAP_INTERNAL_KEY, PSBT_OUT_TAP_TREE,
}


def _derivation_ok(value: bytes) -> bool:
    """BIP-174 PSBT_IN/OUT_BIP32_DERIVATION: <4-byte fingerprint> <path>."""
    return len(value) >= 4 and (len(value) - 4) % 4 == 0


def _tap_derivation_ok(value: bytes) -> bool:
    """BIP-371: <compact size num hashes> <32-byte hashes> <4-byte fingerprint> <path>."""
    if not value:
        return False
    n, off = B.read_compact_size(value, 0)
    off += 32 * n
    if len(value) < off + 4:
        return False
    return (len(value) - off - 4) % 4 == 0


def _check_input_field(i: int, k: bytes, v: bytes, tx: B.Tx) -> None:
    if not k:
        raise PSBTError("empty key at input %d" % i)
    t, kd = k[0], k[1:]
    if t in _NO_KEYDATA_IN and kd:
        raise PSBTError("input %d: key type 0x%02x takes no key data" % (i, t))
    if t == PSBT_IN_PARTIAL_SIG and len(kd) not in (33, 65):
        raise PSBTError("input %d: partial signature key is %d bytes, not a pubkey" % (i, len(kd)))
    if t == PSBT_IN_BIP32_DERIVATION:
        if len(kd) not in (33, 65):
            raise PSBTError("input %d: derivation key is not a pubkey" % i)
        if not _derivation_ok(v):
            raise PSBTError("input %d: malformed derivation" % i)
    if t == PSBT_IN_WITNESS_UTXO:
        parse_txout(v)
    if t == PSBT_IN_NON_WITNESS_UTXO:
        try:
            B.Tx.deserialize(v)
        except Exception as exc:                                    # noqa: BLE001
            raise PSBTError("input %d: non-witness utxo does not parse: %s" % (i, exc)) from None
    if t == PSBT_IN_SIGHASH_TYPE and len(v) != 4:
        raise PSBTError("input %d: sighash type must be 4 bytes" % i)
    if t == PSBT_IN_TAP_KEY_SIG and len(v) not in (64, 65):
        raise PSBTError("input %d: tap key signature is %d bytes, not 64 or 65" % (i, len(v)))
    if t == PSBT_IN_TAP_SCRIPT_SIG:
        if len(kd) != 64:
            raise PSBTError("input %d: tapscript signature key needs a 32-byte x-only key "
                            "and a 32-byte leaf hash" % i)
        if len(v) not in (64, 65):
            raise PSBTError("input %d: tapscript signature is %d bytes, not 64 or 65"
                            % (i, len(v)))
    if t == PSBT_IN_TAP_LEAF_SCRIPT:
        if len(kd) < 33 or (len(kd) - 33) % 32:
            raise PSBTError("input %d: control block is %d bytes" % (i, len(kd)))
        if len(v) < 2:
            raise PSBTError("input %d: tap leaf script too short to hold a script and a version" % i)
    if t == PSBT_IN_TAP_BIP32_DERIVATION:
        if len(kd) != 32:
            raise PSBTError("input %d: tap derivation key must be 32 bytes" % i)
        if not _tap_derivation_ok(v):
            raise PSBTError("input %d: malformed tap derivation" % i)
    if t in (PSBT_IN_TAP_INTERNAL_KEY, PSBT_IN_TAP_MERKLE_ROOT) and len(v) != 32:
        raise PSBTError("input %d: key type 0x%02x wants 32 bytes, got %d" % (i, t, len(v)))


def _check_output_field(i: int, k: bytes, v: bytes) -> None:
    if not k:
        raise PSBTError("empty key at output %d" % i)
    t, kd = k[0], k[1:]
    if t in _NO_KEYDATA_OUT and kd:
        raise PSBTError("output %d: key type 0x%02x takes no key data" % (i, t))
    if t == PSBT_OUT_BIP32_DERIVATION:
        if len(kd) not in (33, 65):
            raise PSBTError("output %d: derivation key is not a pubkey" % i)
        if not _derivation_ok(v):
            raise PSBTError("output %d: malformed derivation" % i)
    if t == PSBT_OUT_AMOUNT and len(v) != 8:
        raise PSBTError("output %d: amount must be 8 bytes" % i)
    if t == PSBT_OUT_TAP_INTERNAL_KEY and len(v) != 32:
        raise PSBTError("output %d: tap internal key must be 32 bytes" % i)
    if t == PSBT_OUT_TAP_BIP32_DERIVATION:
        if len(kd) != 32:
            raise PSBTError("output %d: tap derivation key must be 32 bytes" % i)
        if not _tap_derivation_ok(v):
            raise PSBTError("output %d: malformed tap derivation" % i)
    if t == PSBT_OUT_TAP_TREE:
        # BIP-371: a bare series of {depth, leaf version, compact size, script}
        # tuples in depth-first order, with no leaf count in front.
        if not v:
            raise PSBTError("output %d: empty tap tree" % i)
        off = 0
        while off < len(v):
            if off + 2 > len(v):
                raise PSBTError("output %d: truncated tap tree tuple" % i)
            off += 2  # depth, leaf version
            slen, off = B.read_compact_size(v, off)
            if off + slen > len(v):
                raise PSBTError("output %d: truncated tap tree script" % i)
            off += slen


# ---------------------------------------------------------------------------------
# signing, as an external signer would do it from the PSBT alone
# ---------------------------------------------------------------------------------

def sign_tapscript(p: PSBT, i: int, seckey: bytes, leaf_hash: bytes,
                   hash_type: int = B.SIGHASH_ALL) -> bytes:
    """Produce a tapscript signature for input i using only what the PSBT says.

    This is the check that the export carries enough: the sighash is computed
    from the PSBT's own unsigned transaction and its own UTXO field, so a
    signer that has the key and the file needs nothing else.
    """
    prevs = p.prevouts()
    msg = B.taproot_sighash(p.tx, i, prevs, hash_type, ext_flag=1, leaf_hash=leaf_hash)
    sig = B.schnorr_sign(msg, seckey, b"\x00" * 32)
    sigv = sig if hash_type == B.SIGHASH_DEFAULT else sig + bytes([hash_type])
    p.set_tap_script_sig(i, B.xonly_pubkey(seckey), leaf_hash, sigv)
    return sigv


def sign_keypath(p: PSBT, i: int, seckey: bytes, merkle_root: bytes | None = None,
                 hash_type: int = B.SIGHASH_DEFAULT) -> bytes:
    """A key-path signature, using the PSBT's UTXO field for the sighash."""
    prevs = p.prevouts()
    tweaked = B.taproot_tweak_seckey(seckey, merkle_root)
    msg = B.taproot_sighash(p.tx, i, prevs, hash_type, ext_flag=0)
    sig = B.schnorr_sign(msg, tweaked, b"\x00" * 32)
    sigv = sig if hash_type == B.SIGHASH_DEFAULT else sig + bytes([hash_type])
    p.put(i, PSBT_IN_TAP_KEY_SIG, sigv)
    return sigv


# ---------------------------------------------------------------------------------
# exporters: this repository's transactions -> PSBT
# ---------------------------------------------------------------------------------

def _without_witness(tx: B.Tx) -> B.Tx:
    """A copy of tx with every witness and scriptSig removed, which is what the
    global unsigned transaction has to be."""
    t = tx.clone()
    for ti in t.inputs:
        ti.witness = []
        ti.script_sig = b""
    return t


def deposit_psbt(dep: dict, signed: bool = False) -> PSBT:
    """The deposit: the user's own key-path P2TR input, to the note and float.

    The signature here is the user's, not the vault's, so the note-side fields
    are absent. tap_internal_key is the output key's internal key, which is
    what a wallet needs to see to know the spend is key path.
    """
    import vault_proto as V

    tx = _without_witness(dep["tx"])
    p = PSBT(tx)
    fund_out = dep["fund"].outputs[0]
    p.set_witness_utxo(0, fund_out)
    p.set_tap_internal_key(0, V.KEYS.pk(V.KEYS.user))
    if signed:
        sig = dep["tx"].inputs[0].witness[0]
        p.put(0, PSBT_IN_TAP_KEY_SIG, sig)
        p.finalize_keypath(0)
    return p


def cancel_psbt(dep: dict, fee_sats: int = 500, signed: bool = False,
                tower_fee_utxo: B.TxOut | None = None) -> PSBT:
    """The pre-signed cancel: the note through the immediate cold leaf.

    SIGHASH_ANYONECANPAY|ALL is declared in the file, because a signature with
    any other mode is worthless to the tower that has to add its own fee input.
    The input's nSequence is V.RBF_SEQUENCE (0xFFFFFFFD): BIP-68 off (the cold
    leaf has no CSV) and BIP-125 opt-in, so a tower can replace a low-fee cancel
    with a higher-fee one carrying the same signature.
    """
    import vault_proto as V

    note = V.NOTE
    # build the same transaction build_cancel does, without the witness
    dest_key, _ = B.taproot_tweak(V.KEYS.pk(V.KEYS.cold), None)
    dest_spk = B.p2tr_scriptpubkey(dest_key)
    tx = V.spend_one(dep["tx"], 0, [B.TxOut(dep["note_value"] - fee_sats, dest_spk)],
                     sequence=V.RBF_SEQUENCE, version=3)
    p = PSBT(tx)
    p.set_witness_utxo(0, B.TxOut(dep["note_value"], note.spk))
    p.set_tap_internal_key(0, B.NUMS_INTERNAL_KEY)
    p.set_tap_merkle_root(0, note.root)
    p.add_tap_leaf_script(0, note.ctrl_cold, note.s_cold)
    p.add_tap_leaf_script(0, note.ctrl_hot, note.s_hot)
    p.set_sighash_type(0, B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL)
    if signed:
        sign_tapscript(p, 0, V.KEYS.cold, note.leaves[1], B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL)
        p.finalize(0, V.KEYS.pk(V.KEYS.cold), note.leaves[1])
    if tower_fee_utxo is not None:
        # A tower that attaches its own UTXO makes a new transaction, so the
        # PSBT is rebuilt around it rather than mutated: that is what the
        # ANYONECANPAY signature buys, and the test proves the signature
        # carried in the file still verifies.
        tx2 = _without_witness(tx)
        tx2.inputs.append(B.TxIn(B.sha256(b"tower-fee-input"), 0, b"", V.RBF_SEQUENCE))
        q = PSBT(tx2)
        q.input_maps[0] = dict(p.input_maps[0])
        q.set_witness_utxo(1, tower_fee_utxo)
        return q
    return p


def refresh_chain_psbts(chain: list[dict], signed: bool = False) -> list[PSBT]:
    """One PSBT per stage of the pre-signed refresh chain.

    The prevout txid of stage i is the txid of stage i-1, which is known before
    anything is broadcast - that is the property the chain rests on, and a PSBT
    shows it: file 2 names a transaction that does not exist yet.
    """
    import vault_proto as V

    note = V.NOTE
    out = []
    for st in chain:
        tx = _without_witness(st["tx"])
        p = PSBT(tx)
        p.set_witness_utxo(0, B.TxOut(st["value_in"], note.spk))
        p.set_tap_internal_key(0, B.NUMS_INTERNAL_KEY)
        p.set_tap_merkle_root(0, note.root)
        p.add_tap_leaf_script(0, note.ctrl_cold, note.s_cold)
        p.add_tap_leaf_script(0, note.ctrl_hot, note.s_hot)
        p.set_sighash_type(0, B.SIGHASH_ALL)
        if signed:
            sign_tapscript(p, 0, V.KEYS.cold, note.leaves[1], B.SIGHASH_ALL)
            p.finalize(0, V.KEYS.pk(V.KEYS.cold), note.leaves[1])
        out.append(p)
    return out


def voucher_spend_psbt(dep: dict, vout: int, value: int, dest_spk: bytes,
                       fee_sats: int = 300, signed: bool = False) -> PSBT:
    """A voucher spend: the hot leaf, no delay, no cold key."""
    import vault_proto as V

    tx = V.spend_one(dep["tx"], vout, [B.TxOut(value - fee_sats, dest_spk)],
                     sequence=0xFFFFFFFF, version=3)
    p = PSBT(tx)
    p.set_witness_utxo(0, B.TxOut(value, V.VOUCHER_SPK))
    p.set_tap_internal_key(0, B.NUMS_INTERNAL_KEY)
    p.set_tap_merkle_root(0, V.VOUCHER_ROOT)
    p.add_tap_leaf_script(0, V.VOUCHER_CTRL, V.VOUCHER_SCRIPT)
    p.set_sighash_type(0, B.SIGHASH_ALL)
    if signed:
        sign_tapscript(p, 0, V.KEYS.hot, V.VOUCHER_LEAF, B.SIGHASH_ALL)
        p.finalize(0, V.KEYS.pk(V.KEYS.hot), V.VOUCHER_LEAF)
    return p


# ---------------------------------------------------------------------------------
# a report: every PSBT this module exports, its size and its fields
# ---------------------------------------------------------------------------------

def summarise(p: PSBT) -> dict:
    """What is in the file, in plain terms, for a report or a UI."""
    names = {
        PSBT_IN_NON_WITNESS_UTXO: "non_witness_utxo", PSBT_IN_WITNESS_UTXO: "witness_utxo",
        PSBT_IN_PARTIAL_SIG: "partial_sig", PSBT_IN_SIGHASH_TYPE: "sighash_type",
        PSBT_IN_BIP32_DERIVATION: "bip32_derivation", PSBT_IN_FINAL_SCRIPTSIG: "final_scriptsig",
        PSBT_IN_FINAL_SCRIPTWITNESS: "final_scriptwitness", PSBT_IN_TAP_KEY_SIG: "tap_key_sig",
        PSBT_IN_TAP_SCRIPT_SIG: "tap_script_sig", PSBT_IN_TAP_LEAF_SCRIPT: "tap_leaf_script",
        PSBT_IN_TAP_BIP32_DERIVATION: "tap_bip32_derivation",
        PSBT_IN_TAP_INTERNAL_KEY: "tap_internal_key", PSBT_IN_TAP_MERKLE_ROOT: "tap_merkle_root",
    }
    raw = p.to_bytes()
    return {
        "bytes": len(raw),
        "base64_chars": len(p.to_base64()),
        "inputs": [{
            "fields": sorted(names.get(k[0], "0x%02x" % k[0]) for k in m),
            "sighash_type": p.sighash_type(i),
            "final": p.is_final(i),
        } for i, m in enumerate(p.input_maps)],
        "outputs": len(p.output_maps),
        "txid": p.tx.txid()[::-1].hex(),
        "vsize": p.tx.vsize(),
    }


def main() -> int:
    import refresh_chain as RC
    import vault_proto as V

    out = {"psbts": []}
    dep = V.build_deposit()
    chain = RC.build_chain(dep["tx"].txid(), dep["note_value"], stages=3)

    cases = [
        ("deposit_unsigned", deposit_psbt(dep)),
        ("deposit_signed", deposit_psbt(dep, signed=True)),
        ("cancel_unsigned", cancel_psbt(dep)),
        ("cancel_signed", cancel_psbt(dep, signed=True)),
        ("refresh_r1", refresh_chain_psbts(chain)[0]),
        ("refresh_r3_signed", refresh_chain_psbts(chain, signed=True)[2]),
    ]
    print("BX-Vault PSBTs (BIP-174, version 0)")
    for name, p in cases:
        s = summarise(p)
        p.to_bytes()
        print("  %-20s %4d bytes  %3d b64 chars  %d in/%d out  %s"
              % (name, s["bytes"], s["base64_chars"], len(p.tx.inputs), s["outputs"],
                 "final" if p.all_final() else "unsigned"))
        out["psbts"].append({"name": name, **s, "base64": p.to_base64()})

    # The signed ones must verify from the file alone.
    signed = [p for _, p in cases if p.all_final()]
    checks = [all(p.verify()) for p in signed]
    print("  signature verification from the PSBT alone: %s"
          % ", ".join(str(c) for c in checks))
    out["verify_from_file"] = checks

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "psbt_results.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print("written: %s" % os.path.basename(path))
    return 0 if all(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
