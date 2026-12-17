"""
btclib_min.py - a minimal, dependency-free reimplementation of the
Bitcoin primitives this project needs, written to be read.

Scope:
    * secp256k1 field and group arithmetic (affine, deterministic)
    * BIP-340 Schnorr signing and verification, following the reference
      pseudocode
    * BIP-341 Taproot: leaf and branch hashing, taproot tweak, control
      block, P2TR scriptPubKey
    * BIP-350 bech32m encoding and decoding
    * transaction serialization and deserialization (segwit included),
      txid/wtxid, vsize
  * BIP-341 sighash (key path / tapscript, SIGHASH_DEFAULT·ALL·NONE·SINGLE·ANYONECANPAY)
    * BIP-342 tapscript interpreter for the opcode subset the vault uses:
      pushes, DROP, CSV, CHECKSIG and small integers
    * P2TR verifier for key-path and script-path witnesses

Design rules:
    - no third-party runtime dependencies. (The bundle reviewed on
      2026-12-16 did not include test_vectors.py; verify/check_vectors.py
      checks this module against the official BIP-340/341 vectors instead.)
    - pure Python and NOT constant time: for prototypes and test vectors
      only, never for keys that hold real money.
    - failures raise. Nothing passes silently.
    - every constant is taken from the BIP text, quoted next to its use.
"""
from __future__ import annotations

import hashlib
import io
import struct

# --------------------------------------------------------------------------------------
# 0. Hashes
# --------------------------------------------------------------------------------------


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    th = sha256(tag.encode())
    return sha256(th + th + msg)


# --------------------------------------------------------------------------------------
# 1. secp256k1
# --------------------------------------------------------------------------------------

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

Pt = tuple[int, int] | None


def _inv(x: int, m: int = P) -> int:
    return pow(x, m - 2, m)


def point_add(a: Pt, b: Pt) -> Pt:
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = (3 * a[0] * a[0]) * _inv(2 * a[1]) % P
    else:
        lam = (b[1] - a[1]) * _inv(b[0] - a[0]) % P
    x = (lam * lam - a[0] - b[0]) % P
    y = (lam * (a[0] - x) - a[1]) % P
    return (x, y)


def point_mul(pt: Pt, k: int) -> Pt:
    if k % N == 0 or pt is None:
        return None
    if k < 0:
        return point_mul((pt[0], (-pt[1]) % P), -k)
    acc: Pt = None
    addend: Pt = pt
    while k:
        if k & 1:
            acc = point_add(acc, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return acc


def lift_x(x: int) -> Pt:
    """BIP-340 lift_x: the solution with even y, or None when it does not exist."""
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        return None
    return (x, y if y % 2 == 0 else P - y)


def ser_point(pt: Pt) -> bytes:
    return pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def b32(x: int) -> bytes:
    return x.to_bytes(32, "big")


# --------------------------------------------------------------------------------------
# 2. BIP-340 Schnorr
# --------------------------------------------------------------------------------------


def schnorr_sign(msg: bytes, seckey: bytes, aux: bytes | None = None) -> bytes:
    assert len(seckey) == 32
    if aux is None:
        aux = b"\x00" * 32
    assert len(aux) == 32
    d0 = int.from_bytes(seckey, "big")
    if not 1 <= d0 <= N - 1:
        raise ValueError("bad seckey")
    Ppt = point_mul(G, d0)
    assert Ppt is not None
    d = d0 if Ppt[1] % 2 == 0 else N - d0
    t = d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux), "big")
    rand = tagged_hash("BIP0340/nonce", b32(t) + b32(Ppt[0]) + msg)
    k0 = int.from_bytes(rand, "big") % N
    if k0 == 0:
        raise ValueError("nonce zero")
    R = point_mul(G, k0)
    assert R is not None
    k = k0 if R[1] % 2 == 0 else N - k0
    e = int.from_bytes(tagged_hash("BIP0340/challenge", b32(R[0]) + b32(Ppt[0]) + msg), "big") % N
    sig = b32(R[0]) + b32((k + e * d) % N)
    if not schnorr_verify(msg, b32(Ppt[0]), sig):
        raise RuntimeError("self-verify failed")
    return sig


def schnorr_verify(msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    # BIP-340 (December 2022 revision): the message length is arbitrary,
    # 0 to 2**31-1 bytes. It is not fixed at 32.
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    Ppt = lift_x(int.from_bytes(pubkey, "big"))
    if Ppt is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= P or s >= N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg), "big") % N
    R = point_add(point_mul(G, s), point_mul(Ppt, N - e))
    # R at infinity fails: a nonzero multiple of negated-e cancels out.
    if R is None or R[1] % 2 != 0 or R[0] != r:
        return False
    return True


def xonly_pubkey(seckey: bytes) -> bytes:
    pt = point_mul(G, int.from_bytes(seckey, "big"))
    assert pt is not None
    return b32(pt[0])


def even_y_seckey(seckey: bytes) -> bytes:
    """The normalized (even-y) secret key BIP-340 signs with, applied after the key-path tweak."""
    d0 = int.from_bytes(seckey, "big")
    pt = point_mul(G, d0)
    assert pt is not None
    return b32(d0 if pt[1] % 2 == 0 else N - d0)


# --------------------------------------------------------------------------------------
# 3. BIP-341 Taproot
# --------------------------------------------------------------------------------------

LEAF_VERSION_TAPSCRIPT = 0xC0
NUMS_INTERNAL_KEY = bytes.fromhex(
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
)  # BIP-341 "nothing up my sleeve" point. Nobody knows its discrete log,
# so spending through the key path is impossible by construction.


def tapleaf_hash(script: bytes, leaf_version: int = LEAF_VERSION_TAPSCRIPT) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)


def tapbranch_hash(a: bytes, b: bytes) -> bytes:
    if b < a:
        a, b = b, a
    return tagged_hash("TapBranch", a + b)


def taproot_tweak(internal_pub: bytes, merkle_root: bytes | None) -> tuple[bytes, int]:
    """(tweaked output pubkey 32B, parity)."""
    t = tagged_hash("TapTweak", internal_pub + (merkle_root or b""))
    Ppt = lift_x(int.from_bytes(internal_pub, "big"))
    if Ppt is None:
        raise ValueError("bad internal key")
    if int.from_bytes(t, "big") >= N:
        raise ValueError("tweak is not below the curve order (BIP-341 taproot_tweak_pubkey)")
    Q = point_add(Ppt, point_mul(G, int.from_bytes(t, "big")))
    if Q is None:
        raise ValueError("tweak produced infinity")
    return b32(Q[0]), Q[1] % 2


def taproot_output_key(internal_pub: bytes, merkle_root: bytes | None) -> bytes:
    return taproot_tweak(internal_pub, merkle_root)[0]


def taproot_tweak_seckey(seckey: bytes, merkle_root: bytes | None) -> bytes:
    d = int.from_bytes(even_y_seckey(seckey), "big")
    Ppt = point_mul(G, d)
    assert Ppt is not None
    t = int.from_bytes(tagged_hash("TapTweak", b32(Ppt[0]) + (merkle_root or b"")), "big")
    if t >= N:
        raise ValueError("tweak overflow")
    k = (d + t) % N
    if k == 0:
        raise ValueError("tweak annihilates key")
    return b32(k)


def p2tr_scriptpubkey(output_key: bytes) -> bytes:
    return b"\x51\x20" + output_key


def control_block(internal_pub: bytes, merkle_path: list[bytes], parity: int, leaf_version: int = LEAF_VERSION_TAPSCRIPT) -> bytes:
    first = (leaf_version | parity).to_bytes(1, "big")
    return first + internal_pub + b"".join(merkle_path)


def taproot_tree(leaves: list[bytes]) -> tuple[bytes, list[list[bytes]]]:
    """BIP-341 merkle tree: pair from the left, carry the last node when odd.
    Returns (root, paths); paths[i] is the sibling-hash chain for leaf i,
    bottom to top."""
    if not leaves:
        raise ValueError("no leaves")
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt = []
        for i in range(0, len(cur), 2):
            nxt.append(tapbranch_hash(cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i])
        levels.append(nxt)
    root = levels[-1][0]
    paths: list[list[bytes]] = []
    for i in range(len(leaves)):
        idx = i
        path: list[bytes] = []
        for lvl in levels[:-1]:
            sib = idx ^ 1
            if sib < len(lvl):
                path.append(lvl[sib])
            idx //= 2
        paths.append(path)
    return root, paths


def merkle_root_simple(leaves: list[bytes]) -> bytes:
    return taproot_tree(leaves)[0]


# --------------------------------------------------------------------------------------
# 4. bech32m (BIP-350)
# --------------------------------------------------------------------------------------

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def encode_bech32m(hrp: str, witver: int, witprog: bytes) -> str:
    data = [witver] + _convertbits(list(witprog), 8, 5)
    const = 0x2BC830A3
    values = _hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


def decode_bech32m(addr: str) -> tuple[str, int, bytes]:
    addr = addr.lower()
    pos = addr.rfind("1")
    hrp, data_part = addr[:pos], addr[pos + 1 :]
    data = [CHARSET.find(c) for c in data_part]
    if _bech32_polymod(_hrp_expand(hrp) + data) != 0x2BC830A3:
        raise ValueError("bad bech32m checksum")
    witver = data[0]
    prog = bytes(_convertbits(data[1:-6], 5, 8, False))
    return hrp, witver, prog


# --------------------------------------------------------------------------------------
# 5. Serialization helpers
# --------------------------------------------------------------------------------------


def compact_size(i: int) -> bytes:
    if i < 0xFD:
        return bytes([i])
    if i <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", i)
    if i <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", i)
    return b"\xff" + struct.pack("<Q", i)


def read_compact_size(b: bytes, off: int) -> tuple[int, int]:
    v = b[off]
    if v < 0xFD:
        return v, off + 1
    if v == 0xFD:
        return struct.unpack_from("<H", b, off + 1)[0], off + 3
    if v == 0xFE:
        return struct.unpack_from("<I", b, off + 1)[0], off + 5
    return struct.unpack_from("<Q", b, off + 1)[0], off + 9


# --------------------------------------------------------------------------------------
# 6. Transactions
# --------------------------------------------------------------------------------------


class TxIn:
    __slots__ = ("prev_txid", "prev_vout", "script_sig", "sequence", "witness")

    def __init__(self, prev_txid: bytes, prev_vout: int, script_sig: bytes = b"", sequence: int = 0xFFFFFFFF, witness=None):
        self.prev_txid = prev_txid  # 32 bytes, internal byte order
        self.prev_vout = prev_vout
        self.script_sig = script_sig
        self.sequence = sequence
        self.witness: list[bytes] = witness or []

    def clone(self) -> "TxIn":
        return TxIn(self.prev_txid, self.prev_vout, self.script_sig, self.sequence, list(self.witness))

    def __repr__(self):
        return f"TxIn({self.prev_txid[::-1].hex()[:8]}:{self.prev_vout}, seq={self.sequence:#x})"


class TxOut:
    __slots__ = ("value", "script_pubkey")

    def __init__(self, value: int, script_pubkey: bytes):
        self.value = value
        self.script_pubkey = script_pubkey

    def clone(self) -> "TxOut":
        return TxOut(self.value, self.script_pubkey)

    def __repr__(self):
        return f"TxOut({self.value}, {self.script_pubkey.hex()[:16]}…)"


class Tx:
    def __init__(self, version: int = 2, locktime: int = 0, inputs=None, outputs=None):
        self.version = version
        self.locktime = locktime
        self.inputs: list[TxIn] = inputs or []
        self.outputs: list[TxOut] = outputs or []

    # -- serialization --------------------------------------------------------
    def _ser_body(self) -> bytes:
        out = struct.pack("<i", self.version)
        out += compact_size(len(self.inputs))
        for ti in self.inputs:
            out += ti.prev_txid + struct.pack("<I", ti.prev_vout)
            out += compact_size(len(ti.script_sig)) + ti.script_sig
            out += struct.pack("<I", ti.sequence)
        out += compact_size(len(self.outputs))
        for to in self.outputs:
            out += struct.pack("<q", to.value)
            out += compact_size(len(to.script_pubkey)) + to.script_pubkey
        out += struct.pack("<I", self.locktime)
        return out

    def serialize(self, with_witness: bool = True) -> bytes:
        body = self._ser_body()
        has_wit = any(ti.witness for ti in self.inputs)
        if not (with_witness and has_wit):
            return body
        out = struct.pack("<i", self.version)
        out += b"\x00\x01"
        out += compact_size(len(self.inputs))
        for ti in self.inputs:
            out += ti.prev_txid + struct.pack("<I", ti.prev_vout)
            out += compact_size(len(ti.script_sig)) + ti.script_sig
            out += struct.pack("<I", ti.sequence)
        out += compact_size(len(self.outputs))
        for to in self.outputs:
            out += struct.pack("<q", to.value)
            out += compact_size(len(to.script_pubkey)) + to.script_pubkey
        for ti in self.inputs:
            out += compact_size(len(ti.witness))
            for item in ti.witness:
                out += compact_size(len(item)) + item
        out += struct.pack("<I", self.locktime)
        return out

    @classmethod
    def deserialize(cls, raw: bytes) -> "Tx":
        off = 0
        version = struct.unpack_from("<i", raw, 0)[0]
        off = 4
        segwit = False
        if raw[off] == 0 and raw[off + 1] == 1:
            segwit = True
            off += 2
        nin, off = read_compact_size(raw, off)
        ins = []
        for _ in range(nin):
            txid = raw[off : off + 32]
            vout = struct.unpack_from("<I", raw, off + 32)[0]
            off += 36
            slen, off = read_compact_size(raw, off)
            script = raw[off : off + slen]
            off += slen
            seq = struct.unpack_from("<I", raw, off)[0]
            off += 4
            ins.append(TxIn(txid, vout, script, seq))
        nout, off = read_compact_size(raw, off)
        outs = []
        for _ in range(nout):
            val = struct.unpack_from("<q", raw, off)[0]
            off += 8
            slen, off = read_compact_size(raw, off)
            spk = raw[off : off + slen]
            off += slen
            outs.append(TxOut(val, spk))
        if segwit:
            for ti in ins:
                nitems, off = read_compact_size(raw, off)
                for _ in range(nitems):
                    ilen, off = read_compact_size(raw, off)
                    ti.witness.append(raw[off : off + ilen])
                    off += ilen
        locktime = struct.unpack_from("<I", raw, off)[0]
        off += 4
        if off != len(raw):
            raise ValueError(f"trailing bytes: {off} != {len(raw)}")
        tx = cls(version, locktime, ins, outs)
        return tx

    # -- identifiers and size -------------------------------------------------
    def txid(self) -> bytes:
        return sha256d(self.serialize(with_witness=False))

    def wtxid(self) -> bytes:
        return sha256d(self.serialize(with_witness=True))

    def weight(self) -> int:
        return len(self.serialize(with_witness=False)) * 3 + len(self.serialize(with_witness=True))

    def vsize(self) -> int:
        return (self.weight() + 3) // 4

    def fee(self, prevouts: list[TxOut]) -> int:
        return sum(p.value for p in prevouts) - sum(o.value for o in self.outputs)

    def feerate(self, prevouts: list[TxOut]) -> float:
        return self.fee(prevouts) / self.vsize()

    def clone(self) -> "Tx":
        return Tx(self.version, self.locktime, [i.clone() for i in self.inputs], [o.clone() for o in self.outputs])

    def __repr__(self):
        return f"Tx(v{self.version}, {len(self.inputs)}in/{len(self.outputs)}out, vsize={self.vsize()}, txid={self.txid()[::-1].hex()[:12]})"


# --------------------------------------------------------------------------------------
# 7. BIP-341 sighash
# --------------------------------------------------------------------------------------

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80


def _get_output_type(spk: bytes) -> int:
    return 0


def taproot_sighash(
    tx: Tx,
    input_index: int,
    prevouts: list[TxOut],
    hash_type: int = SIGHASH_DEFAULT,
    *,
    ext_flag: int = 0,
    annex: bytes | None = None,
    leaf_hash: bytes | None = None,
    key_version: int = 0,
    codesep_pos: int = 0xFFFFFFFF,
    _return_msg: bool = False,
) -> bytes:
    """BIP-341 SigMsg. ext_flag=1 selects tapscript. With _return_msg the
        epoch byte is omitted. Note: the official BIP-341 vectors' "sigMsg"
        field DOES include the leading epoch byte 0x00, so compare against
        b"\x00" + this value."""
    assert len(prevouts) == len(tx.inputs)
    ht = hash_type
    anyone = bool(ht & SIGHASH_ANYONECANPAY)
    out_type = ht & 0x03
    is_default = ht == SIGHASH_DEFAULT

    # BIP-341 hash_type rule, which BIP-342 applies to tapscript as well.
    if ht not in (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83):
        raise ValueError("invalid hash_type")

    ss = b""
    ss += bytes([ht])
    ss += struct.pack("<i", tx.version)
    ss += struct.pack("<I", tx.locktime)
    if not anyone:
        ss += sha256(b"".join(ti.prev_txid + struct.pack("<I", ti.prev_vout) for ti in tx.inputs))
        ss += sha256(b"".join(struct.pack("<q", p.value) for p in prevouts))
        ss += sha256(b"".join(compact_size(len(p.script_pubkey)) + p.script_pubkey for p in prevouts))
        ss += sha256(b"".join(struct.pack("<I", ti.sequence) for ti in tx.inputs))
    if out_type not in (SIGHASH_NONE, SIGHASH_SINGLE):  # DEFAULT and ALL both commit to every output
        ss += sha256(
            b"".join(struct.pack("<q", o.value) + compact_size(len(o.script_pubkey)) + o.script_pubkey for o in tx.outputs)
        )
    # --- data for this input, in the exact order of the BIP-341 spec ---
    spend_type = (ext_flag * 2) + (1 if annex is not None else 0)
    ss += bytes([spend_type])
    if anyone:
        ti = tx.inputs[input_index]
        p = prevouts[input_index]
        ss += ti.prev_txid + struct.pack("<I", ti.prev_vout)
        ss += struct.pack("<q", p.value)
        ss += compact_size(len(p.script_pubkey)) + p.script_pubkey
        ss += struct.pack("<I", ti.sequence)
    else:
        ss += struct.pack("<I", input_index)
    if annex is not None:
        ss += sha256(compact_size(len(annex)) + annex)
    if out_type == SIGHASH_SINGLE:
        if input_index >= len(tx.outputs):
            raise ValueError("SIGHASH_SINGLE without matching output")
        o = tx.outputs[input_index]
        ss += sha256(struct.pack("<q", o.value) + compact_size(len(o.script_pubkey)) + o.script_pubkey)
    if ext_flag == 1:
        ss += leaf_hash
        ss += bytes([key_version])
        ss += struct.pack("<I", codesep_pos)
    if _return_msg:
        return ss
    # BIP-341/342: preimage = 0x00 (epoch) || SigMsg || [ext]. The epoch byte
    # is 0x00 for both key path and tapscript.
    # Writing 0x01 when ext_flag=1 still verifies against a signer built from
    # this same code, and a real node rejects it with "Invalid Schnorr
    # signature". That is the whole argument for testing on a node.
    return tagged_hash("TapSighash", b"\x00" + ss)


# --------------------------------------------------------------------------------------
# 8. Script: parser and tapscript interpreter (subset)
# --------------------------------------------------------------------------------------

OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1NEGATE = 0x4F
OP_1 = 0x51
OP_16 = 0x60
OP_DUP = 0x76
OP_DROP = 0x75
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKSEQUENCEVERIFY = 0xB2
OP_CHECKSIGADD = 0xBA
OP_NOP = 0x61


class ScriptError(Exception):
    pass


def csn(b: bytes, require_minimal: bool, max_len: int = 4) -> int:
    """Decode a CScriptNum: little-endian, sign-magnitude."""
    if len(b) > max_len:
        raise ScriptError("script number overflow")
    if require_minimal and len(b) > 0:
        if (b[-1] & 0x7F) == 0 and (len(b) == 1 or (b[-2] & 0x80) == 0):
            raise ScriptError("non-minimally encoded script number")
    if len(b) == 0:
        return 0
    v = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        v = -(v & ~(0x80 << (8 * (len(b) - 1))))
    return v


def parse_script(script: bytes) -> list[tuple[str, bytes | None]]:
    """Split a script into ('push', data) and ('op', opcode_byte) items."""
    out = []
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if op == 0:
            out.append(("push", b""))
        elif 1 <= op <= 75:
            out.append(("push", script[i : i + op]))
            i += op
        elif op == OP_PUSHDATA1:
            n = script[i]
            i += 1
            out.append(("push", script[i : i + n]))
            i += n
        elif op == OP_PUSHDATA2:
            n = struct.unpack_from("<H", script, i)[0]
            i += 2
            out.append(("push", script[i : i + n]))
            i += n
        elif op == OP_PUSHDATA4:
            n = struct.unpack_from("<I", script, i)[0]
            i += 4
            out.append(("push", script[i : i + n]))
            i += n
        else:
            out.append(("op", bytes([op])))
    return out


def encode_push(data: bytes) -> bytes:
    if len(data) == 0:
        return b"\x00"
    if len(data) == 1 and 1 <= data[0] <= 16:
        return bytes([0x50 + data[0]])
    if len(data) == 1 and data[0] == 0x81:
        return bytes([OP_1NEGATE])
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) <= 0xFF:
        return bytes([OP_PUSHDATA1, len(data)]) + data
    if len(data) <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + struct.pack("<H", len(data)) + data
    return bytes([OP_PUSHDATA4]) + struct.pack("<I", len(data)) + data


def num_push(v: int) -> bytes:
    """Integer to a minimally encoded push, for CSV."""
    if v == 0:
        return b"\x00"
    neg = v < 0
    a = abs(v)
    res = bytearray()
    while a:
        res.append(a & 0xFF)
        a >>= 8
    if res[-1] & 0x80:
        res.append(0x80 if neg else 0x00)
    elif neg:
        res[-1] |= 0x80
    return encode_push(bytes(res))


BIP68_DISABLE = 1 << 31
BIP68_TYPE_FLAG = 1 << 22
BIP68_TYPE_MASK = 1 << 22
BIP68_VALUE_MASK = 0x0000FFFF


def exec_tapscript(
    stack_in: list[bytes],
    script: bytes,
    tx: Tx,
    input_index: int,
    prevouts: list[TxOut],
    leaf_hash: bytes,
    *,
    annex: bytes | None = None,
    hide_outputs_after: int | None = None,
    trace: list | None = None,
    check_sig=None,
) -> list[bytes]:
    """BIP-342 subset interpreter. Returns the final stack or raises ScriptError."""
    stack = list(stack_in)
    altstack: list[bytes] = []
    if check_sig is None:
        check_sig = _default_check_sig
    pc = 0
    ops = parse_script(script)

    def log(msg):
        if trace is not None:
            trace.append(msg)

    for kind, arg in ops:
        if kind == "push":
            assert arg is not None
            if len(arg) > 520:
                raise ScriptError("push size")
            stack.append(arg)
            log(f"push {arg.hex()}")
            continue
        assert arg is not None
        op = arg[0]
        if op == OP_DROP:
            if not stack:
                raise ScriptError("DROP empty stack")
            stack.pop()
            log("drop")
        elif op == OP_DUP:
            if not stack:
                raise ScriptError("DUP empty")
            stack.append(stack[-1])
        elif op == OP_EQUAL or op == OP_EQUALVERIFY:
            if len(stack) < 2:
                raise ScriptError("EQUAL empty")
            a, b = stack.pop(), stack.pop()
            eq = a == b
            if op == OP_EQUAL:
                stack.append(b"\x01" if eq else b"")
            elif not eq:
                raise ScriptError("EQUALVERIFY failed")
        elif op == OP_CHECKSEQUENCEVERIFY:
            if not stack:
                raise ScriptError("CSV empty")
            # BIP-112: the CSV operand may be up to 5 bytes (CScriptNum(..., 5)).
            v = csn(stack[-1], require_minimal=True, max_len=5)
            if v < 0:
                raise ScriptError("CSV negative")
            if v & BIP68_DISABLE:
                log("csv: operand disable flag → NOP")
                continue
            seq = tx.inputs[input_index].sequence
            if tx.version < 2:
                raise ScriptError("CSV requires tx version >= 2")
            if seq & BIP68_DISABLE:
                raise ScriptError("CSV: sequence disable flag set")
            mask = BIP68_TYPE_FLAG | BIP68_VALUE_MASK
            if (seq & mask) < (v & mask):
                raise ScriptError(f"CSV unsatisfied: seq {seq & mask} < required {v & mask}")
            if (seq & BIP68_TYPE_FLAG) != (v & BIP68_TYPE_FLAG):
                raise ScriptError("CSV: time/block type mismatch")
            log(f"csv ok (seq&mask={seq & mask} >= {v & mask})")
        elif op == OP_CHECKSIG or op == OP_CHECKSIGVERIFY:
            if len(stack) < 2:
                raise ScriptError("CHECKSIG empty")
            pub = stack.pop()
            sig = stack.pop()
            ok = check_sig(tx, input_index, prevouts, sig, pub, leaf_hash, annex)
            log(f"checksig({pub.hex()[:8]}…) = {ok}")
            if op == OP_CHECKSIGVERIFY:
                if not ok:
                    raise ScriptError("CHECKSIGVERIFY failed")
            else:
                stack.append(b"\x01" if ok else b"")
        elif op == OP_CHECKSIGADD:
            if len(stack) < 3:
                raise ScriptError("CHECKSIGADD empty")
            pub = stack.pop()
            n0 = csn(stack.pop(), require_minimal=True)
            sig = stack.pop()
            ok = check_sig(tx, input_index, prevouts, sig, pub, leaf_hash, annex)
            stack.append(_enc_num(n0 + (1 if ok else 0)))
        elif op == OP_NOP:
            log("nop")
        elif op == OP_0:
            stack.append(b"")
        elif OP_1 <= op <= OP_16:
            stack.append(bytes([op - 0x50]))
        else:
            raise ScriptError(f"unsupported opcode {op:#x}")
    return stack


def _enc_num(v: int) -> bytes:
    if v == 0:
        return b""
    neg = v < 0
    a = abs(v)
    res = bytearray()
    while a:
        res.append(a & 0xFF)
        a >>= 8
    if res[-1] & 0x80:
        res.append(0x80 if neg else 0x00)
    elif neg:
        res[-1] |= 0x80
    return bytes(res)


def _default_check_sig(tx, input_index, prevouts, sig, pub, leaf_hash, annex) -> bool:
    """BIP-342 signature check rules:
    - empty public key: the script fails
    - unknown public key type (not 32 bytes): success, for upgradability
    - empty signature: push false
    - any other signature that does not validate: the script fails
    """
    if len(pub) == 0:
        raise ScriptError("empty public key")
    if len(sig) == 0:
        return False
    if len(pub) != 32:
        return True
    if len(sig) == 64:
        ht = SIGHASH_DEFAULT
    elif len(sig) == 65:
        ht = sig[64]
        sig = sig[:64]
        if ht == SIGHASH_DEFAULT:
            raise ScriptError("65-byte signature with hash_type 0x00")
    else:
        raise ScriptError("bad signature length")
    try:
        msg = taproot_sighash(
            tx, input_index, prevouts, ht, ext_flag=1, annex=annex, leaf_hash=leaf_hash,
            key_version=0, codesep_pos=0xFFFFFFFF,
        )
    except ValueError as exc:
        raise ScriptError(str(exc)) from None
    if not schnorr_verify(msg, pub, sig):
        raise ScriptError("non-empty signature failed (BIP-342 NULLFAIL rule)")
    return True


# --------------------------------------------------------------------------------------
# 9. P2TR verifier (key path and script path)
# --------------------------------------------------------------------------------------


def verify_p2tr(tx: Tx, input_index: int, prevouts: list[TxOut], *, trace: list | None = None) -> bool:
    """Check whether tx.inputs[input_index] really spends the P2TR output in
        prevouts[input_index]: commitment, sighash and script execution."""
    spk = prevouts[input_index].script_pubkey
    if len(spk) != 34 or spk[0] != 0x51 or spk[1] != 0x20:
        raise ValueError("not P2TR")
    out_key = spk[2:]
    wit = tx.inputs[input_index].witness
    if len(wit) == 0:
        raise ScriptError("empty witness")
    annex = None
    if len(wit) >= 2 and wit[-1][0] == 0x50:
        annex = wit[-1]
        wit = wit[:-1]
    if len(wit) == 1:  # key path
        sig = wit[0]
        if len(sig) not in (64, 65):
            raise ScriptError("bad keypath sig length")
        ht = SIGHASH_DEFAULT if len(sig) == 64 else sig[64]
        if len(sig) == 65 and ht == SIGHASH_DEFAULT:
            raise ScriptError("65-byte signature with hash_type 0x00")
        sig64 = sig[:64]
        try:
            msg = taproot_sighash(tx, input_index, prevouts, ht, ext_flag=0, annex=annex)
        except ValueError as exc:
            raise ScriptError(str(exc)) from None
        ok = schnorr_verify(msg, out_key, sig64)
        if trace is not None:
            trace.append(f"keypath verify = {ok}")
        if not ok:
            raise ScriptError("keypath signature invalid")
        return True
    # script path
    script = wit[-2]
    ctrl = wit[-1]
    stack = list(wit[:-2])
    if len(ctrl) < 33 or (len(ctrl) - 33) % 32 != 0:
        raise ScriptError("bad control block size")
    leaf_version = ctrl[0] & 0xFE
    parity = ctrl[0] & 1
    internal = ctrl[1:33]
    path = [ctrl[33 + 32 * i : 33 + 32 * (i + 1)] for i in range((len(ctrl) - 33) // 32)]
    leaf = tapleaf_hash(script, leaf_version)  # the sighash commits to the leaf hash
    k = leaf
    for sib in path:
        k = tapbranch_hash(k, sib)
    q, qpar = taproot_tweak(internal, k)
    if q != out_key or qpar != parity:
        raise ScriptError("taproot commitment mismatch")
    if trace is not None:
        trace.append(f"commitment ok (leaf_version={leaf_version:#x}, path_len={len(path)})")
    final = exec_tapscript(stack, script, tx, input_index, prevouts, leaf, annex=annex, trace=trace)
    if len(final) != 1:
        raise ScriptError(f"tapscript cleanstack violated: {len(final)} items")
    if final[0] == b"":
        raise ScriptError("tapscript returned false")
    return True


# --------------------------------------------------------------------------------------
# 10. Funding helpers. P2WPKH and P2A shapes only: no ECDSA is involved,
#     the commitment shape is all the simulations need.
# --------------------------------------------------------------------------------------


def p2wpkh_spk(pubkey_hash160: bytes) -> bytes:
    return b"\x00\x14" + pubkey_hash160


def p2a_spk() -> bytes:
    """BIP-433 pay-to-anchor: OP_1 <0x4e73>, a 4-byte witness v1 program."""
    return b"\x51\x02\x4e\x73"
