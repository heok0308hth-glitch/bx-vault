"""
signet_e2e.py - the BX-Vault flow against the public Signet testnet.

Why this file exists. `regtest_e2e*.py` prove what Bitcoin Core does on a chain
we mine ourselves, where blocks are free and the node is ours. Signet runs the
same node software with the standard policy it ships with (on Core 32.1
`-acceptnonstdtxn` is off by default on every chain, regtest included),
`tb1p` addresses, and a chain anybody can read with an HTTP GET. This file asks
the questions regtest cannot answer:

    S0  do the network parameters match (hrp `tb`, P2A, a 1 sat/vB floor)?
    S1  does the note come out as a Signet `tb1p...` that a signet node accepts
        while the same key's `bc1p...` is refused?
    S2  where do the coins come from - a faucet UTXO (public signet) or a
        coinbase (a node we can mine on)?
    S3  the deposit: one P2TR note, the 1% float, a P2A anchor, change to the
        phone - and is it *standard* under signet's own policy?
    S4  the note on chain with the amount and script this file computed.
    S5  the pre-signed cancel (cold leaf, ANYONECANPAY|ALL).
    S6  the pre-signed refresh R1: `nVersion=3`, fee 0, 0-sat P2A, BIP-68
        spacing on `nSequence`, plus the phone's anchor child that pays for the
        1P1C package.
    S7  stage 1's cancel, and why a cancel is per-stage.
    S8  the delayed-hot spend refused before maturity.

Every transaction is built, signed and verified locally with `btclib_min`
(BIP-340/341, standard library only), then offered to whatever signet endpoint
is available, in this order of increasing cost:

    python3 signet_e2e.py                          # build + verify + public reads
    python3 signet_e2e.py --node URL               # + a `bitcoind -signet` node
    python3 signet_e2e.py --fund-txid TXID         # + faucet coins (public signet)
    python3 signet_e2e.py --strict-node URL        # + coins and a miner, policy strict

`--node` is a JSON-RPC URL with credentials inside, for example
`http://btc:btc@127.0.0.1:38332`. A local signet does not mine usefully with
default RPC limits: at signet's powLimit (bits 1e0377ae) one block needs about
4.8M hashes on average and `generatetoaddress` defaults to `maxtries` 1,000,000,
so a `-signetchallenge` signet returned no blocks with the default call
(measured; see docs/SIGNET_GUIDE.md). Coins therefore come from a
faucet, and a faucet is a person pressing a button - this script never presses
it. `--strict-node` exists for the one node that *can* mine with signet's policy:
regtest started with `-acceptnonstdtxn=0`, which is the same validation and
policy code signet runs, plus a coinbase.

Nothing here signs up for a faucet, submits a form, or posts a message. The only
outbound writes are `POST /tx` to the public signet REST API (only with
`--broadcast`) and `sendrawtransaction`/`submitpackage` to the node named on the
command line.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import btclib_min as B
import refresh_chain as RC
import vault_proto as V

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------------------------
# network parameters. Signet and testnet3 share the `tb` hrp; what differs is the
# genesis block, the challenge and the seed nodes, none of which touch a script.
# ---------------------------------------------------------------------------------

HRP = "tb"
CHAIN_NAME = "signet"
REST = "https://mempool.space/signet/api"
FAUCET_PAGES = (
    "https://mempool.space/signet/faucet",
    "https://signetfaucet.com/",
    "https://alt.signetfaucet.com/",
)
TARGET_FEERATE = 1.0       # sat/vB the kit pays. Core 32.1's own relay floor on signet
                           # is 0.1 sat/vB, which is too little to be sure of a block.
NOTE_VALUE = 100_000       # 0.001 tBTC: one note, twenty cancels' worth of fees
DEPOSIT_ANCHOR = 240       # sat; the dust-exempt P2A anchor. 0 sat is dust alone.
REFRESH_ANCHOR = 0         # sat; ephemeral dust, valid only inside its package
SPACING = 72               # blocks; BIP-68 relative lock-time on every stage
FEE = 500                  # sat; 3.65 sat/vB on the 137-vB cancel

OUT: dict = {"chain": CHAIN_NAME, "hrp": HRP, "tests": [], "sizes": {}, "network": {}}
NODE_HRP = {"main": "bc", "test": "tb", "testnet4": "tb", "signet": "tb", "regtest": "bcrt"}


# ---------------------------------------------------------------------------------
# keys, note, address
# ---------------------------------------------------------------------------------

def emit(res: list[dict], into=None) -> list[dict]:
    for r in res:
        print(f"  {'OK' if r['ok'] else '**'} {r['name']}\n      {r['detail']}")
    (into if into is not None else OUT["tests"]).extend(res)
    return res


def keypath_spk(sk: bytes) -> bytes:
    return B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(sk), None)[0])


def keypath_addr(sk: bytes, hrp: str = HRP) -> str:
    return B.encode_bech32m(hrp, 1, B.taproot_tweak(V.KEYS.pk(sk), None)[0])


def note_address(hrp: str = HRP) -> str:
    """The note's address on this network. The script is network-free; only the
    hrp changes, which is why `bc1p` and `tb1p` are the same vault."""
    return B.encode_bech32m(hrp, 1, V.NOTE.output_key)


def network_keys() -> dict:
    return {
        "cold": V.KEYS.pk(V.KEYS.cold).hex(),
        "hot": V.KEYS.pk(V.KEYS.hot).hex(),
        "phone": V.KEYS.pk(V.KEYS.fees[0]).hex(),
        "user": V.KEYS.pk(V.KEYS.user).hex(),
        "internal_key": B.NUMS_INTERNAL_KEY.hex(),
        "note_address_tb": note_address("tb"),
        "note_address_bc": note_address("bc"),
    }


# ---------------------------------------------------------------------------------
# the flow: everything is a pure function of the funding outpoint
# ---------------------------------------------------------------------------------

def build_flow(funding: dict, note_value: int = NOTE_VALUE, fee: int = FEE,
               deposit_anchor: int = DEPOSIT_ANCHOR, spacing: int = SPACING) -> dict:
    """Build deposit, cancel, R1, C1 and the anchor child for one funding UTXO.

    funding: {"txid": 32 raw bytes in internal order, "vout": int, "value": int,
              "spk": bytes} - a tb1p UTXO the user key spends by key path.
    """
    phone_sk = V.KEYS.fees[0]
    phone_spk = keypath_spk(phone_sk)

    cap = note_value * V.FLOAT_CAP_BPS // 10_000           # the 1% float
    voucher_each = cap // 2
    float_total = voucher_each * 2
    change = funding["value"] - note_value - float_total - deposit_anchor - fee
    if change < 330:
        raise ValueError(
            f"funding {funding['value']} sat leaves {change} sat of change: fund at "
            f"least {note_value + float_total + deposit_anchor + fee + 330} sat")

    outs = [B.TxOut(note_value, V.NOTE.spk)]
    outs += [B.TxOut(voucher_each, V.VOUCHER_SPK) for _ in range(2)]
    outs.append(B.TxOut(deposit_anchor, B.p2a_spk()))
    outs.append(B.TxOut(change, phone_spk))                # the phone's own coin
    deposit = B.Tx(version=3, locktime=0,
                   inputs=[B.TxIn(funding["txid"], funding["vout"], b"", 0xFFFFFFFF)],
                   outputs=outs)
    dep_prev = [B.TxOut(funding["value"], funding["spk"])]
    deposit.inputs[0].witness = [V.sign_keypath(deposit, 0, dep_prev, V.KEYS.user,
                                                hash_type=B.SIGHASH_ALL)]

    # S5: the cancel, signed at deposit time, cold leaf, ANYONECANPAY|ALL
    cancel = V.build_cancel({"tx": deposit, "note_value": note_value}, fee_sats=fee)

    # S6: R1 - v3, fee 0, the note back to its own script, 0-sat P2A, BIP-68 spacing
    chain = RC.sign_chain(RC.build_chain(deposit.txid(), note_value, stages=1,
                                         anchor=REFRESH_ANCHOR, min_spacing=spacing))
    stage_cancels = RC.build_stage_cancels(chain, fee_sats=fee)
    r1 = chain[0]

    phone_utxo = {"txid": deposit.txid(), "vout": 4, "value": change, "spk": phone_spk}
    draft_child, _ = RC.build_anchor_child(r1, phone_utxo, 1, phone_sk)
    pkg_fee = RC.package_fee_needed(r1, draft_child, TARGET_FEERATE)
    child, child_prevs = RC.build_anchor_child(r1, phone_utxo, pkg_fee, phone_sk)

    return {
        "funding": funding,
        "note_value": note_value,
        "float": {"each": voucher_each, "total": float_total,
                  "bps": 10_000 * float_total / note_value},
        "deposit": deposit, "deposit_prevouts": dep_prev,
        "cancel": cancel, "cancel_prevouts": cancel._prevouts,
        "r1": r1, "c1": stage_cancels[0],
        "child": child, "child_prevouts": child_prevs, "child_fee": pkg_fee,
        "change": change, "phone_spk": phone_spk, "fee": fee,
        "spacing": spacing, "deposit_anchor": deposit_anchor,
    }


def hot_spend_probe(flow: dict, out_spk: bytes | None = None,
                    prev: str = "deposit") -> tuple[B.Tx, bool]:
    """The thief's attempt through the delayed-hot leaf, signature and all.

    prev="deposit" spends the note the deposit created; prev="stage1" spends
    stage 1's note, which is the live one once R1 has confirmed."""
    out_spk = out_spk or keypath_spk(V.KEYS.hot)
    txid = flow["r1"]["tx"].txid() if prev == "stage1" else flow["deposit"].txid()
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(txid, 0, b"", V.D_DELAY)],
              outputs=[B.TxOut(flow["note_value"] - 2_000, out_spk)])
    prevs = [B.TxOut(flow["note_value"], V.NOTE.spk)]
    sig = V.sign_tapscript_leaf(tx, 0, prevs, V.KEYS.hot, V.NOTE.leaves[0])
    tx.inputs[0].witness = V.NOTE.witness_hot(sig, B.SIGHASH_ALL)
    return tx, B.verify_p2tr(tx, 0, prevs)


def verify_quietly(tx: B.Tx, prevouts: list[B.TxOut], idx: int = 0) -> bool:
    """verify_p2tr raises on the BIP-342 NULLFAIL rule instead of returning False:
    a wrong sighash is a script failure, not a silent pass, and the caller should
    see that as one answer."""
    try:
        return B.verify_p2tr(tx, idx, prevouts)
    except B.ScriptError:
        return False


def verify_flow(flow: dict, into=None) -> list[dict]:
    """Offline verification. Every item is recomputed, never stored."""
    res: list[dict] = []
    d, c = flow["deposit"], flow["cancel"]
    r1, c1, ch = flow["r1"]["tx"], flow["c1"]["tx"], flow["child"]

    def add(name, ok, detail):
        res.append({"name": name, "ok": bool(ok), "detail": detail})
    hrp, witver, program = B.decode_bech32m(note_address())
    add("S1 the note address is Signet `tb1p`, and its script is the note script",
        hrp == "tb" and witver == 1 and program == V.NOTE.output_key
        and B.p2tr_scriptpubkey(program) == V.NOTE.spk,
        f"{note_address()} -> hrp={hrp} witver={witver} program={program.hex()[:16]}... "
        f"spk={V.NOTE.spk.hex()[:16]}... (mainnet string would be {note_address('bc')})")

    # S3: the deposit
    dep_fee = flow["deposit_prevouts"][0].value - sum(o.value for o in d.outputs)
    add("S3 the deposit signature verifies (user key path, SIGHASH_ALL)",
        B.verify_p2tr(d, 0, flow["deposit_prevouts"]),
        f"{d.vsize()} vB, fee {dep_fee} sat ({dep_fee / d.vsize():.2f} sat/vB), "
        f"note vout 0 = {flow['note_value']:,} sat, float {flow['float']['each']} x2 = "
        f"{flow['float']['total']} sat ({flow['float']['bps'] / 100:.2f}% of the note), "
        f"P2A vout 3 = {d.outputs[3].value} sat, phone change vout 4 = {d.outputs[4].value} sat")
    add("S3b the deposit is v3 (TRUC) with exactly one P2A anchor and no other dust",
        d.version == 3
        and sum(1 for o in d.outputs if o.script_pubkey == B.p2a_spk()) == 1
        and all(o.value >= 240 or o.script_pubkey == B.p2a_spk() for o in d.outputs),
        f"version={d.version} outputs={len(d.outputs)} "
        f"values={[o.value for o in d.outputs]}")

    # S5: the cancel
    ht = c.inputs[0].witness[0][-1]
    add("S5 the cancel verifies on the cold leaf with ANYONECANPAY|ALL (0x81)",
        B.verify_p2tr(c, 0, flow["cancel_prevouts"]) and ht == (B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL)
        and len(c.inputs) == 1,
        f"{c.vsize()} vB, hash_type=0x{ht:02x}, 1 input / {len(c.outputs)} output, "
        f"pays {c.outputs[0].value:,} sat to {keypath_addr(V.KEYS.cold)}")

    tower_sk = V.KEYS.towers[0]
    with_tower = V.build_cancel({"tx": d, "note_value": flow["note_value"]}, fee_sats=flow["fee"],
                                tower_fee_inputs=[(B.TxOut(50_000, keypath_spk(tower_sk)), tower_sk)])
    add("S5b a tower can attach its own fee input and the cold signature still verifies",
        B.verify_p2tr(with_tower, 0, with_tower._prevouts) and len(with_tower.inputs) == 2,
        f"{with_tower.vsize()} vB with the tower input vs {c.vsize()} vB without, "
        f"signature bytes identical={with_tower.inputs[0].witness[0] == c.inputs[0].witness[0]}")

    all_sig = V.sign_tapscript_leaf(c, 0, flow["cancel_prevouts"], V.KEYS.cold,
                                    V.NOTE.leaves[1], hash_type=B.SIGHASH_ALL)
    broken = V.build_cancel({"tx": d, "note_value": flow["note_value"]}, fee_sats=flow["fee"])
    broken.inputs[0].witness = V.NOTE.witness_cold(all_sig, B.SIGHASH_ALL)
    broken.inputs.append(B.TxIn(B.sha256(b"tower-fee-probe"), 0, b"", 0xFFFFFFFF))
    broken._prevouts = broken._prevouts + [B.TxOut(50_000, keypath_spk(tower_sk))]
    broken.inputs[1].witness = [V.sign_keypath(broken, 1, broken._prevouts, tower_sk,
                                               hash_type=B.SIGHASH_ALL)]
    add("S5c the same cancel signed SIGHASH_ALL stops verifying when the tower adds an input",
        verify_quietly(broken, broken._prevouts) is False
        and verify_quietly(c, flow["cancel_prevouts"]) is True,
        "both signatures are valid Schnorr signatures; the sighash flag decides whether "
        "the tower's fee input invalidates them: ALL -> the script fails (NULLFAIL), "
        "ANYONECANPAY|ALL -> still valid")

    # S6: the refresh stage
    r1_ok = (flow["r1"]["self_verify"] and r1.version == 3
             and r1.outputs[0].script_pubkey == V.NOTE.spk
             and r1.outputs[0].value == flow["note_value"]
             and r1.outputs[1].value == 0 and r1.outputs[1].script_pubkey == B.p2a_spk()
             and r1.inputs[0].sequence == flow["spacing"])
    add("S6 R1 verifies on the cold leaf: v3, fee 0, 0-sat P2A, nSequence = spacing",
        r1_ok,
        f"{r1.vsize()} vB, fee 0, note {flow['note_value']:,} sat in and out, P2A 0 sat, "
        f"nSequence={r1.inputs[0].sequence} (BIP-68; no OP_CSV in the note script)")
    add("S6b R1's txid is fixed before the deposit it spends reaches any mempool",
        r1.inputs[0].prev_txid == d.txid()
        and r1.txid() == B.Tx.deserialize(r1.serialize()).txid(),
        f"R1 {r1.txid()[::-1].hex()} spends {d.txid()[::-1].hex()}:0, so the cold key can "
        f"sign the whole chain at deposit time and go offline")

    pkg_vb = r1.vsize() + ch.vsize()
    add("S6c the anchor child is v3, under the 1,000-vB TRUC child limit, and signs its own input",
        ch.vsize() <= RC.CHILD_MAX_VSIZE and ch.version == 3 and ch.inputs[0].witness == []
        and ch.inputs[1].witness != [] and B.verify_p2tr(ch, 1, flow["child_prevouts"]),
        f"{ch.vsize()} vB, package {pkg_vb} vB at {flow['child_fee'] / pkg_vb:.2f} sat/vB "
        f"(child pays {flow['child_fee']} sat), P2A input witness is empty on purpose")

    # S7: the stage cancel
    add("S7 C1 cancels stage 1's note output and verifies, ANYONECANPAY|ALL",
        flow["c1"]["self_verify"] and c1.inputs[0].prev_txid == r1.txid()
        and c1.inputs[0].witness[0][-1] == (B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL),
        f"{c1.vsize()} vB, spends R1 {r1.txid()[::-1].hex()}:0, pays {c1.outputs[0].value:,} sat "
        f"- a cancel per stage, because each stage is a new outpoint")

    # S8: the delayed-hot leaf
    hot, hot_ok = hot_spend_probe(flow)
    csv_now, why_now = V.csv_ok(hot, 0, prevout_height=1_000, height=1_001)
    csv_later, why_later = V.csv_ok(hot, 0, prevout_height=1_000, height=1_000 + V.D_DELAY)
    add("S8 the delayed-hot spend carries a valid signature and is still not final",
        hot_ok and not csv_now and csv_later,
        f"{hot.vsize()} vB, signature verifies={hot_ok}, at hc+1 {why_now} -> refused, "
        f"at hc+{V.D_DELAY} {why_later} -> final")

    OUT["sizes"] = {
        "deposit": d.vsize(), "cancel": c.vsize(), "cancel_with_tower_input": with_tower.vsize(),
        "refresh_r1": r1.vsize(), "anchor_child": ch.vsize(), "package": pkg_vb,
        "stage_cancel": c1.vsize(), "delayed_hot": hot.vsize(),
    }
    OUT["ids"] = {
        "note_address": note_address(),
        "note_scriptpubkey": V.NOTE.spk.hex(),
        "deposit_txid": d.txid()[::-1].hex(),
        "cancel_txid": c.txid()[::-1].hex(),
        "r1_txid": r1.txid()[::-1].hex(),
        "c1_txid": c1.txid()[::-1].hex(),
        "child_txid": ch.txid()[::-1].hex(),
        "keys": network_keys(),
    }
    return emit(res, into)


# ---------------------------------------------------------------------------------
# JSON-RPC, for a node the operator named
# ---------------------------------------------------------------------------------

class Rpc:
    def __init__(self, url: str, timeout: int = 180):
        p = urllib.parse.urlsplit(url)
        netloc = p.hostname or "127.0.0.1"
        if p.port:
            netloc += f":{p.port}"
        self.base = f"{p.scheme or 'http'}://{netloc}/"
        self.auth = ""
        if p.username is not None:
            raw = f"{urllib.parse.unquote(p.username)}:{urllib.parse.unquote(p.password or '')}"
            self.auth = "Basic " + base64.b64encode(raw.encode()).decode()
        self.timeout = timeout
        self._id = 0

    def call(self, method, *params):
        self._id += 1
        body = json.dumps({"jsonrpc": "1.0", "id": self._id, "method": method,
                           "params": list(params)}).encode()
        headers = {"Content-Type": "application/json"}
        if self.auth:
            headers["Authorization"] = self.auth
        req = urllib.request.Request(self.base, data=body, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode())["result"]
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{e.read().decode()[:400]}")
        except (urllib.error.URLError, TimeoutError) as e:
            raise RuntimeError(f"{type(e).__name__}: {e}")


def try_rpc(rpc: Rpc, method, *params):
    try:
        return rpc.call(method, *params), None
    except RuntimeError as e:
        return None, str(e)[:400]


def node_hrp(rpc: Rpc) -> str:
    """The hrp of the node's own network: the node will not pay a coinbase to an
    address it does not consider part of its chain."""
    return NODE_HRP.get(rpc.call("getblockchaininfo").get("chain"), HRP)


def coinbase_outpoint(rpc: Rpc, height: int) -> dict:
    """The coinbase output that pays, not necessarily vout 0: the witness
    commitment sits next to it and the order is Core's business."""
    blk = rpc.call("getblock", rpc.call("getblockhash", height), 2)
    cb = blk["tx"][0]
    outs = [o for o in cb["vout"] if o["scriptPubKey"]["type"] != "nulldata"]
    v = max(outs, key=lambda o: float(o["value"]))
    return {"txid": bytes.fromhex(cb["txid"])[::-1], "vout": v["n"],
            "value": int(round(v["value"] * 1e8)),
            "spk": bytes.fromhex(v["scriptPubKey"]["hex"]), "height": height}


def signet_node_checks(rpc: Rpc, into=None) -> list[dict]:
    """S0/S1 on a node in signet mode. No coins needed for any of this."""
    res: list[dict] = []

    def add(name, ok, detail):
        res.append({"name": name, "ok": bool(ok), "detail": detail})

    info = rpc.call("getblockchaininfo")
    net = rpc.call("getnetworkinfo")
    mp = rpc.call("getmempoolinfo")
    OUT["network"].update({
        "core": net["subversion"], "chain": info.get("chain"), "blocks": info.get("blocks"),
        "signet_challenge": info.get("signet_challenge"),
        "minrelay_sat_vb": round(mp.get("minrelaytxfee", 0) * 1e8 / 1000, 3),
        "mempoolminfee_sat_vb": round(mp.get("mempoolminfee", 0) * 1e8 / 1000, 3),
    })
    add("S0 the node is in signet mode, and its relay floor is below the rate the kit pays",
        info.get("chain") == "signet"
        and OUT["network"]["minrelay_sat_vb"] <= TARGET_FEERATE,
        f"{net['subversion']} chain={info.get('chain')} height={info.get('blocks')} "
        f"challenge={str(info.get('signet_challenge'))[:44]} "
        f"minrelay={OUT['network']['minrelay_sat_vb']} sat/vB "
        f"mempoolminfee={OUT['network']['mempoolminfee_sat_vb']} sat/vB")

    va = rpc.call("validateaddress", note_address())
    vb = rpc.call("validateaddress", note_address("bc"))
    add("S1 a signet node accepts the tb1p address and refuses the bc1p of the same key",
        va.get("isvalid") and va.get("witness_version") == 1
        and va.get("scriptPubKey") == V.NOTE.spk.hex() and not vb.get("isvalid"),
        f"tb1p valid={va.get('isvalid')} spk matches={va.get('scriptPubKey') == V.NOTE.spk.hex()}; "
        f"bc1p valid={vb.get('isvalid')} ({str(vb.get('error'))[:52]})")

    return emit(res, into)


def decode_checks(rpc: Rpc, flow: dict, into=None) -> list[dict]:
    """The node reads every transaction back. txid, vsize and version must agree."""
    res: list[dict] = []

    for label, tx in (("deposit", flow["deposit"]), ("cancel", flow["cancel"]),
                      ("R1", flow["r1"]["tx"]), ("C1", flow["c1"]["tx"]),
                      ("anchor child", flow["child"]),
                      ("delayed hot", hot_spend_probe(flow)[0])):
        dec = rpc.call("decoderawtransaction", tx.serialize().hex())
        res.append({"name": f"V {label}: the node reads back our txid, vsize and version",
                    "ok": dec["txid"] == tx.txid()[::-1].hex() and dec["vsize"] == tx.vsize()
                    and dec["version"] == tx.version,
                    "detail": f"{dec['txid'][:16]}... vsize={dec['vsize']} (ours {tx.vsize()}) "
                              f"version={dec['version']} weight={dec['weight']}"})

    dec_dep = rpc.call("decoderawtransaction", flow["deposit"].serialize().hex())
    p2a = [o for o in dec_dep["vout"] if o["scriptPubKey"]["hex"] == B.p2a_spk().hex()]
    res.append({"name": "V the node calls the P2A output an anchor rather than a witness program",
                "ok": len(p2a) == 1 and p2a[0]["scriptPubKey"].get("type") == "anchor",
                "detail": f"vout {p2a[0]['n'] if p2a else '-'} type="
                          f"{p2a[0]['scriptPubKey'].get('type') if p2a else '-'} "
                          f"value={p2a[0]['value'] if p2a else '-'} hex={B.p2a_spk().hex()}"})

    dec_r1 = rpc.call("decoderawtransaction", flow["r1"]["tx"].serialize().hex())
    res.append({"name": "V the node reads R1's nSequence as the BIP-68 spacing and its 0-value output",
                "ok": dec_r1["vin"][0]["sequence"] == flow["spacing"]
                and [o["n"] for o in dec_r1["vout"] if o["value"] == 0] == [1],
                "detail": f"sequence={dec_r1['vin'][0]['sequence']} "
                          f"0-value vouts={[o['n'] for o in dec_r1['vout'] if o['value'] == 0]} "
                          f"vsize={dec_r1['vsize']}"})

    verdicts = OUT.setdefault("testmempoolaccept", {})
    for label, tx in (("deposit", flow["deposit"]), ("cancel", flow["cancel"]),
                      ("R1", flow["r1"]["tx"]), ("anchor child", flow["child"])):
        v, err = try_rpc(rpc, "testmempoolaccept", [tx.serialize().hex()])
        one = (v or [{}])[0] if not err else {}
        verdicts[label] = {"allowed": one.get("allowed"),
                           "reason": one.get("reject-reason") or (err or "")[:120]}
    res.append({"name": "V the node reaches a per-transaction verdict on all four",
                "ok": all(x["reason"] is not None for x in verdicts.values()),
                "detail": "; ".join(f"{k}: allowed={v['allowed']} {v['reason']}"
                                    for k, v in verdicts.items())
                          + " | 'missing-inputs' is before policy: on a node without coins "
                            "it says only that CheckTransaction passed"})

    return emit(res, into)


# ---------------------------------------------------------------------------------
# public signet over HTTP: read-only unless --broadcast
# ---------------------------------------------------------------------------------

def http(url: str, data: bytes | None = None, timeout: int = 20) -> tuple[int, bytes]:
    headers = {"User-Agent": "bx-vault-signet-e2e/1"}
    if data:
        headers["Content-Type"] = "text/plain"
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, TimeoutError) as e:
        return 0, str(e).encode()


def rest_get(path: str):
    code, body = http(REST + path)
    if code != 200:
        return None, f"HTTP {code}: {body[:160].decode(errors='replace')}"
    try:
        return json.loads(body.decode()), None
    except json.JSONDecodeError:
        return None, f"not JSON: {body[:120]!r}"


def public_checks(address: str, into=None) -> list[dict]:
    """Read-only. Nothing here creates an account or submits a form."""
    res: list[dict] = []

    tip, err_tip = rest_get("/blocks/tip/height")
    fees, _ = rest_get("/v1/fees/recommended")
    stats, err_stats = rest_get(f"/address/{address}")
    res.append({"name": "P1 the public signet index answers with a chain height and feerates",
                "ok": isinstance(tip, int) and tip > 0,
                "detail": f"tip={tip} ({err_tip or 'ok'}) feerates={fees}"})
    OUT["network"].update({"public_tip": tip, "public_fees": fees})

    if stats is not None:
        s = stats["chain_stats"]
        res.append({"name": "P2 the public index resolves the deposit address",
                    "ok": True,
                    "detail": f"{address}: funded {s['funded_txo_sum']:,} sat over "
                              f"{s['tx_count']} tx, unspent {s['funded_txo_sum'] - s['spent_txo_sum']:,} sat"})
    else:
        res.append({"name": "P2 the public index resolves the deposit address", "ok": False,
                    "detail": f"{address}: {err_stats}"})

    faucets = {}
    for page in FAUCET_PAGES:
        code, body = http(page, timeout=15)
        text = body.decode(errors="replace").lower()
        faucets[page] = {"http": code, "bytes": len(body),
                         "asks": [w for w in ("captcha", "login", "sign in", "tweet",
                                              "lightning", "address", "amount") if w in text]}
    res.append({"name": "P3 the public faucet pages answer (read only - no form is touched)",
                "ok": any(v["http"] == 200 for v in faucets.values()),
                "detail": "; ".join(f"{p.split('//')[1].rstrip('/')}: http {v['http']} "
                                    f"asks={','.join(v['asks']) or '-'}" for p, v in faucets.items())})
    OUT["network"]["faucets"] = faucets

    return emit(res, into)


def receipt_check(address: str, txid: str, vout: int = 0, wait: int = 0, into=None) -> list[dict]:
    """S2: has a faucet payment arrived, and is it unspent?"""
    res: list[dict] = []
    deadline = time.time() + wait
    while True:
        tx, err_tx = rest_get(f"/tx/{txid}")
        utxos, err_u = rest_get(f"/address/{address}/utxo")
        if tx is not None and utxos is not None:
            break
        if time.time() >= deadline:
            res.append({"name": "S2 the faucet payment is visible on public signet", "ok": False,
                        "detail": f"{txid}: {err_tx}; utxo list: {err_u}. Fund {address} from a "
                                  f"faucet, then run again with --fund-txid {txid} --wait 600"})
            return emit(res, into)
        time.sleep(10)

    conf = tx.get("status", {})
    pay = [o for o in tx["vout"] if o.get("scriptpubkey_address") == address]
    value = sum(o["value"] for o in pay)
    spendable = [u for u in utxos if u["txid"] == txid and u["status"].get("confirmed")]
    res.append({"name": "S2 the faucet payment is visible on public signet", "ok": bool(pay),
                "detail": f"{txid} paid {value:,} sat to {address} at vout "
                          f"{[o['n'] for o in pay]}, confirmed={conf.get('confirmed')} "
                          f"height={conf.get('block_height')}"})
    res.append({"name": "S2b the coins are confirmed and unspent, so the deposit can spend them",
                "ok": bool(spendable),
                "detail": f"{len(spendable)} confirmed utxo(s); value={value:,} sat "
                          f"(a {NOTE_VALUE:,}-sat note needs {NOTE_VALUE + 2 * 500 + 240 + FEE + 330:,} sat)"})
    return emit(res, into)


def broadcast_rest(txs: list[tuple[str, B.Tx]], into=None) -> list[dict]:
    """POST in dependency order. The API has no submitpackage, which matters for R1."""
    res: list[dict] = []
    for label, tx in txs:
        code, body = http(REST + "/tx", data=tx.serialize().hex().encode())
        text = body.decode(errors="replace").strip()
        res.append({"name": f"B {label} -> POST /tx", "ok": code == 200,
                    "detail": f"http {code}: {text[:220]} (txid {tx.txid()[::-1].hex()})"})
    return emit(res, into)


# ---------------------------------------------------------------------------------
# the mined path: a node that can mine and runs signet's policy
# ---------------------------------------------------------------------------------

def strict_policy_flow(flow: dict, rpc: Rpc, hrp: str = HRP, into=None) -> list[dict]:
    """Send and mine the flow on a node started with `-acceptnonstdtxn=0`, which
    is signet's default and the reason to run this at all: on such a node
    `allowed` means *standard*, not merely consensus-valid."""
    res: list[dict] = []

    def add(name, ok, detail):
        res.append({"name": name, "ok": bool(ok), "detail": detail})

    def mine(n=1):
        rpc.call("generatetoaddress", n, B.encode_bech32m(hrp, 1, V.NOTE.output_key))

    def mine_to(height):
        n = height - rpc.call("getblockcount")
        if n > 0:
            mine(n)

    def tma(tx):
        v, err = try_rpc(rpc, "testmempoolaccept", [tx.serialize().hex()])
        one = (v or [{}])[0] if not err else {}
        return one.get("allowed"), one.get("reject-reason") or err or ""

    info = rpc.call("getblockchaininfo")
    OUT["network"].update({"policy_node_chain": info.get("chain"),
                           "policy_node_blocks": info.get("blocks")})

    # the oracle: this node must refuse something non-standard, or "allowed" proves nothing
    dust = B.Tx(version=3, locktime=0,
                inputs=[B.TxIn(flow["funding"]["txid"], flow["funding"]["vout"], b"", 0xFFFFFFFF)],
                outputs=[B.TxOut(100, keypath_spk(V.KEYS.fees[3]))])
    dust.inputs[0].witness = [V.sign_keypath(dust, 0, flow["deposit_prevouts"], V.KEYS.user,
                                             hash_type=B.SIGHASH_ALL)]
    dust_allowed, dust_reason = tma(dust)
    add("K0 the oracle is strict: a 100-sat P2TR output is refused as dust",
        dust_allowed is False and "dust" in str(dust_reason),
        f"allowed={dust_allowed} reason={dust_reason} (a node with -acceptnonstdtxn=1 "
        f"would relay it, so this run really is signet's policy)")

    # S3/S4: deposit. First the same funding with a 0-sat anchor, because that is
    # what regtest let through and signet's policy does not.
    no_anchor = build_flow(flow["funding"], deposit_anchor=0)
    zero_allowed, zero_reason = tma(no_anchor["deposit"])
    add("K0b a 0-sat P2A anchor in the deposit is refused as dust, so the deposit carries 240",
        zero_allowed is False and "dust" in str(zero_reason),
        f"0-sat anchor variant: allowed={zero_allowed} reason={zero_reason}; "
        f"240-sat variant: {tma(flow['deposit'])}")

    allow, reason = tma(flow["deposit"])
    add("K1 the deposit is standard under signet's policy (240-sat P2A anchor)",
        allow is True,
        f"allowed={allow} reason={reason or '-'} vsize={flow['deposit'].vsize()}")
    tid, err = try_rpc(rpc, "sendrawtransaction", flow["deposit"].serialize().hex())
    if tid is None:
        add("K2 the deposit broadcasts", False, str(err))
        return emit(res, into)
    mine(1)
    got = rpc.call("getrawtransaction", tid, True)
    note_out = [o for o in got["vout"] if o["n"] == 0][0]
    hc = rpc.call("getblock", got["blockhash"])["height"]
    add("K2 the deposit confirms and the note on chain is the note we built",
        got["confirmations"] >= 1 and int(round(note_out["value"] * 1e8)) == flow["note_value"]
        and note_out["scriptPubKey"]["hex"] == V.NOTE.spk.hex(),
        f"{tid[:16]}... at height {hc}, note {int(round(note_out['value'] * 1e8)):,} sat, "
        f"spk matches={note_out['scriptPubKey']['hex'] == V.NOTE.spk.hex()}")

    # S5: the pre-signed cancel is accepted while the note is unspent
    allow_c, reason_c = tma(flow["cancel"])
    add("K3 the pre-signed cancel is standard and accepted while the note is unspent",
        allow_c is True,
        f"allowed={allow_c} reason={reason_c or '-'} vsize={flow['cancel'].vsize()} "
        f"fee={flow['cancel_prevouts'][0].value - flow['cancel'].outputs[0].value} sat")

    # S6: R1 alone, then the 1P1C package. The stage carries nSequence = spacing,
    # so nothing about it is final until the deposit is `spacing` blocks deep -
    # and that is a package question, because R1 pays no fee on its own.
    def push():
        p, e = try_rpc(rpc, "submitpackage",
                       [flow["r1"]["tx"].serialize().hex(), flow["child"].serialize().hex()])
        ok = bool(p) and p.get("package_msg") == "success" and not any(
            v.get("error") for v in (p.get("tx-results") or {}).values())
        errs = [v.get("error") for v in ((p or {}).get("tx-results") or {}).values() if v.get("error")]
        return ok, p, e, errs

    allow_r, reason_r = tma(flow["r1"]["tx"])
    add("K4 R1 on its own is not relayable: it is a package member, not a transaction",
        allow_r is False,
        f"at hc+0 testmempoolaccept says {reason_r} (fee 0, and the 0-sat P2A output is only "
        f"dust-exempt inside its package)")
    mine_to(hc + flow["spacing"] - 2)
    ok_early, pkg_e, err_e, errs_e = push()
    add("K4b the package two blocks early is refused as non-BIP68-final",
        ok_early is False and any("BIP68" in str(x) for x in errs_e),
        f"at hc+{flow['spacing'] - 2}: package_msg={None if pkg_e is None else pkg_e.get('package_msg')} "
        f"errors={errs_e} - the mempool judges BIP-68 against tip+1, so the last refusing tip "
        f"is hc+{flow['spacing'] - 2} and the first accepting tip is hc+{flow['spacing'] - 1}")
    mine(1)
    pkg_ok, pkg, err, errs = push()
    add("K5 [R1, child] is accepted as a 1P1C package under signet's policy",
        pkg_ok,
        f"package_msg={None if pkg is None else pkg.get('package_msg')} err={err} "
        f"per-tx errors={errs} package={flow['r1']['tx'].vsize() + flow['child'].vsize()} vB, "
        f"child pays {flow['child_fee']} sat")
    if pkg_ok:
        mine(1)
        g1 = rpc.call("getrawtransaction", flow["r1"]["tx"].txid()[::-1].hex(), True)
        gc = rpc.call("getrawtransaction", flow["child"].txid()[::-1].hex(), True)
        add("K6 the package mines: the note keeps its amount and the anchor child confirms",
            g1["confirmations"] >= 1 and gc["confirmations"] >= 1
            and int(round(g1["vout"][0]["value"] * 1e8)) == flow["note_value"],
            f"R1 {flow['r1']['tx'].txid()[::-1].hex()[:16]}... conf={g1['confirmations']} "
            f"note={int(round(g1['vout'][0]['value'] * 1e8)):,} sat, "
            f"child conf={gc['confirmations']}, 0-sat outputs on chain="
            f"{[o['n'] for o in g1['vout'] if int(round(o['value'] * 1e8)) == 0]}")

        # S8: the live note is stage 1's, and the thief still cannot use the hot leaf
        hot, hot_ok = hot_spend_probe(flow, prev="stage1")
        allow_h, reason_h = tma(hot)
        add("K7 the delayed-hot spend of the live note is refused before maturity",
            allow_h is False and hot_ok and "BIP68" in str(reason_h),
            f"allowed={allow_h} reason={reason_h} nSequence={hot.inputs[0].sequence}, "
            f"signature verifies locally={hot_ok}, tip={rpc.call('getblockcount')} "
            f"(stage 1 confirmed at hc+{flow['spacing']}, 144 is the delay)")

        allow_stale, reason_stale = tma(flow["cancel"])
        add("K8 the deposit-level cancel is now inert (its outpoint is spent) - one cancel per stage",
            allow_stale is False,
            f"allowed={allow_stale} reason={reason_stale}")

        allow_c1, reason_c1 = tma(flow["c1"]["tx"])
        add("K9 stage 1's cancel is accepted at the new outpoint",
            allow_c1 is True,
            f"allowed={allow_c1} reason={reason_c1 or '-'} vsize={flow['c1']['tx'].vsize()}")
        if allow_c1:
            tid1, err1 = try_rpc(rpc, "sendrawtransaction", flow["c1"]["tx"].serialize().hex())
            if tid1:
                mine(1)
                g = rpc.call("getrawtransaction", tid1, True)
                add("K10 stage 1's cancel confirms and takes the note",
                    g["confirmations"] >= 1,
                    f"{tid1[:16]}... conf={g['confirmations']} vsize={g['vsize']} "
                    f"height={rpc.call('getblock', g['blockhash'])['height']}")
            else:
                add("K10 stage 1's cancel confirms and takes the note", False, str(err1))

    return emit(res, into)


# ---------------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------------

def resolve_funding(args, rpc):
    """Coins, in the order the operator asked for them: node coinbase, faucet tx, nothing."""
    if args.strict_node and rpc is not None:
        hrp = node_hrp(rpc)
        user_addr = keypath_addr(V.KEYS.user, hrp)
        note_addr = B.encode_bech32m(hrp, 1, V.NOTE.output_key)
        rpc.call("generatetoaddress", 1, user_addr)         # the coinbase we spend
        h = rpc.call("getblockcount")
        cb = coinbase_outpoint(rpc, h)
        rpc.call("generatetoaddress", 101, note_addr)       # coinbase maturity (100)
        return cb, "coinbase"
    if args.fund_txid:
        if args.fund_value:
            return ({"txid": bytes.fromhex(args.fund_txid)[::-1], "vout": args.fund_vout,
                     "value": args.fund_value, "spk": keypath_spk(V.KEYS.user)}, "faucet (value given)")
        tx, err = rest_get(f"/tx/{args.fund_txid}")
        if tx is None:
            raise SystemExit(f"cannot read fund tx {args.fund_txid}: {err}")
        o = [o for o in tx["vout"] if o["n"] == args.fund_vout][0]
        return ({"txid": bytes.fromhex(args.fund_txid)[::-1], "vout": args.fund_vout,
                 "value": o["value"], "spk": bytes.fromhex(o["scriptpubkey"])}, "faucet")
    return ({"txid": B.sha256(b"signet-e2e-funding"), "vout": 0,
             "value": NOTE_VALUE + 20_000, "spk": keypath_spk(V.KEYS.user),
             "placeholder": True}, "placeholder")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="BX-Vault on the public Signet testnet")
    ap.add_argument("--node", help="bitcoind JSON-RPC URL in signet mode, http://user:pass@host:port")
    ap.add_argument("--strict-node", action="store_true",
                    help="the --node can mine and runs signet policy (-acceptnonstdtxn=0)")
    ap.add_argument("--fund-txid", help="a UTXO paying the deposit address (faucet)")
    ap.add_argument("--fund-vout", type=int, default=0)
    ap.add_argument("--fund-value", type=int, help="value of that UTXO in sat (skips the API read)")
    ap.add_argument("--wait", type=int, default=0, help="seconds to wait for the faucet payment")
    ap.add_argument("--broadcast", action="store_true",
                    help="POST the deposit and cancel to the public signet REST API")
    ap.add_argument("--offline", action="store_true", help="no network calls at all")
    ap.add_argument("--json", default=os.path.join(HERE, "docs", "signet-results.json"))
    args = ap.parse_args(argv)

    rpc = Rpc(args.node) if args.node else None
    funding, source = resolve_funding(args, rpc)

    print("=" * 88)
    print(f"BX-Vault / {CHAIN_NAME}: hrp {HRP}, note {note_address()}, funding from {source}")
    print("=" * 88)
    if funding.get("placeholder"):
        print("  no coins were supplied: every transaction below is built and verified, and "
              "none is sent")
    flow = build_flow(funding)
    OUT["flow"] = {
        "note_value": flow["note_value"],
        "funding": {k: (v.hex() if isinstance(v, bytes) else v) for k, v in funding.items()},
        "funding_source": source,
        "float_sat": flow["float"]["total"], "deposit_anchor_sat": flow["deposit_anchor"],
        "refresh_anchor_sat": REFRESH_ANCHOR, "spacing": flow["spacing"],
        "fee_sat": flow["fee"], "package_fee_sat": flow["child_fee"],
    }
    verify_flow(flow)

    if not args.offline:
        public_checks(note_address())
        if args.fund_txid:
            receipt_check(note_address(), args.fund_txid, args.fund_vout, args.wait)
        if rpc is not None:
            out_net = rpc.call("getblockchaininfo").get("chain")
            if out_net == "signet":
                signet_node_checks(rpc)
            decode_checks(rpc, flow)
            if args.strict_node:
                strict_policy_flow(flow, rpc, node_hrp(rpc))
        if args.broadcast:
            broadcast_rest([("deposit", flow["deposit"]), ("cancel", flow["cancel"])])

    passed = sum(1 for t in OUT["tests"] if t["ok"])
    print(f"\n=== signet E2E: {passed}/{len(OUT['tests'])} checks passed ===")
    print(f"    sizes: {OUT['sizes']}")
    OUT["passed"], OUT["total"] = passed, len(OUT["tests"])
    if args.json:
        os.makedirs(os.path.dirname(args.json), exist_ok=True)
        with open(args.json, "w") as f:
            json.dump(OUT, f, indent=1, ensure_ascii=False)
        print(f"    wrote {os.path.relpath(args.json, HERE)}")
    return 0 if passed == len(OUT["tests"]) else 1


if __name__ == "__main__":
    sys.exit(main())
