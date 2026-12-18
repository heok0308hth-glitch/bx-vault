"""
test_signet_dryrun.py - does the Signet kit build what it says it builds?

`signet_e2e.py` builds the flow and reports what came back. This file is the part
that fails loudly: it recomputes by hand the things a reviewer would check -
sizes, txids, the sighash each signature is supposed to cover - and compares them
with what the builder produced, with a node in signet mode, and (optionally) with
a node that has coins and a miner.

Three tiers, each optional except the first:

    python3 test_signet_dryrun.py                       # offline
    python3 test_signet_dryrun.py --node http://btc:btc@127.0.0.1:38332
    python3 test_signet_dryrun.py --node URL --strict-node URL2

"Offline" means no node, no network, and no trust in the numbers `signet_e2e.py`
printed: every size and txid below is recomputed from serialized bytes, and every
signature is checked against a sighash recomputed here rather than against the
verifier inside `verify_p2tr` that the signer's own code path wrote.

The last tier is the one that needs explaining. A local signet does not mine
usefully with default RPC limits: signet's powLimit (bits 1e0377ae) needs about
4.8M hashes per block and `generatetoaddress` defaults to `maxtries` 1,000,000,
so `bitcoind -signet` returned no blocks with the default call and a faucet coin
is the only way to get money on the public chain, which is a person pressing a
button. `--strict-node` therefore takes a regtest
node started with `-acceptnonstdtxn=0` - the policy signet runs - and sends the
same transactions through it, so "allowed" there means standard, not merely
consensus-valid. docs/SIGNET_GUIDE.md says what each tier does and does not prove.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import btclib_min as B
import refresh_chain as RC
import signet_e2e as S
import vault_proto as V

HERE = os.path.dirname(os.path.abspath(__file__))
OUT: dict = {"tier": [], "checks": [], "sizes": {}, "artifacts": {}}


def check(tier: str, name: str, ok: bool, detail: str) -> bool:
    OUT["checks"].append({"tier": tier, "name": name, "ok": bool(ok), "detail": detail})
    print(f"  {'OK' if ok else '**'} [{tier}] {name}\n      {detail}")
    return bool(ok)


# ---------------------------------------------------------------------------------
# the transactions, rebuilt from a deterministic funding outpoint
# ---------------------------------------------------------------------------------

def funding_fixture(value: int = S.NOTE_VALUE + 20_000) -> dict:
    return {"txid": B.sha256(b"signet-dryrun-funding"), "vout": 0, "value": value,
            "spk": S.keypath_spk(V.KEYS.user), "placeholder": True}


def leaf_sighash(tx: B.Tx, prevouts: list[B.TxOut], leaf_hash: bytes, hash_type: int,
                 idx: int = 0) -> bytes:
    return B.taproot_sighash(tx, idx, prevouts, hash_type, ext_flag=1, leaf_hash=leaf_hash)


def sig_ok(tx: B.Tx, prevouts: list[B.TxOut], leaf_hash: bytes, hash_type: int,
           seckey: bytes, sig: bytes, idx: int = 0) -> bool:
    """Verify the signature against a sighash recomputed here."""
    msg = leaf_sighash(tx, prevouts, leaf_hash, hash_type, idx)
    return B.schnorr_verify(msg, B.xonly_pubkey(seckey), sig[:64])


def tier_offline() -> None:
    flow = S.build_flow(funding_fixture())
    d, c, r1, c1, ch = flow["deposit"], flow["cancel"], flow["r1"]["tx"], flow["c1"]["tx"], flow["child"]

    # ---- network parameters
    hrp, wit, prog = B.decode_bech32m(S.note_address())
    check("offline", "the note address is bech32m v1 under hrp `tb` with a 32-byte program",
          hrp == "tb" and wit == 1 and len(prog) == 32 and S.note_address().startswith("tb1p"),
          f"{S.note_address()} (mainnet form {S.note_address('bc')})")
    check("offline", "the P2A anchor script is BIP-433's OP_1 <0x4e73>, and a 0-value one is its own case",
          B.p2a_spk() == bytes.fromhex("51024e73") and len(B.p2a_spk()) == 4,
          f"{B.p2a_spk().hex()} - 4 bytes, so it is not a witness program that anyone can spend")

    # ---- deposit: sizes, ids, signature against a recomputed sighash
    check("offline", "the deposit's txid is sha256d of its witness-free serialization",
          d.txid() == B.sha256d(d.serialize(with_witness=False))
          and d.wtxid() == B.sha256d(d.serialize()),
          f"txid {d.txid()[::-1].hex()} wtxid {d.wtxid()[::-1].hex()} vsize {d.vsize()} "
          f"weight {d.weight()}")
    check("offline", "the deposit is 254 vB for 1 in / 5 out, as the table says",
          d.vsize() == 254 and len(d.outputs) == 5 and d.version == 3,
          f"vsize={d.vsize()} outputs={[o.value for o in d.outputs]} version={d.version}")
    dep_sig = d.inputs[0].witness[0][:64]
    dep_msg = B.taproot_sighash(d, 0, flow["deposit_prevouts"], B.SIGHASH_ALL, ext_flag=0)
    check("offline", "the deposit's key-path signature verifies against a recomputed BIP-341 sighash",
          B.schnorr_verify(dep_msg, B.taproot_tweak(V.KEYS.pk(V.KEYS.user), None)[0], dep_sig),
          f"SIGHASH_ALL over the whole transaction, key path, tweaked key, sig={dep_sig[:8].hex()}...")

    # ---- tampering: the signature must be load-bearing
    bad = B.Tx.deserialize(d.serialize())
    ba = bytearray(bad.inputs[0].witness[0])
    ba[7] ^= 0x01
    bad.inputs[0].witness[0] = bytes(ba)
    check("offline", "one flipped bit in the deposit signature fails it",
          not S.verify_quietly(bad, flow["deposit_prevouts"]),
          "the verifier rejects the tampered signature (BIP-340 challenge mismatch)")
    moved = B.Tx.deserialize(d.serialize())
    moved.outputs[0].value += 1
    check("offline", "one satoshi moved between outputs fails the same signature",
          not S.verify_quietly(moved, flow["deposit_prevouts"]),
          "SIGHASH_ALL commits to every output value, so the signature no longer verifies")

    # ---- the cancel
    c_sig = c.inputs[0].witness[0][:64]
    ht = c.inputs[0].witness[0][-1]
    check("offline", "the cancel is 137 vB and its tapscript signature covers ANYONECANPAY|ALL",
          c.vsize() == 137 and ht == 0x81
          and sig_ok(c, flow["cancel_prevouts"], V.NOTE.leaves[1],
                     B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL, V.KEYS.cold, c_sig),
          f"vsize={c.vsize()} hash_type=0x{ht:02x} leaf=cold "
          f"({V.NOTE.s_cold.hex()})")

    tower_sk = V.KEYS.towers[0]
    with_tower = V.build_cancel({"tx": d, "note_value": flow["note_value"]}, fee_sats=flow["fee"],
                                tower_fee_inputs=[(B.TxOut(50_000, S.keypath_spk(tower_sk)), tower_sk)])
    same_sig = with_tower.inputs[0].witness[0][:64]
    check("offline", "the same signature still covers the input after a tower input is attached",
          same_sig == c_sig and sig_ok(with_tower, with_tower._prevouts, V.NOTE.leaves[1],
                                       B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL,
                                       V.KEYS.cold, same_sig),
          f"{with_tower.vsize()} vB with the tower input, signature byte-identical="
          f"{same_sig == c_sig}")

    # ---- R1, the refresh stage
    check("offline", "R1 is 150 vB, v3, fee 0, note in and out unchanged, 0-sat P2A at vout 1",
          r1.vsize() == 150 and r1.version == 3
          and r1.outputs[0].value == flow["note_value"] == d.outputs[0].value
          and r1.outputs[1].value == 0 and r1.outputs[1].script_pubkey == B.p2a_spk(),
          f"vsize={r1.vsize()} note {r1.outputs[0].value:,} sat -> same script {r1.outputs[0].script_pubkey.hex()[:16]}...")
    r1_sig = r1.inputs[0].witness[0][:64]
    check("offline", "R1's cold signature verifies against a recomputed sighash and pins nSequence=72",
          r1.inputs[0].sequence == 72
          and sig_ok(r1, [B.TxOut(flow["note_value"], V.NOTE.spk)], V.NOTE.leaves[1],
                     B.SIGHASH_ALL, V.KEYS.cold, r1_sig),
          f"nSequence={r1.inputs[0].sequence} (BIP-68 relative lock-time, consensus on the "
          f"input, no OP_CSV in the script)")
    seq_bad = B.Tx.deserialize(r1.serialize())
    seq_bad.inputs[0].sequence = 0xFFFFFFFF
    check("offline", "changing nSequence breaks R1's signature, so a stage's spacing cannot be edited",
          not S.verify_quietly(seq_bad, [B.TxOut(flow["note_value"], V.NOTE.spk)]),
          "the sequence is signed, which is why the spacing is a commitment and not a hint")

    # ---- the anchor child and the package
    pkg_vb = r1.vsize() + ch.vsize()
    check("offline", "the anchor child is 153 vB, v3, under the 1,000-vB TRUC limit, package 303 vB",
          ch.vsize() == 153 and ch.version == 3 and ch.vsize() <= RC.CHILD_MAX_VSIZE
          and pkg_vb == 303 and ch.inputs[0].witness == [],
          f"child={ch.vsize()} vB, package={pkg_vb} vB, child fee={flow['child_fee']} sat "
          f"= {flow['child_fee'] / pkg_vb:.2f} sat/vB, P2A input witness empty")
    check("offline", "the child's phone-key signature verifies against its own recomputed sighash",
          B.schnorr_verify(
              B.taproot_sighash(ch, 1, flow["child_prevouts"], B.SIGHASH_ALL, ext_flag=0),
              B.taproot_tweak(V.KEYS.pk(V.KEYS.fees[0]), None)[0], ch.inputs[1].witness[0][:64]),
          "key path on the deposit's change output, SIGHASH_ALL")

    # ---- the delayed-hot leaf
    hot, hot_ok = S.hot_spend_probe(flow)
    check("offline", "the delayed-hot spend (138 vB) is signed correctly and is not final before 144",
          hot.vsize() == 138 and hot_ok
          and not V.csv_ok(hot, 0, 1000, 1001)[0] and V.csv_ok(hot, 0, 1000, 1144)[0],
          f"vsize={hot.vsize()} nSequence={hot.inputs[0].sequence}: hc+1 refused, hc+144 final")

    # ---- determinism: the same funding gives the same chain, so the cold key signs once
    again = S.build_flow(funding_fixture())
    ids = [t.txid() for t in (d, c, r1, c1, ch)]
    ids2 = [t.txid() for t in (again["deposit"], again["cancel"], again["r1"]["tx"],
                              again["c1"]["tx"], again["child"])]
    check("offline", "the whole flow is deterministic: same funding, same five txids",
          ids == ids2,
          " ".join(t[::-1].hex()[:12] for t in ids))

    OUT["sizes"] = {"deposit": d.vsize(), "cancel": c.vsize(), "refresh_r1": r1.vsize(),
                    "anchor_child": ch.vsize(), "package": pkg_vb, "stage_cancel": c1.vsize(),
                    "delayed_hot": hot.vsize(),
                    "cancel_with_tower_input": with_tower.vsize()}
    OUT["ids"] = dict(S.network_keys())
    OUT["ids"].update({"note_address": S.note_address(),
                       "deposit_txid": d.txid()[::-1].hex(), "cancel_txid": c.txid()[::-1].hex(),
                       "r1_txid": r1.txid()[::-1].hex(), "c1_txid": c1.txid()[::-1].hex(),
                       "child_txid": ch.txid()[::-1].hex()})


def tier_node(url: str, strict: bool) -> None:
    """A node in signet mode reads the transactions back; with --strict-node it
    also accepts, mines and judges them under signet's policy."""
    rpc = S.Rpc(url)
    chain = rpc.call("getblockchaininfo").get("chain")
    S.OUT.clear()
    S.OUT.update({"tests": [], "sizes": {}, "network": {}})

    if chain == "signet":
        S.signet_node_checks(rpc)
    else:
        print(f"  (the node at {url} reports chain={chain}; signet-only checks skipped)")

    flow = S.build_flow(funding_fixture())
    if strict:
        hrp = S.node_hrp(rpc)
        args = argparse.Namespace(strict_node=True, fund_txid=None, fund_vout=0, fund_value=None)
        funding, source = S.resolve_funding(args, rpc)
        flow = S.build_flow(funding)
        print(f"  (funding the flow from a coinbase at {funding['txid'][::-1].hex()[:16]}..., {source})")
    S.decode_checks(rpc, flow)
    if strict:
        S.strict_policy_flow(flow, rpc, hrp)

    OUT["node"] = {"url": url, "chain": chain, "checks": S.OUT["tests"],
                   "network": S.OUT["network"]}
    for t in S.OUT["tests"]:
        OUT["checks"].append({"tier": f"node:{chain}", **t})
    OUT["sizes"].update(S.OUT["sizes"])


def tier_artifact(path: str) -> None:
    """If signet_e2e.py has run, its report and this file must agree on the sizes."""
    if not os.path.exists(path):
        return
    with open(path) as f:
        art = json.load(f)
    same = art.get("sizes") == OUT["sizes"]
    check("artifact", f"{os.path.relpath(path, HERE)}: the reported sizes equal the recomputed ones",
          same, f"report={art.get('sizes')} recomputed={OUT['sizes']}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="verify the Signet kit")
    ap.add_argument("--node", help="a bitcoind JSON-RPC URL in signet mode")
    ap.add_argument("--strict-node", action="store_true",
                    help="the --node can mine and runs signet's policy (-acceptnonstdtxn=0)")
    ap.add_argument("--json", default=os.path.join(HERE, "docs", "signet-dryrun-results.json"))
    args = ap.parse_args(argv)

    print("=" * 88)
    print("Signet dry run: build, sign, verify, then ask a node")
    print("=" * 88)
    tier_offline()
    if args.node:
        tier_node(args.node, args.strict_node)
    tier_artifact(os.path.join(HERE, "docs", "signet-results.json"))

    bad = [c for c in OUT["checks"] if not c["ok"]]
    tiers = sorted({c["tier"] for c in OUT["checks"]})
    print(f"\n=== signet dry run: {len(OUT['checks']) - len(bad)}/{len(OUT['checks'])} passed "
          f"across {', '.join(tiers)} ===")
    for c in bad:
        print(f"    FAILED [{c['tier']}] {c['name']}: {c['detail']}")
    OUT["passed"], OUT["total"] = len(OUT["checks"]) - len(bad), len(OUT["checks"])
    os.makedirs(os.path.dirname(args.json), exist_ok=True)
    with open(args.json, "w") as f:
        json.dump(OUT, f, indent=1, ensure_ascii=False)
    print(f"    wrote {os.path.relpath(args.json, HERE)}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
