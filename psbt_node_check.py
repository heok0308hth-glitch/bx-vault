"""
psbt_node_check.py - hand the exported PSBTs to Bitcoin Core and see what it says.

The unit tests in tests/test_psbt.py check the format against the official
BIP-174 / BIP-371 vectors. They cannot check the thing that matters for a user
with a hardware wallet: whether the wallet's software reads the file and can
finish the job from it. Core's PSBT code is the reference implementation of
both BIPs and the base of most signers, so its answer is the closest thing to
that check that does not need a device on the desk.

    P1  decodepsbt on the unsigned deposit: the fields we wrote come back with
        the values we wrote.
    P2  decodepsbt on the unsigned cancel: tap internal key, merkle root, both
        leaf scripts and the ANYONECANPAY|ALL sighash type.
    P3  finalizepsbt on a cancel carrying only a signature from outside:
        Core assembles the witness, and it is byte-identical to the one this
        module assembles. That is the interop claim in one line - a signer that
        writes a BIP-371 signature into our file gets the same transaction.
    P4  the same for a refresh stage (SIGHASH_ALL).
    P5  the same for the deposit (key path, SIGHASH_DEFAULT).
    P6  the real test: a cancel against a coinbase that really pays the note
        script. The witness is built from the PSBT, the node accepts the
        transaction into its mempool and it confirms in a block.

    O1  walletprocesspsbt against a blank wallet does not complete the cancel
        that finalizepsbt does. Recorded, not scored: the stateless finalizer is
        the operator that matters for a file that arrives from another signer.

Requires: bitcoind -regtest with -rpcuser=btc -rpcpassword=btc on port 18443,
the same node regtest_e2e.py uses. Easiest: ./run_regtest.sh psbt_node_check.py
Run:      python3 psbt_node_check.py
Writes:   docs/psbt-node-results.json
"""
from __future__ import annotations

import base64
import json
import os
import sys
import urllib.error
import urllib.request

import btclib_min as B
import psbt_export as P
import refresh_chain as RC
import vault_proto as V

HERE = os.path.dirname(os.path.abspath(__file__))
RPC_URL = os.environ.get("BITCOIND_URL", "http://127.0.0.1:18443/")
OUT: dict = {"tests": [], "observations": [], "core_version": None}
WALLET = "psbtcheck"


def _post(method, params, wallet=None):
    url = RPC_URL + (("wallet/" + wallet) if wallet else "")
    body = json.dumps({"jsonrpc": "1.0", "id": "bx", "method": method,
                       "params": list(params)}).encode()
    req = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": "Basic " + base64.b64encode(b"btc:btc").decode()},
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read().decode())["result"]
    except urllib.error.HTTPError as e:
        raise RuntimeError("RPC %s failed: %s" % (method, e.read().decode()[:400])) from None


def rpc(method, *params):
    return _post(method, params)


def wallet_rpc(method, *params):
    return _post(method, params, wallet=WALLET)


def record(name, ok, detail):
    OUT["tests"].append({"name": name, "ok": bool(ok), "detail": detail})
    print("  %s %s\n      %s" % ("ok  " if ok else "FAIL", name, detail))


def observe(name, detail):
    """A measured behaviour, not a pass/fail: recorded so the report states
    what Core actually does instead of what one would like it to do."""
    OUT["observations"].append({"name": name, "detail": detail})
    print("  ..  %s\n      %s" % (name, detail))


def ours_finalized(p: P.PSBT, seckey: bytes, leaf_hash: bytes | None) -> str:
    """Finalize a copy of the file with this module and return the tx hex."""
    q = P.PSBT.from_base64(p.to_base64())
    if leaf_hash is None:
        q.finalize_keypath(0)
    else:
        q.finalize(0, B.xonly_pubkey(seckey), leaf_hash)
    return q.extract().serialize().hex()


def main() -> int:
    OUT["core_version"] = rpc("getnetworkinfo")["subversion"]
    print("=" * 84)
    print("BX-Vault PSBTs read by %s" % OUT["core_version"])
    print("=" * 84)

    try:
        rpc("createwallet", WALLET, True, True, "", False, True, False, False)
    except RuntimeError as exc:
        OUT["wallet"] = str(exc)[:160]

    dep = V.build_deposit()
    chain = RC.build_chain(dep["tx"].txid(), dep["note_value"], stages=3)

    # ---------------- P1: the unsigned deposit ----------------
    p1 = P.deposit_psbt(dep)
    d1 = rpc("decodepsbt", p1.to_base64())
    inp1 = d1["inputs"][0]
    ok = (d1["tx"]["txid"] == p1.tx.txid()[::-1].hex()
          and d1["tx"]["version"] == 3
          and len(d1["tx"]["vin"]) == 1 and len(d1["tx"]["vout"]) == 4
          and int(round(inp1["witness_utxo"]["amount"] * 1e8)) == dep["fund"].outputs[0].value
          and inp1.get("taproot_internal_key") == V.KEYS.pk(V.KEYS.user).hex())
    record("P1 decodepsbt: unsigned deposit", ok,
           "txid %s..., v%d, %d in / %d out; witness_utxo %d sat; taproot_internal_key %s..."
           % (d1["tx"]["txid"][:16], d1["tx"]["version"],
              len(d1["tx"]["vin"]), len(d1["tx"]["vout"]),
              int(round(inp1["witness_utxo"]["amount"] * 1e8)),
              inp1.get("taproot_internal_key", "")[:16]))

    # ---------------- P2: the unsigned cancel ----------------
    p2 = P.cancel_psbt(dep)
    d2 = rpc("decodepsbt", p2.to_base64())
    inp = d2["inputs"][0]
    leaves = inp.get("taproot_scripts", [])
    scripts = sorted(lf["script"] for lf in leaves)
    want = sorted(s.hex() for s in (V.NOTE.s_hot, V.NOTE.s_cold))
    ok = (inp.get("taproot_internal_key") == B.NUMS_INTERNAL_KEY.hex()
          and inp.get("taproot_merkle_root") == V.NOTE.root.hex()
          and inp.get("sighash") == "ALL|ANYONECANPAY"
          and len(leaves) == 2
          and scripts == want
          and {lf["leaf_ver"] for lf in leaves} == {B.LEAF_VERSION_TAPSCRIPT})
    record("P2 decodepsbt: unsigned cancel (taproot script path)", ok,
           "internal key NUMS=%s..., merkle root %s..., leaf scripts match the note "
           "(%d bytes hot / %d bytes cold) at v%d, sighash %s"
           % (inp.get("taproot_internal_key", "")[:12], inp.get("taproot_merkle_root", "")[:12],
              len(V.NOTE.s_hot), len(V.NOTE.s_cold), B.LEAF_VERSION_TAPSCRIPT,
              inp.get("sighash")))

    # ---------------- P3: Core finalizes a cancel signed elsewhere ----------------
    p3 = P.cancel_psbt(dep)
    P.sign_tapscript(p3, 0, V.KEYS.cold, V.NOTE.leaves[1],
                     B.SIGHASH_ANYONECANPAY | B.SIGHASH_ALL)
    ours = ours_finalized(p3, V.KEYS.cold, V.NOTE.leaves[1])
    fin = rpc("finalizepsbt", p3.to_base64())
    ok = fin.get("complete") is True and fin.get("hex") == ours
    record("P3 finalizepsbt: cancel signed outside Core", ok,
           "complete=%s, %d-byte transaction, %s"
           % (fin.get("complete"), len(ours) // 2,
              "Core's witness == ours, byte for byte" if fin.get("hex") == ours else "DIFFERENT"))

    # ---------------- P4: a refresh stage ----------------
    p4 = P.refresh_chain_psbts(chain, signed=False)[1]
    P.sign_tapscript(p4, 0, V.KEYS.cold, V.NOTE.leaves[1], B.SIGHASH_ALL)
    ours4 = ours_finalized(p4, V.KEYS.cold, V.NOTE.leaves[1])
    fin4 = rpc("finalizepsbt", p4.to_base64())
    ok = fin4.get("complete") is True and fin4.get("hex") == ours4
    record("P4 finalizepsbt: refresh stage R2 (SIGHASH_ALL)", ok,
           "complete=%s, %d-byte transaction, %s"
           % (fin4.get("complete"), len(ours4) // 2,
              "Core's witness == ours, byte for byte" if fin4.get("hex") == ours4 else "DIFFERENT"))

    # ---------------- P5: a key-path deposit ----------------
    p5 = P.deposit_psbt(dep)
    P.sign_keypath(p5, 0, V.KEYS.user)
    ours5 = ours_finalized(p5, V.KEYS.user, None)
    fin5 = rpc("finalizepsbt", p5.to_base64())
    ok = fin5.get("complete") is True and fin5.get("hex") == ours5
    record("P5 finalizepsbt: deposit, key path (SIGHASH_DEFAULT)", ok,
           "complete=%s, %s" % (fin5.get("complete"),
                                "Core's witness == ours, byte for byte" if fin5.get("hex") == ours5
                                else "DIFFERENT"))

    # ---------------- O1: the wallet path, for the record ----------------
    try:
        w = wallet_rpc("walletprocesspsbt", p3.to_base64(), True, "ALL|ANYONECANPAY", False, True)
        observe("O1 walletprocesspsbt with a blank wallet",
                "complete=%s on the same file that finalizepsbt completed. The stateless "
                "finalizer is the operator that has to work for a signature that arrives "
                "from another signer; a wallet that holds the key takes its own signing path."
                % w.get("complete"))
    except RuntimeError as exc:
        observe("O1 walletprocesspsbt with a blank wallet", str(exc)[:200])

    # ---------------- P6: a real note, through the mempool, into a block ----------------
    rpc("generatetoaddress", 101, B.encode_bech32m("bcrt", 1, V.NOTE.output_key))
    height = rpc("getblockcount")
    blk = rpc("getblock", rpc("getblockhash", height - 100), 2)
    cb = blk["tx"][0]
    v = cb["vout"][0]
    spk = bytes.fromhex(v["scriptPubKey"]["hex"])
    note_value = int(round(v["value"] * 1e8))

    dest = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(V.KEYS.cold), None)[0])
    fee = 2_000
    tx = B.Tx(version=3, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(cb["txid"])[::-1], 0, b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(note_value - fee, dest)])
    p6 = P.PSBT(tx)
    p6.set_witness_utxo(0, B.TxOut(note_value, spk))
    p6.set_tap_internal_key(0, B.NUMS_INTERNAL_KEY)
    p6.set_tap_merkle_root(0, V.NOTE.root)
    p6.add_tap_leaf_script(0, V.NOTE.ctrl_cold, V.NOTE.s_cold)
    p6.set_sighash_type(0, B.SIGHASH_ALL)
    P.sign_tapscript(p6, 0, V.KEYS.cold, V.NOTE.leaves[1], B.SIGHASH_ALL)
    fin6 = rpc("finalizepsbt", p6.to_base64())
    confirm_txid = None
    allowed = None
    try:
        allowed = rpc("testmempoolaccept", [fin6["hex"]])[0].get("allowed")
        txid = rpc("sendrawtransaction", fin6["hex"])
        rpc("generatetoaddress", 1, B.encode_bech32m("bcrt", 1, V.NOTE.output_key))
        got = rpc("getrawtransaction", txid, 1)
        if got.get("confirmations", 0) >= 1:
            confirm_txid = txid
    except RuntimeError as exc:
        OUT["p6_error"] = str(exc)[:400]
    ok = allowed is True and confirm_txid is not None and fin6.get("complete") is True
    record("P6 real note coinbase -> PSBT -> Core finalize -> mempool -> block", ok,
           "note %s...:0 at height %d (%d sat); Core finalize complete=%s; "
           "testmempoolaccept allowed=%s; confirmed as %s"
           % (cb["txid"][:16], height - 100, note_value, fin6.get("complete"),
              allowed, (confirm_txid or "no")[:16]))

    OUT["psbt_sizes"] = {
        "deposit_unsigned": len(p1.to_bytes()),
        "cancel_unsigned": len(p2.to_bytes()),
        "cancel_signed": len(P.cancel_psbt(dep, signed=True).to_bytes()),
        "refresh_stage2_unsigned": len(p4.to_bytes()),
        "cancel_final_tx_bytes": len(ours) // 2,
    }
    passed = sum(1 for t in OUT["tests"] if t["ok"])
    print("\n%d/%d checks passed" % (passed, len(OUT["tests"])))
    with open(os.path.join(HERE, "docs", "psbt-node-results.json"), "w") as f:
        json.dump(OUT, f, indent=1, ensure_ascii=False)
    print("written: docs/psbt-node-results.json")
    return 0 if passed == len(OUT["tests"]) else 1


if __name__ == "__main__":
    sys.exit(main())
