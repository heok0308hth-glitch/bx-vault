"""regtest_diag_dust.py - is this node's policy the standard one?

The deposit's 240-sat P2A anchor exists because a 0-sat P2A output is dust in a
transaction that pays a fee. That is a statement about *policy*, so before
leaning on it, ask the node that will be used: take a mature coin and try to
relay a transaction whose output is below the dust threshold.

    relayed: the node is started with -acceptnonstdtxn=1 (regtest can be)
    refused "dust, tx with dust output must be 0-fee": the standard policy,
             which is what signet and mainnet run and what T0d relies on

Requires: bitcoind -regtest with -rpcuser=btc -rpcpassword=btc on port 18443.
Run:      ./run_regtest.sh regtest_diag_dust.py
Writes:   docs/regtest-diag-dust.json
"""
from __future__ import annotations

import json
import os

import btclib_min as B
import vault_proto as V
from regtest_e2e import coinbase_outpoint, p2tr_for, rpc

HERE = os.path.dirname(os.path.abspath(__file__))


def main() -> None:
    out: dict = {}
    mine_addr = B.encode_bech32m("bcrt", 1, B.taproot_tweak(V.KEYS.pk(V.KEYS.user), None)[0])
    rpc("generatetoaddress", 101, mine_addr)
    coin = coinbase_outpoint(1)
    # 294 sat is below the 330-sat P2WPKH dust threshold at the default relay fee
    tx = B.Tx(version=2, locktime=0,
              inputs=[B.TxIn(bytes.fromhex(coin["txid"])[::-1], coin["vout"], b"", 0xFFFFFFFF)],
              outputs=[B.TxOut(294, p2tr_for(V.KEYS.hot)),
                       B.TxOut(coin["value"] - 294 - 1_000, p2tr_for(V.KEYS.user))])
    tx.inputs[0].witness = [V.sign_keypath(tx, 0, [B.TxOut(coin["value"], coin["spk"])], V.KEYS.user)]
    try:
        rpc("sendrawtransaction", tx.serialize().hex())
        out["dust_relayed"] = True
        out["reason"] = ""
    except RuntimeError as e:
        out["dust_relayed"] = False
        out["reason"] = str(e)[:300]
    info = rpc("getnetworkinfo")
    out["core_version"] = info["subversion"]
    out["minrelaytxfee_btc_kvb"] = info["relayfee"]
    out["verdict"] = ("this node enforces the standard dust policy"
                      if not out["dust_relayed"] else
                      "this node relays dust: it is not a standard-policy node")
    print(json.dumps(out, indent=1, ensure_ascii=False))
    with open(os.path.join(HERE, "docs", "regtest-diag-dust.json"), "w") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main()
