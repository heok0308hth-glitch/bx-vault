"""Fix check on Core 32.1 regtest, run against the FIXED vault_proto.py.
F1 the 100 sat/vB ladder rung is now 0x81 and is accepted and mined as signed
F2 the same capture as E3 (holder adds an input + change output) is refused:
   the cold signature no longer covers the rewritten transaction."""
import json
import os
import btclib_min as B
import vault_proto as V
from regtest_e2e import rpc, testaccept
from regtest_e2e_zeroburn import mine, split_coin, make_deposit, key_addr

OUT = {"core": None, "tests": []}
def rec(name, ok, detail):
    OUT["tests"].append({"name": name, "ok": bool(ok), "detail": detail})
    print(("  OK " if ok else "  XX ") + name + "\n      " + str(detail))

def main():
    OUT["core"] = rpc("getnetworkinfo")["subversion"]
    mine(101)
    holder_sk = V.KEYS.fees[0]
    from regtest_e2e import p2tr_for
    u = split_coin(holder_sk, [(10_000, p2tr_for(holder_sk))])[0]
    mine(1)
    dep, _, _ = make_deposit(1_000_000)
    top = V.build_tiered_cancels(dep, fee_rates=(1, 5, 20, 100))[-1]
    ht = top["tx"].inputs[0].witness[0][-1]
    cap = B.Tx(version=3, locktime=0,
               inputs=[B.TxIn(top["tx"].inputs[0].prev_txid, top["tx"].inputs[0].prev_vout, b"",
                              top["tx"].inputs[0].sequence),
                       B.TxIn(u["txid"], u["vout"], b"", 0xFFFFFFFF)],
               outputs=[B.TxOut(top["tx"].outputs[0].value, top["tx"].outputs[0].script_pubkey),
                        B.TxOut(u["value"] + top["fee_sats"] - 24, u["spk"])])
    cap.inputs[0].witness = list(top["tx"].inputs[0].witness)
    prevs = [top["prevouts"][0], B.TxOut(u["value"], u["spk"])]
    cap.inputs[1].witness = [V.sign_keypath(cap, 1, prevs, holder_sk)]
    r = testaccept(cap)
    rec("F2 capture of the fixed (0x81) 100 sat/vB rung is refused by Core 32.1",
        ht == 0x81 and not r.get("allowed"),
        {"hash_type": hex(ht), "allowed": r.get("allowed"), "reject": r.get("reject-reason")})
    r2 = testaccept(top["tx"])
    txid = rpc("sendrawtransaction", top["tx"].serialize().hex())
    mine(1)
    conf = rpc("getrawtransaction", txid, True).get("confirmations", 0)
    rec("F1 the fixed 0x81 rung itself is accepted and mined as signed",
        r2.get("allowed") and conf >= 1,
        {"fee_sat": top["fee_sats"], "vsize": top["vsize"], "confirmations": conf,
         "cold_output": top["tx"].outputs[0].value})
    ok = all(t["ok"] for t in OUT["tests"])
    print(f"\n{sum(t['ok'] for t in OUT['tests'])}/{len(OUT['tests'])} fix checks")
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "docs", "exp_v62_fixcheck.json"), "w") as f:
        json.dump(OUT, f, indent=1)
    raise SystemExit(0 if ok else 1)

if __name__ == "__main__":
    main()
