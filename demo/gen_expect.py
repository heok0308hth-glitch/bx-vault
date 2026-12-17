"""Writes the demo's expectation block the way the Python prototype computes it.

    python3 demo/gen_expect.py            # rewrite <script id="bx-expect"> in the page
    python3 demo/gen_expect.py --print     # just print the JSON

The demo page carries its own copy of these numbers so it can run from a file
with no network and no build step. `demo/check_demo_js.py` recomputes them here
and fails if the copy in the page has drifted, so the page can never quietly
agree with itself instead of with the prototype.
"""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

PAGE = os.path.join(HERE, "bx_vault_demo.html")
BLOCK = re.compile(r'(<script id="bx-expect">)(.*?)(</script>)', re.S)


def expectations() -> dict:
    """Every number the page shows, computed by the Python prototype."""
    import btclib_min as B
    import refresh_chain as RC
    import smscodec as S
    import vault_proto as V

    dep = V.build_deposit()
    c0 = V.build_cancel(dep, fee_sats=500)
    chain = RC.sign_chain(RC.build_chain(dep["tx"].txid(), dep["note_value"], stages=3))
    cans = RC.build_stage_cancels(chain, fee_sats=500)
    vout, val = V.voucher_entries(dep)[0]
    hot_dest = B.p2tr_scriptpubkey(B.taproot_tweak(V.KEYS.pk(V.k("merchant")), None)[0])
    vtx = V.spend_one(dep["tx"], vout, [B.TxOut(val - 300, hot_dest)],
                      sequence=0xFFFFFFFF, version=3)
    vsig = V.sign_tapscript_leaf(vtx, 0, [B.TxOut(val, V.VOUCHER_SPK)], V.KEYS.hot, V.VOUCHER_LEAF)
    vtx.inputs[0].witness = [vsig + b"\x01", V.VOUCHER_SCRIPT, V.VOUCHER_CTRL]

    height = S.EPOCH_BASE_HEIGHT + 80415
    seckey = B.sha256(b"smscodec/demo/sender")
    funding = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(seckey), None)[0])
    rec_spk = B.p2tr_scriptpubkey(B.taproot_tweak(B.xonly_pubkey(B.sha256(b"smscodec/demo/recipient")), None)[0])
    rec_tag = S.recipient_tag(rec_spk)
    d = S.DictDirectory(
        prevouts={(height, 1337, 0): (B.sha256d(b"demo funding tx"), B.TxOut(2_000_000, funding))},
        recipients={rec_tag: rec_spk})
    p = S.make_payload(confirm_height=height, pos_in_block=1337, vout=0, recipient=rec_tag,
                       amount_sat=50_000, fee_rate=10)
    blob = S.sign(p, d, seckey)
    return {
        "sha256_abc": B.sha256(b"abc").hex(),
        "bip340_msg": "00" * 32, "bip340_sk": "00" * 31 + "03", "bip340_aux": "00" * 32,
        "bip340_sig": B.schnorr_sign(bytes(32), (3).to_bytes(32, "big"), bytes(32)).hex(),
        "note_address": V.NOTE.address,
        "note_output_key": V.NOTE.output_key.hex(),
        "note_root": V.NOTE.root.hex(),
        "note_ctrl_cold": V.NOTE.ctrl_cold.hex(),
        "deposit_txid": dep["tx"].txid()[::-1].hex(),
        "deposit_vsize": dep["tx"].vsize(),
        "deposit_anchor_sat": V.DEPOSIT_ANCHOR_SAT,
        "deposit_fee_sat": dep["fund"].outputs[0].value - sum(o.value for o in dep["tx"].outputs),
        "cancel_txid": c0.txid()[::-1].hex(),
        "cancel_vsize": c0.vsize(),
        "cancel_sig": c0.inputs[0].witness[0].hex(),
        "r1_txid": chain[0]["tx"].txid()[::-1].hex(),
        "r2_txid": chain[1]["tx"].txid()[::-1].hex(),
        "r3_txid": chain[2]["tx"].txid()[::-1].hex(),
        "r1_sequence": chain[0]["tx"].inputs[0].sequence,
        "refresh_vsize": chain[0]["tx"].vsize(),
        "c1_txid": cans[0]["tx"].txid()[::-1].hex(),
        "c2_txid": cans[1]["tx"].txid()[::-1].hex(),
        "c3_txid": cans[2]["tx"].txid()[::-1].hex(),
        "c1_vsize": cans[0]["tx"].vsize(),
        "voucher_vsize": vtx.vsize(),
        "voucher_txid": vtx.txid()[::-1].hex(),
        "sms_height": height,
        "bx1_v2_payload": S.pack(p).hex(),
        "bx1_v2_blob": blob.hex(),
        "bx1_v2_text": S.armor(blob),
    }


def main() -> int:
    exp = expectations()
    if "--print" in sys.argv:
        print(json.dumps(exp, indent=1, ensure_ascii=False))
        return 0
    html = open(PAGE, encoding="utf-8").read()
    if not BLOCK.search(html):
        raise SystemExit('no <script id="bx-expect"> block in %s' % PAGE)
    body = "\nvar EXPECT = %s;\n" % json.dumps(exp, indent=1, ensure_ascii=False)
    html = BLOCK.sub(lambda m: m.group(1) + body + m.group(3), html, count=1)
    open(PAGE, "w", encoding="utf-8").write(html)
    print("wrote %d expectations into %s" % (len(exp), os.path.relpath(PAGE, ROOT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
