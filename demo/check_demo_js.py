"""Headless check for the single-file demo.

The demo is one HTML file: the crypto, the vault transactions, the timetable
model and the page logic all live inside it, and it has to work opened from
disk with no network and no build step. A browser cannot be driven from here
(the tools refuse file://), so this script checks what can be checked:

  * the <script id="bx-expect"> block must equal what vault_proto.py,
    refresh_chain.py and smscodec.py compute *now* - the page is never allowed
    to agree with itself instead of with the prototype;
  * the four script blocks run under quickjs with a small DOM shim, and
    BX.selfTest takes every one of those numbers byte for byte (31/31),
    including the six 0x81 ladder fees (152..69,014 sat) and the corrected
    f* values (tower 4,754 sat / 1.722, package 6,051 sat / 2.192);
  * the ladder table, the f* correction and the footer counts match the docs
    results (docs/regtest-fixed3-results.json, docs/signet-check-results.json);
  * the timetable model's numbers are compared with refresh_chain's policy
    functions (burn_blocks, tower_response) and with D_DELAY;
  * the page logic renders all 16 scene x spacing combinations, moves the
    height slider, re-prices the note, and its bx1 tamper buttons must fail the
    signature and the reset must restore it.

    python3 demo/check_demo_js.py

Needs the `quickjs` package (pip install quickjs). The demo itself needs
nothing but a browser. `demo/check_timetable_node.js` does the same job under
node where node is installed.
"""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HTML = os.path.join(HERE, "bx_vault_demo.html")
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

BLOCK = re.compile(r'<script id="(bx-[a-z]+)">(.*?)</script>', re.S)


def scripts(html: str) -> dict:
    out = dict(BLOCK.findall(html))
    for need in ("bx-core", "bx-model", "bx-expect", "bx-ui"):
        if need not in out:
            raise SystemExit("script block %s not found" % need)
    return out


def dom_shim(html: str) -> str:
    """A DOM small enough to be honest: every id in the page exists, radios
    carry name/value/checked, listeners fire, innerHTML keeps its text."""
    ids, radios = {}, []
    for m in re.finditer(r"<(input|div|span|ol|table|tbody|b|button|label)\b([^>]*)>", html):
        attrs = {}
        for a in re.finditer(r'([a-z-]+)(?:="([^"]*)")?', m.group(2)):
            attrs[a.group(1)] = True if a.group(2) is None else a.group(2)
        if "id" in attrs:
            ids[attrs["id"]] = attrs
        if attrs.get("type") == "radio":
            radios.append([attrs.get("name"), attrs.get("value"), bool(attrs.get("checked")), attrs.get("id")])
    return """
var __ids = %s;
var __radios = %s;
var __nodes = {};
var __asked = [];
function El(id, a) {
  a = a || {};
  this.id = id; this._text = ""; this._html = ""; this.className = ""; this.style = {};
  this.value = a.value === undefined ? "" : a.value;
  this.type = a.type || ""; this.name = a.name || ""; this.checked = !!a.checked;
  this.L = {};
}
El.prototype.addEventListener = function (t, f) { (this.L[t] = this.L[t] || []).push(f); };
El.prototype.fire = function (t) {
  var ev = { type: t, target: this };
  (this.L[t] || []).forEach(function (f) { f(ev); });
};
Object.defineProperty(El.prototype, "textContent", {
  get: function () { return this._text || this._html.replace(/<[^>]*>/g, " "); },
  set: function (v) { this._text = String(v); this._html = ""; }
});
Object.defineProperty(El.prototype, "innerHTML", {
  get: function () { return this._html; },
  set: function (v) { this._html = String(v); this._text = ""; }
});
function byId(id) {
  if (!__nodes[id]) {
    if (!(id in __ids)) { __asked.push(id); __ids[id] = {}; }
    __nodes[id] = new El(id, __ids[id]);
  }
  return __nodes[id];
}
__radios.forEach(function (r) {
  var id = r[3] || ("__radio_" + r[0] + "_" + r[1]);
  var e = byId(id);
  e.type = "radio"; e.name = r[0]; e.value = r[1]; e.checked = r[2];
  e.__radio = true;
});
var __radioList = __radios.map(function (r) { return byId(r[3] || ("__radio_" + r[0] + "_" + r[1])); });
var document = {
  getElementById: byId,
  createElement: function (t) { var e = new El(""); e.tag = t; return e; },
  querySelectorAll: function (sel) {
    var m = /name="(\\w+)"/.exec(sel);
    if (m) return __radioList.filter(function (r) { return r.name === m[1]; });
    return [];
  },
  querySelector: function (sel) {
    var m = /name="(\\w+)"\\]:checked/.exec(sel);
    if (m) return __radioList.filter(function (r) { return r.name === m[1] && r.checked; })[0] || null;
    return null;
  }
};
var window = this;
var navigator = {};
var __timers = [];
function setTimeout(f) { __timers.push(f); return __timers.length; }
function clearTimeout() {}
function __drain() { while (__timers.length) __timers.shift()(); }
""" % (json.dumps(ids), json.dumps(radios))


def main() -> int:
    import quickjs
    import gen_expect

    html = open(HTML, encoding="utf-8").read()
    blk = scripts(html)
    exp = gen_expect.expectations()
    failures = []

    def check(name, ok, detail=""):
        print("  %s %-52s %s" % ("ok  " if ok else "FAIL", name, str(detail)[:78]))
        if not ok:
            failures.append(name)

    # --- the expectation block must be the prototype's, not the page's ----
    try:
        embedded = json.loads("{" + blk["bx-expect"].split("{", 1)[1].rsplit("}", 1)[0] + "}")
    except Exception as e:                                    # pragma: no cover
        raise SystemExit("bx-expect block is not JSON: %s" % e)
    drift = [k for k in exp if str(embedded.get(k)) != str(exp[k])]
    check("expect block equals the Python prototype", not drift,
          "%d values, drift: %s" % (len(exp), drift or "none"))
    if drift:
        print("\nrun `python3 demo/gen_expect.py` to refresh the page")

    ctx = quickjs.Context()
    ctx.eval(dom_shim(html))
    ctx.eval(blk["bx-expect"])
    ctx.eval(blk["bx-core"])
    ctx.eval(blk["bx-model"])

    def js(expr):
        return ctx.eval(expr)

    # --- the core against the Python prototype, byte for byte -------------
    st = json.loads(js("JSON.stringify(BX.selfTest(EXPECT))"))
    check("core vs prototype", st["passed"] == st["total"], "%d/%d" % (st["passed"], st["total"]))
    for c in st["cases"]:
        if not c["ok"]:
            check("  " + c["name"], False, c["got"][:36] + " != " + c["want"][:36])

    # --- the timetable model against refresh_chain's policy ---------------
    import refresh_chain as RC
    import vault_proto as V

    check("model delay is the note's delay", js("BXM.DELAY") == V.D_DELAY,
          "%s vs %s" % (js("BXM.DELAY"), V.D_DELAY))
    check("model interval is 72", js("BXM.INTERVAL") == 72, js("BXM.INTERVAL"))
    for s in (0, 36, 72):
        want = RC.burn_blocks(3, s)["blocks_to_hot_spend"]
        got = js("BXM.burn(%d)" % s)
        check("burn to hot spend at spacing %d" % s, got == want, "%s vs %s" % (got, want))
    check("spacing 144 is refused", js("BXM.plan('normal', 144).refused") is True)
    tower = RC.tower_response(72, 36, 2, min_spacing=36)
    p36 = json.loads(js("JSON.stringify(BXM.plan('tower', 36))"))
    check("tower scene: C1 confirms at 37", any(x["h"] == 37 and x["text"].find("C1 확정") >= 0
                                                for x in p36["events"]), p36["outcome"][:60])
    check("tower scene: lead equals tower_response", ("%d블록" % tower["lead_blocks"]) in p36["outcome"],
          "%d blocks" % tower["lead_blocks"])
    check("tower scene: outcome names the stage-2 height",
          any(x["h"] == 36 for x in p36["events"]) and any(x["h"] == 72 for x in p36["events"]))
    check("normal scene: the hot leaf opens only after the chain is spent",
          json.loads(js("JSON.stringify(BXM.hotOpen(BXM.plan('normal', 36)))")) == [{"a": 360, "b": 400}],
          js("JSON.stringify(BXM.hotOpen(BXM.plan('normal', 36)))")[:40])
    check("normal scene: one cold wake-up, no alarm",
          "새 체인" in json.loads(js("JSON.stringify(BXM.plan('normal', 36))"))["events"][-1]["text"])
    early36 = json.loads(js("JSON.stringify(BXM.plan('early', 36))"))
    check("early scene: owner at 40 trips the alarm", early36["tone"] == "warn"
          and any(x["h"] == 40 for x in early36["events"]))
    check("early scene: the cancel lands at 41", any(x["h"] == 41 and x["t"] == "C1"
                                                     for x in early36["marks"]))
    check("early scene with spacing 72 cannot alarm",
          "오경보가 나지 않습니다" in js("BXM.plan('early', 72).outcome"))
    thief36 = json.loads(js("JSON.stringify(BXM.plan('thief', 36))"))
    check("thief scene: burn matches burn_blocks",
          ("%d블록" % RC.burn_blocks(3, 36)["blocks_to_hot_spend"]) in thief36["outcome"],
          thief36["outcome"][:70])
    check("refused scene has no events", js("BXM.plan('thief', 144).events.length") == 0)

    # --- the page logic ---------------------------------------------------
    ctx.eval(blk["bx-ui"])
    badge = js("document.getElementById('st-text').innerHTML")
    check("self-test badge", ("자체 검증 %d/%d" % (st["total"], st["total"])) in badge, badge[:60])
    check("no id was asked for and missing",
          js("__asked.length") == 0, js("JSON.stringify(__asked)"))

    def pick(name, value):
        js("(function(){var rs=__radioList.filter(function(r){return r.name==='%s';});"
           "rs.forEach(function(r){r.checked=false;});"
           "var t=rs.filter(function(r){return r.value==='%s';})[0];"
           "t.checked=true;t.fire('change');__drain();})()" % (name, value))

    def txt(id_):
        return js("document.getElementById('%s').textContent" % id_)

    scenes = ("normal", "thief", "tower", "early")
    spacings = ("0", "36", "72", "144")
    seen = 0
    for sc in scenes:
        for sp in spacings:
            pick("sp", sp)
            pick("sc", sc)
            out = txt("out")
            now = txt("now")
            ev = js("(document.getElementById('ev').innerHTML.match(/<li/g)||[]).length")
            tl = js("document.getElementById('tl').innerHTML.length")
            hours = (
                (sp == "144") == ("거부" in out),
                ("자금" in now) and ("타워" in now),
                ev >= 1,
                tl > 40,
            )
            if all(hours):
                seen += 1
            else:
                check("%s @ %s" % (sc, sp), False, "out=%r now=%r ev=%s tl=%s" % (out[:30], now[:30], ev, tl))
    check("all 16 scene x spacing combinations render", seen == 16, "%d/16" % seen)

    # the height slider on the documented case: tower, spacing 36
    pick("sp", "36")
    pick("sc", "tower")
    js("document.getElementById('h').value='10';document.getElementById('h').fire('input')")
    now10 = txt("now")
    check("slider at 10: the note is still locked", "잠김" in now10, now10[:70])
    js("document.getElementById('h').value='36';document.getElementById('h').fire('input')")
    now36 = txt("now")
    check("slider at 36: the alarm is up", "알람" in now36, now36[:70])
    js("document.getElementById('h').value='38';document.getElementById('h').fire('input')")
    check("slider at 38: the cancel has landed", "콜드" in txt("now"), txt("now")[:70])

    # the eight signed transactions
    rows = js("document.getElementById('txlist').innerHTML")
    check("deposit txid on the page", exp["deposit_txid"] in rows, exp["deposit_txid"][:20])
    for k in ("r1_txid", "r2_txid", "r3_txid", "cancel_txid", "c1_txid", "c2_txid", "c3_txid"):
        check("  %s in the table" % k, exp[k] in rows)
    check("R1 shows nSequence 36", re.search(r'R1 갱신[^<]*</td><td class="mono">[0-9a-f]{64}</td><td class="num">36<', rows) is not None,
          "sequence column")
    check("stage cancels are 137 vB", rows.count('<td class="num">137<') >= 4, rows.count("137"))
    amt = txt("amt-sum")
    check("amounts: fee 19,760 and the 240-sat anchor",
          "19,760" in amt and "240" in amt, amt[:80])
    js("document.getElementById('btc').value='0.5';document.getElementById('btc').fire('input')")
    amt05 = txt("amt-sum")
    check("0.5 BTC re-prices the deposit", "50,000,000" in amt05, amt05[:70])
    rows05 = js("document.getElementById('txlist').innerHTML")
    check("0.5 BTC is a different deposit txid", exp["deposit_txid"] not in rows05)
    js("document.getElementById('btc').value='0.1';document.getElementById('btc').fire('input')")

    # spacing 144 must refuse to build a chain, not throw
    pick("sp", "144")
    amt144 = txt("amt-sum")
    check("spacing 144: the page refuses instead of crashing", "만들지 않는다" in amt144, amt144[:80])
    pick("sp", "36")

    # bx1
    check("bx1 text equals smscodec's", txt("bx-text") == exp["bx1_v2_text"], txt("bx-text")[:40])
    check("bx1 starts clean", "통과" in txt("bx-verdict"), txt("bx-verdict")[:50])
    js("document.getElementById('bx-amt').fire('click')")
    check("one more satoshi fails the signature", "실패" in txt("bx-verdict"), txt("bx-verdict")[:60])
    js("document.getElementById('bx-sig').fire('click')")
    check("a flipped bit fails the signature",
          "실패" in txt("bx-verdict") and "1비트" in txt("bx-verdict"), txt("bx-verdict")[:60])
    js("document.getElementById('bx-reset').fire('click')")
    check("reset restores the check", "통과" in txt("bx-verdict"), txt("bx-verdict")[:50])

    # the 0x81 ladder table and the corrected f*
    lg = txt("ladder-body")
    check("ladder table: six 0x81 rungs 152..69,014 sat",
          lg.count("0x81") == 6 and all(f in lg for f in ("152", "704", "2,084", "6,914", "20,714", "69,014")),
          "0x81 rows=%d" % lg.count("0x81"))
    fs_txt = txt("fstar-body")
    check("f* correction: tower 4,754/1.722, package 6,051/2.192",
          all(x in fs_txt for x in ("4,754", "1.722", "6,051", "2.192")), fs_txt[:80])
    c = gen_expect._counts()
    vc = txt("verified-counts")
    check("footer counts equal docs results",
          c["offline"] in vc and c["regtest"] in vc and c["fixcheck"] in vc
          and c["signet"] in vc and ("자체 검증 %d/%d" % (st["total"], st["total"])) in vc,
          vc[:78])

    print("\n%d failed" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
