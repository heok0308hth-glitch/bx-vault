/* BX-Vault timetable model: who can move the note, and when.
   Heights are counted from the block that confirmed the deposit (0).
   Pure functions, no DOM, so the same file runs under node for the checks. */
var BXM = (function () {
  var DELAY = 144, STAGES = 3, INTERVAL = 72, END = 400;

  function burn(s) { return (STAGES - 1) * Math.max(s, 1) + DELAY; }

  function plan(sc, s) {
    var step = Math.max(s, 1);
    var ev = [], holds = [], marks = [];
    var at = 0, where = "예치 노트", kind = "note", tag = "D";
    var outcome = "", tone = "ok";
    function move(h, w, k, t) {
      holds.push({ a: at, b: h, where: where, kind: kind, tag: tag });
      at = h; where = w; kind = k; tag = t;
    }
    function e(h, text, k) { ev.push({ h: h, text: text, k: k || "" }); }
    function finish(focus) {
      holds.push({ a: at, b: END, where: where, kind: kind, tag: tag });
      return { sc: sc, s: s, refused: false, events: ev.sort(function (x, y) { return x.h - y.h; }),
               holds: holds, marks: marks, outcome: outcome, tone: tone, focus: focus, end: END };
    }

    if (s >= DELAY) {
      return { sc: sc, s: s, refused: true, end: END, events: [], holds: [], marks: [],
               outcome: "간격 " + s + "블록으로는 체인을 서명하지 않습니다. 다음 갱신이 hot 리프가 열리는 블록에서야 채굴될 수 있어 정상 갱신 창이 0블록이 됩니다.",
               tone: "bad", focus: 0 };
    }

    e(0, "예치 확정. hot 리프는 144블록 동안 잠깁니다.", "dep");

    if (sc === "normal") {
      for (var k = 1; k <= STAGES; k++) {
        var h = k * INTERVAL;
        move(h, "R" + k + " 출력", "note", "R" + k);
        e(h, "R" + k + " 채굴. 일정대로라 타워는 조용합니다.", "r");
        marks.push({ h: h, t: "✓", k: "calm" });
      }
      var last = STAGES * INTERVAL;
      e(last, "체인을 다 썼습니다. 콜드 키는 " + (last + DELAY - 1) + "까지 새 체인을 한 번 서명하면 됩니다.", "cold");
      e(last + DELAY, "새 체인이 없으면 여기서 hot 리프가 열립니다.", "hot");
      outcome = "72블록마다 갱신하는 동안 hot 리프는 한 번도 열리지 않습니다. 콜드 키는 " + last + "블록에 한 번 깨어나면 됩니다.";
      return finish(last + 20);
    }

    if (sc === "thief") {
      var t = 0, t1 = 0;
      for (var j = 1; j <= STAGES; j++) {
        t += step; if (j === 1) t1 = t;
        move(t, "R" + j + " 출력", "note", "R" + j);
        e(t, "R" + j + " 채굴. 도둑이 허용되는 가장 이른 블록에 밀어 넣습니다" + (s ? " (BIP-68 " + s + "블록)." : " (간격이 없어 바로 다음 블록)."), "r");
      }
      move(t + DELAY, "도둑 주소", "thief", "도둑");
      e(t + DELAY, "hot 리프가 열리고 도둑의 지출이 채굴됩니다.", "hot");
      outcome = "타워가 없으면 도둑은 " + (t + DELAY) + "블록에 가져갑니다. R1 뒤 " + (t + DELAY - t1) + "블록, 약 " + ((t + DELAY - t1) / 144).toFixed(1) + "일.";
      tone = "bad";
      return finish(t + DELAY);
    }

    if (sc === "tower") {
      var t1b = step;
      if (t1b < INTERVAL) {
        move(t1b, "R1 출력", "note", "R1");
        e(t1b, "R1 채굴. 예정은 " + INTERVAL + "인데 " + (INTERVAL - t1b) + "블록 이릅니다. 타워 알람.", "alarm");
        marks.push({ h: t1b, t: "!", k: "alarm" });
        var lead = Math.max(s - 1, 0);
        if (lead >= 1) {
          e(t1b, "타워가 C1을 방송합니다. R1:0을 쓰는 취소라 R1이 채굴된 뒤에도 유효합니다.", "cold");
          move(t1b + 1, "콜드 지갑", "cold", "C1");
          e(t1b + 1, "C1 확정. 자금은 콜드 키로 돌아갑니다.", "cold");
          e(t1b + s, "도둑의 R2가 채굴 가능해지는 첫 블록. 이미 쓸 출력이 없습니다.", "r");
          marks.push({ h: t1b + 1, t: "C1", k: "cancel" });
          outcome = "C1이 " + (t1b + 1) + "블록에 확정됩니다. 도둑의 R2보다 " + lead + "블록 여유가 있습니다.";
          return finish(t1b + 1);
        }
        e(t1b, "타워가 C1을 방송하지만 R2도 다음 블록부터 채굴됩니다. 같은 R1:0을 두고 수수료 경쟁.", "hot");
        e(t1b + 1, "여유 0블록. 결과는 채굴자가 어느 쪽을 고르느냐에 달립니다.", "hot");
        move(t1b + 1, "R1 출력, 경합 중", "race", "?");
        outcome = "간격이 0이면 타워가 알아채도 여유가 0블록입니다. v4 원본의 기본값이 이 상태였습니다.";
        tone = "bad";
        return finish(t1b + 1);
      }
      var tt = 0;
      for (var m = 1; m <= STAGES; m++) {
        tt += step;
        move(tt, "R" + m + " 출력", "note", "R" + m);
        e(tt, "R" + m + " 채굴. 일정과 같아 알람이 울리지 않습니다.", "r");
        marks.push({ h: tt, t: "✓", k: "calm" });
      }
      e(tt, "도둑도 일정보다 빨리 소진할 수 없습니다. 체인은 계획한 " + tt + "블록을 다 채웁니다.", "cold");
      move(tt + 1, "콜드 지갑", "cold", "C3");
      e(tt + 1, "콜드 키 차례: 재서명 마감 " + (tt + DELAY - 1) + " 전에 C3로 회수합니다.", "cold");
      outcome = "알람은 울리지 않지만 도둑이 소진을 앞당길 수 없습니다. 콜드 키가 " + tt + "에서 " + (tt + DELAY - 1) + " 사이에 C3로 회수합니다.";
      tone = "warn";
      return finish(tt + 1);
    }

    // owner pushes R1 early, at block 40
    var early = 40;
    if (s > early) {
      e(early, "소유자가 R1을 일찍 방송합니다. BIP-68이 " + s + "블록 전 채굴을 막아 " + s + "까지 기다립니다.", "r");
      for (var q = 1; q <= STAGES; q++) {
        var hq = q * INTERVAL;
        move(hq, "R" + q + " 출력", "note", "R" + q);
        e(hq, "R" + q + " 채굴. 일정대로라 타워는 조용합니다.", "r");
        marks.push({ h: hq, t: "✓", k: "calm" });
      }
      outcome = "간격이 일정과 같으면 일찍 밀어도 오경보가 나지 않습니다. 대신 타워 알람이 울릴 일도 없습니다.";
      return finish(INTERVAL + 10);
    }
    move(early, "R1 출력", "note", "R1");
    e(early, "소유자가 R1을 " + (INTERVAL - early) + "블록 일찍 갱신합니다. 타워는 도둑과 구분하지 못해 알람.", "alarm");
    marks.push({ h: early, t: "!", k: "alarm" });
    move(early + 1, "콜드 지갑", "cold", "C1");
    e(early + 1, "C1 확정. 자금은 안전하지만 콜드로 쓸려 갔고 다시 예치해야 합니다.", "cold");
    marks.push({ h: early + 1, t: "C1", k: "cancel" });
    outcome = "오경보입니다. 돈은 잃지 않지만 볼트가 닫힙니다. 클라이언트가 " + (INTERVAL - 1) + " 전에는 갱신을 방송하지 않아야 하는 이유입니다.";
    tone = "warn";
    return finish(early + 1);
  }

  function hotOpen(p) {
    var out = [];
    p.holds.forEach(function (x) {
      if (x.kind === "note" && x.a + DELAY < x.b) out.push({ a: x.a + DELAY, b: x.b });
    });
    return out;
  }

  function at(p, h) {
    var cur = null;
    p.holds.forEach(function (x) { if (h >= x.a && h < x.b) cur = x; });
    if (!cur && p.holds.length) cur = p.holds[p.holds.length - 1];
    var hot = "";
    if (cur && cur.kind === "note") {
      var open = cur.a + DELAY;
      hot = h >= open ? "열림" : "잠김, " + (open - h) + "블록 남음";
    }
    return { hold: cur, hot: hot };
  }

  return { DELAY: DELAY, STAGES: STAGES, INTERVAL: INTERVAL, END: END,
           plan: plan, hotOpen: hotOpen, at: at, burn: burn };
})();
if (typeof module !== "undefined") module.exports = BXM;
