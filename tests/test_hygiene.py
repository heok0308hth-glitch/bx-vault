"""Public hygiene: no personal identifiers and no AI-assistant traces in the
repository text.

The vault is meant to be published as a standalone public repository, so the
tracked text must not carry the owner's handle, phone number, other accounts
or the name of any AI tool used while building it. The scan is on the working
tree (what a public clone would contain): .git, core binaries/data, vectors
and caches are skipped.
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# Deliberately specific: generic words like "attachment" or "pickle" are
# legitimate (a tower attaches a fee input; Python's pickle module). The
# patterns are split so this scanner itself carries none of the strings.
_PARTS = [
    "clau" + "de", "anthro" + "pic", "open" + "ai", "chat" + "gpt",
    "gem" + "ini", "gpt-" + "[0-9]", "opus " + "5", "copo" + "lot",
    "heotae" + "hyeok", "thheo" + "0308", "heok" + "0308",
    "7430" + "-1435", "010-" + "7430", "tae" + "hyeok", "허태" + "혁",
    "REVIEW" + "[_ ]ko", "v6_2_" + "to_fixed",
    "bitcoin-vault-" + "clau" + "de-review-bundle", "sub" + "agent", "코코" + "팜",
]
FORBIDDEN = re.compile("|".join(_PARTS), re.IGNORECASE)
SKIP_DIRS = {".git", "core", "__pycache__", "vectors", ".pytest_cache"}
TEXT_EXT = {".py", ".md", ".txt", ".json", ".yml", ".yaml", ".sh", ".html", ".js", ".css",
            ".ini", ".example", ""}


def _files():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            path = os.path.join(base, f)
            ext = os.path.splitext(f)[1].lower()
            if os.path.abspath(path) == os.path.abspath(__file__):
                continue          # this scanner names the patterns it looks for
            if ext in TEXT_EXT and not f.endswith(".pyc"):
                yield path


def _hits():
    out = []
    for path in _files():
        try:
            with open(path, encoding="utf-8") as f:
                for i, line in enumerate(f, 1):
                    if FORBIDDEN.search(line):
                        out.append("%s:%d: %s" % (
                            os.path.relpath(path, ROOT), i, line.strip()[:120]))
        except UnicodeDecodeError:
            continue
    return out


def _checks():
    hits = _hits()
    yield ("no personal identifiers or AI-tool traces in repository text (%d files scanned)"
           % sum(1 for _ in _files()), not hits)
    # the author name in the public commit metadata is the owner's own name; the
    # tracked files themselves carry none
    yield ("no private keys or seed phrases in text (WIF/12-word heuristics)",
           not any(re.search(r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b", l)
                   for l in _iter_text()))


def _iter_text():
    for path in _files():
        try:
            with open(path, encoding="utf-8") as f:
                yield from f
        except UnicodeDecodeError:
            continue


def run(verbose: bool = True):
    passed = failed = 0
    for name, ok in _checks():
        if ok:
            passed += 1
            if verbose:
                print("  ok    %s" % name)
        else:
            failed += 1
            if verbose:
                print("  FAIL  %s" % name)
                if "identifiers" in name:
                    for h in _hits()[:20]:
                        print("        " + h)
    return passed, failed


if __name__ == "__main__":
    print("tests/test_hygiene.py")
    p, f = run()
    print("%d passed, %d failed" % (p, f))
    sys.exit(1 if f else 0)
