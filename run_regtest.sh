#!/bin/sh
# Start a fresh regtest node, run the E2E scripts against it, stop it.
# Everything happens in one process tree because the sandbox reaps daemons
# between shell calls. Each script's transcript lands in docs/.
#
#   ./run_regtest.sh regtest_e2e.py regtest_e2e_extra.py regtest_e2e_refresh.py \
#                    regtest_e2e_y9.py psbt_node_check.py
#
# By default every script gets its own fresh node (FRESH=1). A long batch on
# one node fails: regtest halves the subsidy every 150 blocks, so after the
# first scripts have mined their heights the later ones build coinbase spends
# with negative outputs (bad-txns-vout-negative). FRESH=0 restores the old
# single-node batch. The exit status is the number of scripts that failed.
set -e
if [ "$#" -eq 0 ]; then
  echo "usage: sh run_regtest.sh <script.py> [script.py ...]" >&2
  exit 2
fi
HERE=$(cd "$(dirname "$0")" && pwd)
BIN="$HERE/core/bitcoin-32.1/bin"
[ -x "$BIN/bitcoind" ] || { echo "bitcoind not found at $BIN/bitcoind" >&2; exit 1; }
DATA="${DATADIR:-$HERE/core/data}"
CONF="$HERE/core/bitcoin.conf"
FRESH="${FRESH:-1}"
[ -f "$CONF" ] || cp "$HERE/core/bitcoin.conf.example" "$CONF"
start_node() {
  rm -rf "$DATA"; mkdir -p "$DATA"
  "$BIN/bitcoind" -datadir="$DATA" -conf="$CONF" -daemon
  for i in $(seq 1 60); do
    if "$BIN/bitcoin-cli" -datadir="$DATA" -conf="$CONF" -regtest getblockcount >/dev/null 2>&1; then return 0; fi
    sleep 0.5
  done
  echo "bitcoind did not start" >&2; return 1
}
stop_node() {
  "$BIN/bitcoin-cli" -datadir="$DATA" -conf="$CONF" -regtest stop >/dev/null 2>&1 || true
  for i in $(seq 1 60); do
    "$BIN/bitcoin-cli" -datadir="$DATA" -conf="$CONF" -regtest getblockcount >/dev/null 2>&1 || return 0
    sleep 0.5
  done
}
start_node
set +e
cd "$HERE"
failed=0
first=1
for script in "$@"; do
  if [ "$FRESH" = 1 ] && [ "$first" = 0 ]; then stop_node; start_node || exit 1; fi
  first=0
  name=$(basename "$script" .py)
  case "$name" in
    regtest_e2e)         out=regtest ;;
    regtest_e2e_extra)   out=regtest-extra ;;
    regtest_e2e_refresh) out=regtest-refresh ;;
    regtest_e2e_y9)      out=regtest-y9 ;;
    psbt_node_check)     out=psbt-node ;;
    regtest_e2e_hardening) out=regtest-hardening ;;
    regtest_e2e_zeroburn) out=regtest-zeroburn ;;
    regtest_e2e_ladder) out=regtest-ladder ;;
    exp_v62_fixcheck)    out=exp_v62_fixcheck ;;
    *)                   out="$name" ;;
  esac
  echo "################ $script"
  # no pipe into tee: a pipeline's status is tee's, which hid every failure
  python3 "$script" > "docs/$out-transcript.txt" 2>&1
  rc=$?
  cat "docs/$out-transcript.txt"
  echo "################ exit=$rc $script"
  [ "$rc" = 0 ] || failed=$((failed + 1))
done
stop_node
exit "$failed"
