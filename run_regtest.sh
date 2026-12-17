#!/bin/sh
# Start a fresh regtest node, run the E2E scripts against it, stop it.
# Everything happens in one process tree because the sandbox reaps daemons
# between shell calls. Each script's transcript lands in docs/.
#
#   ./run_regtest.sh regtest_e2e.py regtest_e2e_extra.py regtest_e2e_refresh.py \
#                    regtest_e2e_y9.py psbt_node_check.py
#
# Run as one batch: the heights the scripts mine are relative, and the two
# threats the scripts measure (BIP-68 against the tip, the coinbase maturity)
# both need a chain that the batch has been building all along.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
BIN="$HERE/core/bitcoin-32.1/bin"
DATA="${DATADIR:-$HERE/core/data}"
CONF="$HERE/core/bitcoin.conf"
rm -rf "$DATA"; mkdir -p "$DATA"
"$BIN/bitcoind" -datadir="$DATA" -conf="$CONF" -daemon
for i in $(seq 1 60); do
  if "$BIN/bitcoin-cli" -datadir="$DATA" -conf="$CONF" -regtest getblockcount >/dev/null 2>&1; then break; fi
  sleep 0.5
done
set +e
cd "$HERE"
for script in "$@"; do
  name=$(basename "$script" .py)
  case "$name" in
    regtest_e2e)         out=regtest ;;
    regtest_e2e_extra)   out=regtest-extra ;;
    regtest_e2e_refresh) out=regtest-refresh ;;
    regtest_e2e_y9)      out=regtest-y9 ;;
    psbt_node_check)     out=psbt-node ;;
    regtest_e2e_hardening) out=regtest-hardening ;;
    regtest_e2e_zeroburn) out=regtest-zeroburn ;;
    *)                   out="$name" ;;
  esac
  echo "################ $script"
  python3 "$script" 2>&1 | tee "docs/$out-transcript.txt"
  echo "################ exit=$? $script"
done
set -e
"$BIN/bitcoin-cli" -datadir="$DATA" -conf="$CONF" -regtest stop || true
