#!/bin/sh
# Start a signet-mode node and a signet-policy regtest node, run the Signet kit
# against both, stop them. One process tree: the sandbox reaps daemons between
# shell calls, so a node must not outlive this script.
#
#   sh run_signet.sh              # everything below, in order
#
# The two nodes are there for two different reasons.
#   core/data-signet  bitcoind -signet -signetchallenge=51, no peers. Signet
#                     mode, signet addresses, signet policy - but no coins and no
#                     practical mining (default maxtries 1M is below the ~4.8M
#                     hashes a signet block needs; a call must raise maxtries).
#                     It can read and judge, not fund.
#   core/data-strict  bitcoind -regtest -acceptnonstdtxn=0, which is the policy
#                     signet runs. It can mine, so this is where the flow is
#                     actually sent, mined and cancelled.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
BIN="$HERE/core/bitcoin-32.1/bin"
SIGNET_DATA="$HERE/core/data-signet"
STRICT_DATA="$HERE/core/data-strict"
SIGNET_PORT=18556
STRICT_PORT=18543
U=btc
P=btc

rm -rf "$SIGNET_DATA" "$STRICT_DATA"
mkdir -p "$SIGNET_DATA" "$STRICT_DATA"

"$BIN/bitcoind" -signet -signetchallenge=51 -datadir="$SIGNET_DATA" \
  -rpcuser=$U -rpcpassword=$P -rpcport=$SIGNET_PORT -port=18557 \
  -connect=0 -listen=0 -txindex=1 -daemon
"$BIN/bitcoind" -regtest -acceptnonstdtxn=0 -datadir="$STRICT_DATA" \
  -rpcuser=$U -rpcpassword=$P -rpcport=$STRICT_PORT -port=18544 \
  -connect=0 -listen=0 -txindex=1 -fallbackfee=0.0002 -daemon

for i in $(seq 1 60); do
  if "$BIN/bitcoin-cli" -signet -rpcuser=$U -rpcpassword=$P -rpcport=$SIGNET_PORT getblockcount >/dev/null 2>&1; then
    if "$BIN/bitcoin-cli" -regtest -rpcuser=$U -rpcpassword=$P -rpcport=$STRICT_PORT getblockcount >/dev/null 2>&1; then
      break
    fi
  fi
  sleep 0.5
done

set +e
cd "$HERE"
SIGNET_URL="http://$U:$P@127.0.0.1:$SIGNET_PORT"
STRICT_URL="http://$U:$P@127.0.0.1:$STRICT_PORT"

echo "################ signet mode: build, verify, public reads, node reads"
python3 signet_e2e.py --node "$SIGNET_URL" --json docs/signet-results-node.json
echo "################ signet policy, with coins and a miner"
python3 signet_e2e.py --node "$STRICT_URL" --strict-node --json docs/signet-results-strict.json
echo "################ dry run, every tier"
python3 test_signet_dryrun.py --node "$SIGNET_URL" --json docs/signet-dryrun-results.json
echo "################ dry run, with the mined tier"
python3 test_signet_dryrun.py --node "$STRICT_URL" --strict-node --json docs/signet-dryrun-strict-results.json
set -e

"$BIN/bitcoin-cli" -signet -rpcuser=$U -rpcpassword=$P -rpcport=$SIGNET_PORT stop || true
"$BIN/bitcoin-cli" -regtest -rpcuser=$U -rpcpassword=$P -rpcport=$STRICT_PORT stop || true
