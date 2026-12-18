# The Signet kit

`signet_e2e.py` is the vault on the public Signet testnet instead of regtest, and
`test_signet_dryrun.py` is the part that fails loudly. `run_signet.sh` starts the
two nodes they need and runs both. This page says what each tier proves, what it
does not, and the four things signet changed about the design.

## Why signet, when regtest already passes

On Bitcoin Core 32.1 `-acceptnonstdtxn` defaults to off on every chain, regtest
included (`DEFAULT_ACCEPT_NON_STD_TXN = false`, `src/kernel/mempool_options.h`;
regtest's default changed in v0.19). With `-acceptnonstdtxn=1` set by hand,
"accepted" means consensus, not policy. Signet runs the policy the node
ships with, uses `tb1p` addresses, and its chain can be read with a plain HTTP
GET. That is enough to catch a class of mistake regtest cannot:

| | regtest with `-acceptnonstdtxn=1` set explicitly | default policy (`-acceptnonstdtxn=0`, any chain) |
|---|---|---|
| deposit with a **0-sat** P2A anchor | relayed, mined | **`dust`** - refused |
| deposit with a **240-sat** P2A anchor | relayed, mined | accepted |
| 100-sat P2TR output | relayed | `dust` |
| the 0-fee refresh R1 alone | refused (`min relay fee not met`) | refused (`non-BIP68-final` at hc+0) |
| `[R1, child]` as 1P1C | accepted | accepted |

Measured on Core 32.1 (checks K0, K0b, K1 in `signet_e2e.py`). The first row is
the design change: **the deposit carries a 240-sat P2A anchor, not a 0-sat one.**
The 0-sat anchor belongs to the refresh stage, where it is only ever seen inside
a 1P1C package and Core's ephemeral-dust rule covers it.

## What the three tiers prove

```
python3 signet_e2e.py                            tier A
python3 signet_e2e.py --node URL                 tier B
python3 signet_e2e.py --node URL --strict-node   tier C
python3 test_signet_dryrun.py [--node URL [--strict-node]]
```

**Tier A - offline (11 checks in `signet_e2e.py`, 17 in `test_signet_dryrun.py`).**
The note as `tb1p`, its script, the deposit/cancel/R1/C1/child sizes (254, 137,
150, 137, 153 vB), five txids, every signature verified against a sighash
recomputed from the serialized bytes rather than from the signer's own verifier,
a flipped bit in a signature failing, one satoshi moved failing, `nSequence`
edited failing, and the five txids being reproducible from the funding outpoint
alone. No network, no node.

**Tier B - a node in signet mode (`bitcoind -signet`, no peers needed).** It reads
all six transactions back with the same txid, vsize, version and weight; it calls
`OP_1 <0x4e73>` an `anchor`; it accepts the `tb1p` address and refuses the
`bc1p` of the same key; it reads `nSequence=72` and the 0-value output. And its
`testmempoolaccept` answers `missing-inputs` without coins, which is worth
exactly this much: Core parses the transaction and `CheckTransaction` passes,
and nothing about policy or scripts is settled. Do not read more into it.

**Tier C - coins and a miner**, on `bitcoind -regtest -acceptnonstdtxn=0`, which
is signet's policy with a chain we can mine. Here the transactions are broadcast,
mined and judged: the deposit is accepted and confirms with the note script and
amount the kit computed; the pre-signed cancel is standard and accepted while the
note is unspent; the package is refused two blocks early as `non-BIP68-final` and
accepted at `hc+spacing-1`; it mines with the note's amount unchanged and the
0-sat output on chain; the deposit-level cancel is then inert; stage 1's cancel
is accepted and mined; and the delayed-hot spend is refused as `non-BIP68-final`.
36/36 for `signet_e2e.py`, 39/39 for the dry run including the artifact check.

## What signet cannot do, measured

**A local signet mines slowly, not never.** `bitcoind -signet -signetchallenge=51`
(`OP_TRUE`, so any block satisfies the challenge) mined nothing with the default
settings on Core 32.1: both `generatetoaddress 1 <addr>` and
`generatetoaddress 101 <addr>` returned `[]` in 0.17 s. The cause is `maxtries`,
not retargeting: signet's `powLimit` (`bits 1e0377ae`) needs about 4.8M hashes
per block on average, and the default `maxtries` is 1,000,000. With
`generatetoaddress 20 <addr> 100000000` Core 32.1 mined 18 blocks in 16.8 s
(`maxtries` is shared by the whole call) and `bits` stayed `1e0377ae`; signet
retargets every 2016 blocks like mainnet (`fPowNoRetargeting = false`, two-week
timespan). There is no `setmocktime`
outside regtest (`setmocktime is for regression testing (-regtest mode) only`),
which is the real reason tier C stays on regtest.

**Signet has no coins without a faucet, and a faucet is a person.** Checked
read-only, no form touched: mempool.space's signet faucet answers (a 3 kB
JavaScript app, so its text carries no instructions to quote), `signetfaucet.com`
did not answer from this container, and `alt.signetfaucet.com` answers and asks
for an address. So the last step - real coins on the public chain - needs one
human press, and then:

```
python3 signet_e2e.py --fund-txid <faucet txid> --fund-vout 0 --wait 900
```

which reads the payment back from the public index, checks the amount against
what the note needs (101,100 sat for a 100,000-sat note with the float, anchor
and fee), and builds the deposit against it.

**The public signet index can only take one transaction at a time.** `POST /tx`
is the broadcast endpoint the kit found; Core's package path is the
`submitpackage` RPC, and there is no package call in the REST surface. A refresh
is a package by construction (a 0-fee parent with an ephemeral-dust anchor), so a
tower on public signet needs an RPC connection, not an HTTP endpoint. The deposit
and the cancels are single transactions and go through fine.

## Public signet evidence, as of 2026-12-18

* chain tip `335747`, recommended feerate `1 sat/vB` from `mempool.space/signet`
  (docs/signet-results*.json; the offline tier is 14/14, 11 kit checks + 3 public reads).
* the note address `tb1p89qavlew8f23d6t392k6pgx6jutqrtsv4vj206jynlj08vu09ucqpj63gk`
  resolves on the public index with 0 funded (no faucet press, so far).
* the deposit and the cancel were POSTed to `/tx` and came back
  `{"code":-25,"message":"bad-txns-inputs-missingorspent"}` - a fully synced
  signet node parsed both and refused them at the input lookup, which is the
  expected answer for transactions built against coins that do not exist.
  Replies are in `docs/signet-broadcast-deposit.json` and
  `docs/signet-broadcast-cancel.json`.
* `bitcoind -signet` in this container: `/Satoshi:32.1.0/`, `chain=signet`,
  `signet_challenge=51`, `minrelaytxfee 0.1 sat/vB`, `mempoolminfee 0.1 sat/vB`.

Note the relay floor: Core 32.1 on signet relays at 0.1 sat/vB, and this kit pays
1 sat/vB anyway, because the point of an anchor child is to be mined, not to be
barely relayable.

## Running it

```
sh run_signet.sh                       # both nodes, all four passes, one transcript
```

```
python3 signet_e2e.py --offline                       # tier A only, no network
python3 signet_e2e.py --node http://btc:btc@127.0.0.1:38332   # + tier B
python3 signet_e2e.py --broadcast                     # POST deposit + cancel to /tx
python3 test_signet_dryrun.py --node URL              # the assertions, not the report
```

Results land in `docs/signet-results.json` (tier A), `docs/signet-results-node.json`,
`docs/signet-results-strict.json`, and `docs/signet-dryrun*-results.json`.

## Where this still is not a testnet run

* No coins have been moved on the **public** signet chain. Every acceptance above
  is from a regtest node running signet's policy, plus a public node's refusal at
  the input lookup. The faucet press is the one step a person has to do.
* `-acceptnonstdtxn=0` on regtest is the same policy code signet runs, not the
  same chain. Signet's block validation (BIP-325) is not exercised by mining, only
  by the node mode that refused the `bc1p` address and read the transactions back.
* A custom signet's genesis differs from the public signet's, so nothing here can
  say "the public signet node accepted it" without the faucet coins.
* Mainnet: no run, no claim. Fees, policy defaults and the dust rules are the
  same code, but mainnet has a mempool that competes.
