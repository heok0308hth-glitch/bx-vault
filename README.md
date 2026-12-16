# BX-Vault

A vault construction for Bitcoin that can be deployed with today's consensus
rules, and an 80-byte payment blob that lets a feature phone spend on-chain.

**Status: research prototype.** No audit, no release, testnet and regtest only.
Do not put real money behind this yet. What is here is the part that can be
measured: script shapes, transaction sizes, signatures against official test
vectors, and a real node's answer to each transaction.

## The problem, split properly

"Vault" usually means: a withdrawal is delayed, and during the delay the owner
can move the coins somewhere safe if a key was stolen. Two things break that
description in practice, and they are different problems:

1. **Someone else pins the recovery.** A third party attaches low-fee children
   to the unvault transaction, fills the descendant limit, and the recovery
   transaction can no longer enter the mempool. No fee the defender can pay
   helps, because the limit is policy, not price.
2. **The thief outbids the recovery.** Once the key is stolen, the thief and the
   defender both want the same UTXO. The miner orders by feerate, and the thief
   risks nothing, so he can spend up to the whole value.

BIP-431 (TRUC, `nVersion=3`) addresses (1) and does nothing about (2). Any
write-up that lets TRUC stand in for the second problem is wrong, so this
repository keeps the two apart everywhere, including in the test names.

The third problem is operational: getting a pre-signed cancel to every
watchtower is a distribution step, and if it is not atomic the vault is not
protected. Revault stopped partly on this point — the authors did not believe
the "all towers received all signatures" check could be made safe at the
amounts involved
([discussion](https://delvingbitcoin.org/t/the-unsuitability-of-presigned-transactions-for-vaults/113)).

## What is built here

A note is one P2TR output:

```
internal key = NUMS (50929b74...3ac0)   nobody knows its discrete log
leaf[0] hot  : <144> OP_CSV OP_DROP <HOT> OP_CHECKSIG    spendable after 144 blocks
leaf[1] cold : <COLD> OP_CHECKSIG                       spendable immediately
```

Three decisions follow from the measurements below.

**The delay sits on the hot leaf only.** In a Revault-shaped design, where the
delay guards the unvault output, the defender's cancel is a script-path spend
(137 vB) and the thief's spend is a key-path spend (110.5 vB). At equal total
fee the thief's transaction has the higher feerate, so the defender needs
`f* = 1.24` times the note value to win — impossible. Moving the delay to the
hot leaf makes the thief pay for his own branch: 138 vB against the cancel's
137 vB, so `f* = 0.993`, and a defender who is willing to burn 99.3% of the
note wins at equal total fee. Five bytes of script, opposite conclusion — and
still not a defence, because the thief picks his own shape after the cancel is
signed (S8 below).

**The internal key is NUMS.** With a real internal key the thief spends through
the key path and gets the 110.5 vB advantage back. Burning the key path forces
every spend, his included, through a script leaf.

**The cold path is not a child of the hot path.** There is no unvault step: the
cancel spends the note directly, so the atomicity problem above does not arise.
One signature, one transaction, one input. And because that signature is
`SIGHASH_ANYONECANPAY|ALL`, a tower can attach its own UTXO to raise the fee
without invalidating it, which means the cancel can be distributed at zero fee.

The float is separate: a voucher output spendable by the hot key alone, capped
at 1% of the note. A stolen hot key loses the float and nothing else, and
because no tapscript compares amounts, the cap is enforced by the wallet at
deposit and spend time, not by consensus.

## Measured, not assumed

Every size below is taken from a serialized transaction, and every signature is
verified.

| transaction | vB |
|---|---|
| deposit, v3, 1 in / 4 out (note + 2 vouchers + P2A) | 210 |
| pre-signed cancel, cold leaf, 1 in / 1 out | 137 |
| cancel with a tower fee input attached | 195 |
| voucher spend, hot key, no delay | 129 |
| sweep / refresh, cold to a new note | 137 |
| delayed-hot spend, sequence 144 | 138 |

`test_vectors.py` checks the implementation against the official vectors rather
than against itself: BIP-340 19/19 (including 8 byte-exact signature
reproductions), BIP-341 scriptPubKey 7/7, key-path sigMsg and sighash 7/7,
witness bytes 7/7, plus tree and control-block consistency. 66/66.

`regtest_e2e.py` puts the transactions into a real node (Core 32.1, regtest) and
reports what it says: the cancel is accepted and confirms (137 vB), the
delayed-hot spend is refused as `non-BIP68-final` until maturity, a zero-fee v3
parent alone is refused for the minimum relay fee, the same parent plus child is
accepted as a 1P1C package, and a second child is refused as
`insufficient fee (including sibling eviction)`. 10/10. The transcript of that
run is in `docs/regtest-transcript.txt`.

One thing only a node could catch: the BIP-342 epoch byte. Writing `0x01` when
`ext_flag=1` still verifies against a signer built from this same code, and a
node rejects it with `Invalid Schnorr signature`. The epoch is `0x00` for
key-path and tapscript spends alike. Passing vectors is not the same as being
correct.

## Where this does not work

* **The thief's fee race is not solved.** `f* = 0.993` is a ratio of two shapes,
  not a defence: the cancel wins at equal total fee by 1 vB, so a thief willing
  to spend the note can always match it, and the defender's winning bid costs
  99.3% of the note. The thief also chooses his shape after the cancel is
  signed. Scenario S8 measures the same race with the thief paying to a 22-byte
  v0 output instead of a P2TR one (126 vB, `f* = 1.087`), and with two and five
  notes batched into one transaction (105.0 and 92.6 vB per note, `f* = 1.305`
  and `1.479`). Above 1 no bid wins at all. The only real defence is moving the
  coins before maturity, and that depends on the client being online. Refresh
  interval must be shorter than the delay, or the note is simply a hot wallet.
* **Refreshing costs money.** One refresh per note is 137 vB. At a daily delay
  with a 12-hour refresh that is 730 refreshes a year, roughly 100,010 vB, about
  $44 a year at 1 sat/vB and a BTC price of $44k. Batching does not help: each
  note needs its own input
  and output. The sane default is the float-only mode, which costs nothing to
  refresh.
* **Mempool congestion is out of scope.** A miner or a large wallet can price
  the defender out of blocks for a while. Only a downtime model applies.
* **The float cap is a wallet invariant, not a consensus rule.** A buggy wallet
  can issue more.
* **Not implemented:** MuSig2 (the cold side is a single key here), PSBT, fee
  estimation, miniscript, descriptor support, any wallet UI, and a mainnet run.
  `cold2` exists in the keyring and is not used.
* **The policy simulator is a model.** It reproduces Core's constants (25
  ancestors and descendants, 101 kvB descendant size, TRUC 2/1000 vB, sibling
  eviction) and its three load-bearing assumptions were checked against a real
  node, but it is not Core.

## bx1: 80 bytes for a feature phone

`smscodec.py` is a second, independent use of the same idea, aimed at people who
have GSM coverage and no data connection. A completed taproot key-path spend is
described in 16 bytes and carries its own 64-byte signature:

```
version        2      blob version, currently 1
height_delta  20      confirmation height - EPOCH_BASE_HEIGHT
pos_in_block  22      index of the funding transaction in its block
vout          12      index of the funding output
recipient     32      recipient id in the relay directory
amount_sat    40      exact amount the recipient receives
--------------
total        128 bits = 16 bytes
```

80 bytes, `bx1:` plus base64url, is 111 characters: one GSM short message, and
every character is in the GSM 03.38 basic set so it bills as a single page.

The signature is the BIP-341 sighash of the transaction the relay will build, so
the blob is self-verifying: the key that must have signed it is the one in the
funding output's scriptPubKey. A relay can expand the blob, broadcast it, or
refuse. It cannot change the destination, the amount, or the fee, because all
three are inside the hash. The destination is a recipient id resolved from the
relay's directory, which keeps the recipient out of the message but not the
sender.

Two fields are deliberately absent. There is **no fee field**, because the fee
is whatever the funding output holds above `amount_sat`; a second copy of the
same number could only disagree with the transaction. There is **no counter**,
because a feature phone cannot be trusted to keep one. A replay is detected by
the signature, which is unique per payment; if the same signature arrives twice
the transaction is a double spend and the network rejects it anyway.

Consequences, stated plainly:

* The relay learns which outpoint you spend. That is the privacy cost.
* `pos_in_block` and `vout` are why two payments in the same block are
  distinguishable at all; a scheme that stops at "height and amount" collides.
* Every bit of the payload is either covered by the signature or rejected
  outright, so a single flipped bit in any of the 80 bytes fails.
* Records: 4.29 billion recipient ids, 4096 outputs per transaction, 10,995 BTC
  per payment, about 20 years of blocks from the epoch base.

This is a transport for someone else's self-custody, not a wallet. Whether a
relay exists, and who runs it, is a separate question. The alternative in the
field is custodial: a USSD service that holds the keys, and that stops working
when its server breaks. In August 2026 one such service suspended receiving
after a server-side CVE. A signed payload has no such server to compromise —
only a relay that can say no.

## Running it

Standard library only. Python 3.10 or newer.

```bash
python3 test_vectors.py        # 66/66 against the BIP vectors
python3 vault_proto.py         # S1-S8: sizes, float cap, pinning, refresh cost,
                               #        shape sensitivity of the fee race
python3 smscodec.py            # sign a payment, print the SMS, verify it back
python3 tests/run_tests.py     # everything, including both test modules
```

`vault_proto.py` runs offline. `BX_NETWORK=1 python3 vault_proto.py` additionally
queries mempool.space for fees, mempool depth and the chain tip, and submits a
cancel to a signet node to confirm it parses (a missing-input error is the pass
condition there).

`regtest_e2e.py` needs a node:

```bash
mkdir -p core && cd core
curl -sSLO https://bitcoincore.org/bin/bitcoin-core-32.1/bitcoin-32.1-x86_64-linux-gnu.tar.gz
tar xzf bitcoin-32.1-x86_64-linux-gnu.tar.gz
mkdir -p data
./bitcoin-32.1/bin/bitcoind -regtest -datadir=$PWD/data \
  -rpcuser=btc -rpcpassword=btc -fallbackfee=0.0002 -txindex=1 -daemon
cd .. && python3 regtest_e2e.py      # 10/10
```

## Files

```
btclib_min.py     secp256k1, BIP-340, BIP-341, BIP-342, BIP-350, transactions
test_vectors.py   harness for the official vectors
vault_proto.py    the note, the float, the scenarios, the policy model
smscodec.py       the 16-byte payload and the 80-byte blob
regtest_e2e.py    real node on regtest
tests/            codec and vault tests, plus a runner
vectors/          BIP-340 and BIP-341 official test data
docs/             the regtest transcript
```

## References

* [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki),
  [BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki),
  [BIP-342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki),
  [BIP-350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)
* [BIP-431, Topology Restrictions for Pinning](https://github.com/bitcoin/bips/blob/master/bip-0431.mediawiki)
* [BIP-433, Pay to Anchor](https://github.com/bitcoin/bips/pull/1982)
* [Bitcoin Optech: package relay](https://bitcoinops.org/en/topics/package-relay/),
  [vaults](https://bitcoinops.org/en/topics/vaults/)
* [The unsuitability of pre-signed transactions for vaults](https://delvingbitcoin.org/t/the-unsuitability-of-presigned-transactions-for-vaults/113)
* Bitcoin Core 28.0 release notes (TRUC standard, limited 1P1C)

## License

MIT. See LICENSE.
