# BX-Vault

A vault construction for Bitcoin that can be deployed with today's consensus
rules, an 80-byte payment blob that lets a feature phone spend on-chain, and a
single HTML file that runs all of it in a browser with no server.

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

The delay is a profile parameter (`VaultNote(delay=144 | 1008 | 2016)`, see
Hardening below), and the hot leaf has an optional k-of-k form,
`<delay> OP_CSV OP_DROP <K1> OP_CHECKSIGVERIFY ... <KK> OP_CHECKSIG`
(`VaultNote(hot_keys=[...])`; 2-of-2 is the two-key case), which makes the
thief pay for every hot key.

Three decisions follow from the measurements below.

**The delay sits on the hot leaf only.** If the thief had a key path, his
spend would be 111 vB against the cancel's 137 vB and no bid could win
(`f* = 1.23`). With the delay on the hot leaf and a NUMS internal key, the thief
pays for his own branch: 138 vB against 137 vB, so `f* = 0.993`, and a defender
willing to burn 99.3% of the note wins at equal total fee. That is still not a
defence, because the thief picks his own shape after the cancel is signed (S8
below); the optional 2-of-2 hot leaf raises the thief's spend to 163 vB and
lowers `f*` to 0.840, and 3-of-3 plus the key-path cold cancel reaches 0.590
(Hardening 2 and Round 4 below) - lower, but never out of the auction. An
earlier version called the 1.24 case "Revault-shaped"; it is not,
because Revault's manager spend is a P2WSH script with a CSV.

> **Correction (2026-12-18).** `f*` compares the vsize of the cancel with the
> vsize of the theft, which is only the price of winning if the defender can
> sign a fresh cancel at any fee when the theft appears, i.e. the cold key is
> online. The cancels this repository ships are pre-signed with the fee fixed at
> signing (the default ladder at 1/5/20/100 sat/vB tops out at 13,814 sat; a
> 500 sat/vB bracket is 69,014 sat - see the ladder table in Round 5). Raising
> the bid later needs outside money. Measured on Bitcoin Core 32.1 after the
> note matures, against a 138-vB theft at 20 sat/vB (2,760 sat): the 238-vB
> tower shape needs 4,754 sat (`f*` = 1.722) and the 303-vB self-rescue package
> needs 6,051 sat (`f*` = 2.192). Core replaces by feerate diagram in weight
> units (the theft is 551 WU, the tower cancel 949 WU, the package 1,208 WU)
> **and** demands the old fee plus incrementalrelayfee (0.1 sat/vB on Core 32.1,
> not 1 sat/vB) times the new vsize:
> `min = max(ceil(old_fee * new_WU / old_WU), old_fee + ceil(0.1 * new_vsize))`.
> Against that 20 sat/vB thief the 137-vB 0x81 rung needs 2,774 sat
> (`f*` = 1.005) and replaces it, while the tower shape needs 4,754 sat (4,753
> is refused; `regtest_e2e_ladder.py` L8a/L8b). With the shipped shapes the
> defender pays more than the thief, not 59-99% of the note.

**The delay counts from confirmation.** Once a note is older than the delay,
the hot leaf can be spent at once, with no warning. The delay protects a note
only while it is younger than the delay; after that, safety depends on sweeping
or refreshing in time. Both go through the cold leaf, so in the plain shape they
need the cold key - which is why the refresh chain below exists.

**The internal key is NUMS.** With a real internal key the thief spends through
the key path and gets the 111 vB advantage back. Burning the key path forces
every spend, his included, through a script leaf.

**The cold path is not a child of the hot path.** There is no unvault step: the
cancel spends the note directly, so the atomicity problem above does not arise.
One signature, one transaction, one input. And because that signature is
`SIGHASH_ANYONECANPAY|ALL`, a tower can attach its own UTXO to raise the fee
without invalidating it, which means the cancel can be distributed at zero fee.
Revault's cancel and emergency transactions used the same flag. The cancel's
nSequence is `0xFFFFFFFD` (BIP-68 off because the cold leaf has no CSV). Core
28 made full RBF the default, so on Core 32.1 the sequence is not what makes
the cancel replaceable: a `0xFFFFFFFF` transaction is replaced just the same
(measured: a v2 spend and a v3 cancel with final sequences were both replaced).
A second tower can replace a low-fee cancel with a higher-fee one and the same
cold signature (Hardening 2).

The float is separate: a voucher output spendable by the hot key alone, capped
at 1% of the note. A stolen hot key loses the float and nothing else while
every note is younger than the delay, and
because no tapscript compares amounts, the cap is enforced by the wallet at
deposit and spend time, not by consensus.

## Refreshing without the cold key

A refresh spends the cold leaf, so in the shape above the cold key has to sign
every refresh interval: one-day delay and a twelve-hour refresh puts the "cold"
key online twice a day. `refresh_chain.py` takes that away, and it costs
nothing but a P2A anchor.

A refresh sends the note back to its own scriptPubKey, so a chain of refreshes
is a chain of transactions whose txids are fixed the moment the deposit output
exists - a txid is the hash of the transaction, and every field of `R2` is
known before `R1` is broadcast:

```
R1: note(V0) -> note(V1) + P2A(0)     v3, fee 0, cold leaf, sequence = spacing
R2: R1       -> note(V2) + P2A(0)
R3: R2       -> note(V3) + P2A(0)
```

The cold key signs the whole chain at deposit, plus one cancel per stage
(`C1..C3`, `ANYONECANPAY|ALL` as before). It is not offline for good: it signs the
next chain before this one runs out, and it cancels. Each
stage carries a P2A anchor; to refresh, the phone spends that anchor plus one of
its own UTXOs in a v3 child, pays the fee there, and submits `[Ri, child]` as a
1P1C package.

**The anchor is 0 sat, not 240.** A 240-sat anchor is not burned - the child
takes it back - but it does move 240 sats per refresh out of the cold note and
into the hot wallet: 175,200 sat a year at a 12-hour refresh, 17.5% of a
1,000,000-sat note. Core 29+ allows a 0-value P2A output as *ephemeral dust* when
the transaction pays no fee and a child in the same package spends it, which is
exactly the shape of a refresh. Measured on Core 32.1 (`regtest_e2e_y9.py`,
Y9a): the 0-fee parent alone is refused for the minimum relay fee, the
`[parent, child]` package returns `success`, it mines, and the note reads
1,000,000 sat before and after. The note's amount is now fixed for the life of
the chain.

| | vB | fee |
|---|---|---|
| refresh `Ri`, v3, 0 fee, note + P2A(0) | 150 | 0 |
| anchor child, v3, P2A + phone UTXO | 153 | 303 sat at 1 sat/vB |
| the 1P1C package | 303 | 1.00 sat/vB |
| batched child: anchor input added to a v3 payment | +41 | payment 196 vB vs 155 vB alone |
| refresh share with the batched child | 191 | 150 + 41 |

Measured on Core 32.1 regtest (`regtest_e2e_refresh.py` 13/13,
`regtest_e2e_y9.py` 8/8, `regtest_e2e_hardening.py` H3a): the chain is signed
against a deposit txid that is not yet in any mempool; `submitpackage` returns
`success` with no cold signature; `R1` and then `R2` mine under exactly the
txids the cold key signed; the note is still the same scriptPubKey and the same
value; and every stage's cancel is accepted without a new signature. Folding
the anchor input into a payment the phone was making anyway (batched child,
H3a) was also accepted as a 1P1C package and mined, for 191 vB of refresh
share instead of 303.

Four constraints the node states rather than implies.

While `Ri` is unconfirmed it already has its anchor child, so `Ri+1` cannot be
pushed in the same window (`TRUC-violation ... would exceed descendant count
limit`): one refresh per block, which is nothing against a 144-block interval.

A refresh is final when a block contains it, not when it is broadcast, so the
last safe block is `hc+143` and the phone should leave blocks to spare rather
than aim at it. `refresh_deadline(hc, margin)` returns the tip to push at
(`margin=42` is the review's `hc+100`), and every block that does not take the
package is answered by a higher-fee child. Measured (Y9b): pushed at `hc+100`,
bumped 1 -> 21 sat/vB once per block for five blocks that did not include it,
confirmed on the sixth. The child is v3, so a second child of the same anchor
paying more replaces it with no BIP-125 signalling from either.

**The number of stages is an attack surface.** Whoever holds the hot key *and*
the signed chain - a thief with the phone, or a tower the chain was given to -
can broadcast one stage per block, exhaust the chain in n blocks and wait out
the delay once: three stages open the hot leaf in 146 blocks. The fix needs no
script change and must not have one: the note is one scriptPubKey for every
stage, so an `older()` in it would delay the cancel too, which is the fatal C1
problem. It needs no OP_CSV in the cold leaf either, because BIP-68 relative
lock-time is a consensus rule on the *input's* `nSequence` for every version-2+
transaction whether or not the script asks. Each stage is built with
`nSequence = spacing`, and because `Ri` spends `Ri-1`'s output the chain cannot
be burned faster than one stage per `spacing` blocks. Measured (Y9d): the next
stage's package is refused as `non-BIP68-final` at R1+1 and R1+34 and accepted
at tip R1+35, i.e. minable in R1+36 - the exact BIP-68 boundary, with no CSV in
the script - and it is consensus, not mempool policy: a hand-built block
(`generateblock` with the raw transaction, which skips policy) containing the
stage too early is rejected as `bad-txns-nonfinal`, and the same raw transaction
mines one block after the boundary. A side effect worth knowing: because
consensus has no dust rule and no fee floor, a miner can include the 0-fee
0-sat-anchor refresh in a block without the package at all - the ephemeral-dust
rule is about relay. With `spacing` equal to the refresh interval the arithmetic closes:
a 730-stage chain at 72 blocks a stage covers 52,560 blocks, and a pure burn
takes 729 x 72 + 144 = 52,632 blocks, so the chain cannot be run out before the
horizon it was built for (Y9e). Without the spacing the same burn is 873 blocks,
six days. `recommended_min_spacing(refresh_blocks)` returns that setting;
`D_MIN_REFRESH` is the milder 36-block default of `build_chain` (bundle v4 shipped
`min_spacing=0` as the default, so the PSBT export had no spacing; fixed3 sets 36
and refuses a spacing of `delay` or more). The honest client pays for the
same rule: a stage cannot be mined until the previous one is `spacing` deep, so
`refresh_deadline` reports both the deadline and the earliest tip that will even
relay, and reports `feasible: False` for a spacing that leaves no window.

**Which leaves the tower, and its veto.** With a spacing, the chain still has
to be watched. The tower knows when the next stage is expected (previous
confirmation + interval); a stage earlier than that has one explanation, and
`fast_refresh_alarm()` / `tower_response()` are the rule: when stage k is mined
early, broadcast `C_k` (it spends `R_k:0`) and land it before `R_k` is `spacing`
deep, which gives `spacing - 1` clean blocks. `C_{k-1}` is the wrong cancel: it
spends the same outpoint as `R_k` and is invalid once `R_k` is mined. The rule
cannot tell an owner who refreshes early from a thief, so the client must not
push before `prev + interval - 1`; with `spacing = interval` the alarm never fires.
The price is stated rather than hidden (N4): a party holding the signed chain
can keep it alive to deny the owner a normal spend. Phone-only means no veto
but the chain dies with the phone; tower-held means availability and the veto.

`chain_horizon(stages, refresh_blocks)` is the other half of the operating
policy: at a 12-hour refresh, 730 stages cover a year and the cold key's one
recurring duty is to sign a new chain within 144 blocks of the last stage
confirming. Nothing else needs the cold key.

## Measured, not assumed

Every size below is taken from a serialized transaction, and every signature is
verified.

| transaction | vB |
|---|---|
| deposit, v3, 1 in / 4 out (note + 2 vouchers + P2A) | 210 |
| pre-signed refresh, v3, 0 fee, note + P2A anchor | 150 |
| anchor child for the refresh, v3, P2A + phone UTXO | 153 |
| pre-signed cancel, cold leaf, 1 in / 1 out (nSequence 0xFFFFFFFD) | 137 |
| cancel with a tower fee input attached | 195 |
| voucher spend, hot key, no delay | 129 |
| sweep / refresh, cold to a new note | 137 |
| delayed-hot spend, 1-of-1 hot leaf, sequence 144 | 138 |
| delayed-hot spend, 2-of-2 hot leaf, sequence 144 | 163 |
| batched refresh child: anchor input added to a v3 payment | +41 (payment 196) |

`test_vectors.py` checks the implementation against the official vectors rather
than against itself: BIP-340 19/19 (including 8 byte-exact signature
reproductions), BIP-341 scriptPubKey 7/7, key-path sigMsg and sighash 7/7,
witness bytes 7/7, plus tree and control-block consistency, 66/66 in all.
`tests/run_tests.py` runs them together with the codec, vault, refresh, psbt,
CI-contract and hygiene suites and the conformance set: 130/130 (codec 28,
vault 26, refresh 31, psbt 30, ci contract 13, hygiene 2), with the 66 vectors
and the 7 conformance cases also passing. `tests/test_ci_contract.py` pins the
workflow contract (every regtest script exits non-zero on a failed check, the
workflows run the demo and the ladder, run_regtest.sh keeps its exit status);
`tests/test_hygiene.py` scans the repository text for personal identifiers and
AI-tool traces (0 hits).

`tests/test_conformance.py` checks the five taproot rules a verifier written
from the same code as the signer gets wrong: a 65-byte key-path signature with
hash_type `0x00`, an undefined tapscript hash_type, a 65-byte tapscript
signature with `0x00`, an invalid non-empty signature laundered through `DROP`,
and a valid five-byte CSV operand. 7/7 now, 3/7 before these cases were written
against the BIP text; every one of them passed the official vectors either way.

`regtest_e2e.py` puts the transactions into a real node (Core 32.1, regtest) and
reports what it says: the deposit itself is broadcast, accepted and mined, the
cancel is accepted and confirms (137 vB), the
delayed-hot spend is refused as `non-BIP68-final` until maturity, a zero-fee v3
parent alone is refused for the minimum relay fee, the same parent plus child is
accepted as a 1P1C package, a second child is refused as
`insufficient fee (including sibling eviction)`, and the higher sibling really
does evict the first one on broadcast. 15/15, including the two deposit checks
below.

`regtest_e2e_extra.py` and `regtest_e2e_refresh.py` add the checks the first
round was missing: the CSV boundary, the real post-maturity race, the thief's
pinning child, and the pre-signed refresh chain. `regtest_e2e_y9.py` adds the
three the second review was missing: a 0-sat ephemeral-dust anchor that really
confirms (8/8 in `docs/regtest-y9-transcript.txt`, with the bump ladder and the BIP-68 stage spacing). `regtest_e2e_hardening.py` adds the three hardening
paths on the node: the 2-of-2 hot leaf, the 7-day / 14-day profiles, the
batched refresh child, and multi-tower BIP-125 escalation (13/13 in
`docs/regtest-hardening-transcript.txt`). `regtest_e2e_ladder.py` adds 22 checks
for the pre-maturity move and the geometric 0x81 ladder: at tip `hc+142` a thief
at every bracket is refused `non-BIP68-final`, six brackets are raced both ways
against the same-rate thief, the +14-sat minimum bump and the 330-sat dust
boundaries are measured, and the 20 sat/vB tower threshold is 4,754 sat
(22/22 in `docs/regtest-ladder-transcript.txt`). `exp_v62_fixcheck.py` checks
the 0x81 100 sat/vB rung (accepted and mined) and its capture (refused)
(2/2). Transcripts and result files are in `docs/`; `python3 make_summary.py`
collects them into `docs/regtest-fixed3-results.json` (98/98 on the node:
15 + 6 + 13 + 8 + 6 + 13 + 13 + 22 + 2) so the numbers below have one file
behind them.

### The four defects review v3 found

The third review took 71/100 off the v4 bundle and named four defects; all four
are fixed here, and three of them are now the node's answer rather than our
claim.

| # | defect | fix | what the node said |
|---|---|---|---|
| 1 | `build_chain` defaulted to `min_spacing=0`, so the PSBT export had no BIP-68 spacing and a stolen chain burned one stage per block | default is `D_MIN_REFRESH` (36); `psbt_export` therefore exports `nSequence=36` too | Y9d: R2's package is refused at R1+34 and accepted at R1+35, so the earliest minable block is R1+36 |
| 2 | the tower answered with `C_{k-1}`, which spends the same outpoint as `R_k` and dies when `R_k` is mined | `tower_response` returns `C_k`, the lead `spacing-1`, and `confirm_by_height` | Y4/Y9: the pre-signed stage cancel is accepted at the live outpoint; a cancel of the previous stage reports `missing-inputs` once it is spent |
| 3 | the deposit carried a 0-sat P2A anchor while paying a fee, which is dust under default policy | `DEPOSIT_ANCHOR_SAT = 240`, fee 19,760 | T0b: accepted, 210 vB, fee 19,760; T0c: confirmed. T0d: the same deposit with a 0-sat anchor is refused, reason `dust` |
| 4 | a spacing at or above the delay was accepted, leaving no honest refresh window | `build_chain` raises for `min_spacing >= delay`; the demo refuses 144 | the JSON above; the page's spacing 144 shows the refusal instead of a chain |

The tower rule has a price that the review was right to name: it cannot tell an
owner who refreshes early from a thief, so the client must not push before
`prev + interval - 1`, and with `spacing = interval` the alarm can never fire at
all. Both are in `refresh_chain.py` and in the post draft rather than in a
footnote.

One thing only a node could catch: the BIP-342 epoch byte. Writing `0x01` when
`ext_flag=1` still verifies against a signer built from this same code, and a
node rejects it with `Invalid Schnorr signature`. The epoch is `0x00` for
key-path and tapscript spends alike. Passing vectors is not the same as being
correct.

## Signet: the same vault under the policy the node ships with

Policy is not a signet-only worry. On Core 32.1 the node this repository starts
for regtest refuses a 294-sat output with `dust, tx with dust output must be
0-fee` (`regtest_diag_dust.py`, `docs/regtest-diag-dust.json`), and it refuses
the 0-sat-anchor deposit for the same reason (T0d); the earlier note that
"regtest accepts non-standard transactions" described an older default. What
signet adds is the real network, the `tb` parameters and a node configured by
someone else - and a faucet. `signet_e2e.py`
builds the flow for Signet's parameters (`tb1p`, `tb` hrp), verifies every
signature offline, and offers each transaction to whatever signet endpoint is
available: a node in signet mode, the public index, a faucet-funded coin.
`test_signet_dryrun.py` is the assertion harness, and `run_signet.sh` starts the
two nodes both need. Full account in `docs/SIGNET_GUIDE.md`; counts are 14/14
for the offline tier (11 kit checks + 3 public reads), 25/25 for the signet-mode
pass, 36/36 with coins and a miner, 28/28 and 39/39 for the dry run.

Two things signet changed, both measured on Core 32.1 and both kept in the code:

* **The deposit carries a 240-sat P2A anchor, not a 0-sat one.** A 0-sat P2A
  output in a transaction that pays a fee and has no child is `dust` under
  standard policy, so the deposit the regtest scripts relay is one signet (and
  mainnet) will not. The refresh stage keeps its 0-sat anchor, because that one
  is only ever seen inside a 1P1C package, where the ephemeral-dust rule covers
  it: the package is refused two blocks early as `non-BIP68-final` and accepted
  at `hc+spacing-1`, mines, and leaves the note's amount unchanged.
* **A refresh needs a package endpoint, and the public index has only `POST /tx`.**
  R1 pays no fee, so on its own it is not relayable: before the spacing it is
  `non-BIP68-final` and a 0-fee parent is refused for the minimum relay fee
  (`regtest_e2e.py` T3a). Core takes it through `submitpackage`; the REST surface
  the kit found takes one transaction. A tower on public signet therefore needs
  RPC access, not HTTP.

A local custom signet can be mined, but slowly: `bitcoind -signet
-signetchallenge=51` needs about 4.8M hashes per block at signet's `powLimit`
(`bits 1e0377ae`), more than `generatetoaddress`'s default `maxtries` of 1M, so
with the default `generatetoaddress 1 <addr>` and `generatetoaddress 101 <addr>`
both returned `[]` (0.17 s each, Core 32.1). `generatetoaddress 20 <addr>
100000000` mined 18 blocks in 16.8 s (`maxtries` is shared by the whole call),
with `bits` unchanged (signet retargets every 2016 blocks like mainnet, not
every block). The last tier still runs on
`bitcoind -regtest -acceptnonstdtxn=0` because regtest is faster and
`setmocktime` is regtest-only. A local
signet is a read-only oracle, and the coins on the public chain need one faucet
press: `python3 signet_e2e.py --fund-txid <txid> --wait 900` is that step.

The public chain itself, read-only (last run 2026-12-18 23:28 KST): tip
`335747`, `1 sat/vB` recommended, the
note address `tb1p89qavlew8f...9ucqpj63gk` resolves with 0 funded, and the
deposit and cancel POSTed to `/tx` came back
`{"code":-25,"message":"bad-txns-inputs-missingorspent"}` - a synced signet node
parsed both and refused them at the input lookup, which is the right answer for
transactions whose coins do not exist yet. Replies in `docs/signet-broadcast-*.json`.

## Hardening the three limits

Three critiques of the design are answered in code and on a Core 32.1 node; the
limits that remain are stated after each one.

### 1. Fee-spike maintenance: profiles and a batched refresh child

`vault_proto.py` now carries three named profiles (`VAULT_PROFILES`):

| profile | delay | refresh | spacing | refreshes/yr | window W |
|---|---|---|---|---|---|
| standard | 144 (1 d) | 72 (12 h) | 72 | 730.0 | 72 blocks |
| weekly | 1008 (7 d) | 504 (3.5 d) | 504 | 104.3 | 504 blocks |
| biweekly | 2016 (14 d) | 1008 (7 d) | 1008 | 52.1 | 1008 blocks |

`vault_profile(name)` derives `min_spacing = refresh` (the strong setting: a
stolen chain cannot burn faster than the horizon it was built for), the
one-year stage count (730 / 105 / 53) and the window. `maintenance_cost(
refresh_blocks, feerate=...)` returns per-refresh vB and annual vB/sat/USD for
both modes. `build_chain_for_profile(...)` builds and signs a chain for the
profile's long-delay note; `build_batched_child(...)` builds the payment that
carries the anchor input.

| mode | vB per refresh | detail |
|---|---|---|
| 1P1C package (R_i + child) | 303 | 150 (R_i) + 153 (child) |
| batched child | 191 | 150 (R_i) + 41 (anchor input inside a v3 payment) |

The batched child adds the 0-sat P2A anchor as one more input to a payment the
phone was making anyway (41 vB = 32 txid + 4 vout + 1 scriptSig length + 4
sequence), so there is no separate 153-vB child and no second change output:
112 vB (37.0%) less per refresh; the payment is 196 vB against 155 vB alone.

| profile | package sat/yr at 100 sat/vB | batched sat/yr | vs standard package |
|---|---|---|---|
| standard | 22,119,000 | 13,943,000 | -37.0% |
| weekly | 3,159,857 | 1,991,857 | -91.0% |
| biweekly | 1,579,929 | 995,929 | -95.5% |

At 1 sat/vB the package rows are 221,190 / 31,599 / 15,799 sat/yr (batched:
139,430 / 19,919 / 9,959). Evidence: S10 (the table), S12 (signed chains for
all three profiles, verified cancels, batched vsize = +41), five new tests in
`tests/test_refresh.py`, and on Core 32.1: H3a packages `[R1, batched payment]`
and mines it (payment 196 vB, anchor input 41 vB over a 155-vB payment, note
value 1,000,000 sat unchanged); H2 proves a 7-day note is refused before CSV
1008 and accepted at tip `hc+1007`, a 14-day note before 2016 and accepted at
`hc+2015`, and the weekly-profile chain with spacing 504 packages and confirms
with no cold signature.

What this does not fix: a long spike still costs real money - the 14-day
profile with the batched child is about 996k sat/yr at 100 sat/vB (1.58M sat/yr
as a package), and 1.0M sat is 0.01 BTC. The trade-off is real: a longer delay
keeps the hot leaf locked longer and widens the exposure window in blocks
(504 / 1,008), and the cold key must re-sign a new chain once per horizon. The
float-only mode (cold approval + 1% vouchers) still costs nothing to refresh
and remains the default for ordinary users.

### 2. The fee race and watchtower availability

**(a) Optional 2-of-2 hot leaf.** `VaultNote(hot_keys=[pk_a, pk_b])` builds
`<delay> OP_CSV OP_DROP <A> OP_CHECKSIGVERIFY <B> OP_CHECKSIG`; the witness is
`[sig_b, sig_a, script, control]`. A thief holding both hot keys now pays for
both on chain:

| shape | 1-of-1 theft | f* (cancel 137 vB) | 2-of-2 theft | f* |
|---|---|---|---|---|
| P2TR output (43 B) | 138 vB | 0.993 | 163 vB | 0.840 |
| v0 output (22 B) | 126 vB | 1.087 (no bid wins) | 151 vB | 0.907 |

So with a 2-of-2 hot leaf the cancel can outbid a single-note thief in every
shape measured, at 84-91% of the note instead of 99.3% or impossible (S11).
`tests/test_vault.py` checks both signatures verify, one signature or a wrong
second key is rejected, and BIP-68 still gates the spend. On Core 32.1
(`regtest_e2e_hardening.py` H1a-H1e): before the delay the node says
`non-BIP68-final`; at tip `hc+143` the both-key spend is accepted (163 vB) and
mined; one signature alone is refused with `mempool-script-verify-flag-failed
(Operation not valid with the current stack size)` and a wrong second key with
`(Invalid Schnorr signature)`.

**(b) Multi-tower BIP-125 escalation.** Every pre-signed cancel
(`build_cancel`, `build_stage_cancels`, `cancel_psbt`) now carries
nSequence `0xFFFFFFFD`: BIP-68 is disabled (the cold leaf has no CSV) and the
transaction opts into BIP-125; a tower's fee input carries the same sequence so
it too can be replaced. `build_tower_cancel(cancel, tower_utxo, tower_sk)`
copies the cold witness byte for byte (ANYONECANPAY|ALL commits to the note
input and the single output, not to other inputs) and signs the tower's
key-path input with SIGHASH_ALL. There is no change output: the signed output's
value is fixed, so the tower UTXO's value is added to the fee in full;
`tower_fee_utxo_value(rate, vsize, embedded_fee)` computes the UTXO.

On Core 32.1 (H3b-H3e): C1 is 137 vB with nSequence `0xfffffffd` and a 500-sat
embedded fee and is accepted; tower A attaches a 1450-sat UTXO -> 195 vB, fee
1950 sat = 10.0 sat/vB, broadcast; tower B attaches a 9250-sat UTXO -> 195 vB,
fee 9750 sat = 50.0 sat/vB, with the *same* cold signature, and
`sendrawtransaction` replaces A's cancel by BIP-125 (B in the mempool, A
evicted); the replacement mines and returns 999,500 sat of the 1,000,000-sat
note to the cold wallet. Core 32.1's `getmempoolentry` no longer prints a
`bip125-replaceable` field; the successful replacement is the node's answer,
and the replacement is not evidence of the opt-in sequence, since Core 32.1
replaces non-signalling transactions too (full RBF).

**(c) Availability.** K independent towers hold the identical pre-signed C_i and
do not have to agree; the vault is unprotected only if all K are unreachable
in the window: `tower_availability(K, u) = 1 - (1 - u)^K` (`refresh_chain.py`).
At a single-tower uptime of 0.90, K=1 is 90.0% and K=3 is 99.9%; at 0.99, K=3
is 99.9999%. S12 records the table.

**What remains impossible under today's consensus.** Multi-tower availability is
raised, not made 1: if all K towers are down or unreachable for the whole
window and nobody else broadcasts the cancel, the BIP-68 delay expires and the
thief's delayed-hot spend is valid. Miner censorship is likewise outside the
script: consensus cannot force a miner to include the cancel (or the refresh);
a miner that ignores it can let a mature thief spend confirm while the cancel
is relayed. Neither k-of-k nor RBF changes that. On the default
`ANYONECANPAY|ALL` cancel each tower burns its own fee UTXO (the single output
is fixed); the `SINGLE|ANYONECANPAY` cancel in Round 4 adds a change output so
the tower pays only the fee it chooses, but it still needs a funded fee wallet
and an incentive. A tower holding the signed chain still has a liveness veto
(N4), and RBF escalation only works if the newer cancel reaches miners before
the older one confirms. The fee race is lowered, not removed: 2-of-2 assumes the thief
holds both hot keys (if the 2FA/secure-element key stays separate he cannot use
hot leaf at all), the winning bid still costs 84-91% of the note, and batched
thief spends still lower per-note vB. Pinning after maturity (X3) still sets
the price the cancel has to pay.

### 3. The bx1 recipient pin

The 32-bit `recipient` field is no longer a sequential directory index. It is a
deterministic pin of the recipient's scriptPubKey:

```
recipient_tag(script_pubkey, epoch_salt=b"") -> uint32
  = first 4 bytes of tagged_hash("bx1/recipient",
        len(salt) as 4-byte big-endian || salt || script_pubkey)
    read as a big-endian unsigned 32-bit integer
```

The blob size did not change: payload 16 B + BIP-340 signature 64 B = 80 B,
`bx1:` + base64url = 111 characters, same 128-bit payload in v1 and v2 (the
field widths differ: v2 narrows `pos_in_block` from 22 to 16 bits and adds a
6-bit `fee_code`). `expand_tx` resolves
`directory.script_for(recipient)` and checks `recipient_tag(spk, salt) ==
payload["recipient"]` **before** building the transaction; `sign`, `verify`,
`build_signed_tx` and `decode_text` all go through it. A directory that maps
the same 32-bit value to a different scriptPubKey fails with
`CodecError("recipient pin mismatch: ...")` before any signature is checked.
`DictDirectory(..., epoch_salt=...)` (or `directory.recipient_salt`) selects the
salt; `make_payload(..., recipient_spk=..., epoch_salt=...)` computes the tag.

Evidence: `tests/test_codec.py` is 26 checks with four new ones - the
domain-separated construction pinned against an independent hash, the malicious
directory swap rejected by `expand_tx`, `verify`, `build_signed_tx` and `sign`,
the old sequential id (`recipient=1`) rejected even when the directory maps it
to a real script, and an epoch-salt round trip plus wrong-salt rejection. The
demo page implements `recipientTag` in JavaScript and its expectation block
was regenerated (`check_demo_js.py`: 36 expectations, 31/31 self-test, 0
failed).

What remains: 32 bits is not collision-resistant. A chosen attacker script can
be ground until its pin matches in about 2**32 hash trials (minutes on a GPU),
so this is a consistency check against re-indexing inside the 80-byte budget,
not a 256-bit commitment. A phone still has to learn the intended recipient's
scriptPubKey (or its tag) and its own UTXO through a channel the directory does
not control; the pin only lets it check what the directory returns. SMS
plaintext privacy (the carrier sees the sender, outpoint, amount and pin) and
change-address reuse are unchanged.

### Round 4: the three limits pushed one step further

**(a) The tower no longer burns its UTXO - `SIGHASH_SINGLE|ANYONECANPAY`.**
`build_single_cancel()` with no embedded fee signs the cold leaf with 0x83: input 0 is the note,
output 0 is the cold return (`value - base_fee`), and the signature commits to
that output only (the output at input 0's index) and to input 0 only.
`attach_tower_fee_with_change()` appends the tower's (or any rescuer's) UTXO as
input 1 and puts `utxo_value - fee` in output 1, so only the fee is spent.
On Core 32.1 (Z1): a 10,000-sat UTXO with a 2,000-sat fee returns 8,000 sat to
the tower (238 vB, 8.40 sat/vB); a second tower's 10,000-sat UTXO with a
9,000-sat fee returns 1,000 sat and replaces the first by BIP-125 with the
*same* cold signature (37.82 sat/vB); the replacement mines. The old
`ANYONECANPAY|ALL` shape is kept and still burns the whole UTXO because it
commits to its fixed output.

With no tower at all, `self_rescue_cancel()` builds a 0-fee cancel (150 vB)
carrying a 0-sat P2A anchor as output 1; the cold/backup wallet spends that
anchor plus one of its own UTXOs in a v3 child (153 vB, 41 vB of it the anchor
input). On Core 32.1 the cancel alone is refused (min relay fee), the 1P1C
package [cancel, child] is accepted (303 vB, 400 sat = 1.32 sat/vB), mines,
and returns the full note to cold with 9,600 sat change to the backup key (Z2).
`build_tiered_cancels(fee_rates=[...])` pre-signs a ladder of cancels at
deposit time. They are signed `SIGHASH_ALL|ANYONECANPAY` (0x81): a 0x83 rung
with its fee inside lets whoever holds it add an input and a change output and
keep the fee (measured on Core 32.1: 13,676 of the old 13,700-sat rung taken,
the cancel left at 0.1008 sat/vB, accepted and mined). `SIGHASH_ALL` fixes the
output set, so an added fee input can only raise the fee. The 0-fee single
cancel used for tower change stays 0x83, where no fee is there to take. Each
rung is 137 vB (546 WU) and its fee is `ceil(rate * 138) + 14` sat, not
`ceil(rate * 137)`: Core 32.1 requires a replacement to pay the old fee plus
incrementalrelayfee (0.1 sat/vB) times its own vsize, so a rung matching a
138-vB thief's nominal rate lost by 14 sat. The six-bracket table, the
pre-maturity primary defence and the boundary measurements are in Round 5
below.

What remains: the burn is gone, the fee is not - a tower still spends real
sats, and if every tower is down *and* the user's cold/backup wallet is offline
for the whole window, nobody broadcasts and BIP-68 expires. A bump needs the
newer transaction to reach miners first (RBF) or a 1P1C relay for CPFP. If the
Bitcoin network itself is censored (no miner includes the cancel) or mining
halts, no transaction of any shape confirms; that is outside consensus and
cannot be fixed in the vault.

**(b) k-of-k hot leaf and the key-path cold cancel.** `VaultNote(hot_keys=[...])`
now generalises to any k keys (`<delay> OP_CSV OP_DROP <k1> OP_CHECKSIGVERIFY ...
<kk> OP_CHECKSIG`), and `VaultNote(keypath_key=...)` can put the cold key in the
internal key instead of NUMS. The thief has no cold key, so he still pays for
the delayed leaf: 138 vB (1-of-1), 163 vB (2-of-2), 188 vB (3-of-3). The cold
key-path spend is one 64-byte signature, 1-in/1-out: 111 vB (444 WU,
measured), so `f*` = 0.804 / 0.681 / **0.590** against those theft shapes,
versus 0.993 / 0.840 / 0.729 with the 137-vB cold-leaf cancel (S14). On Core
32.1 the 3-of-3 leaf refuses two signatures and a wrong third key by the script
check, refuses before the delay (non-BIP68-final), accepts at tip hc+143 and
mines (188 vB); the 111-vB key-path cancel is accepted right after the deposit
and mines (K1). What remains: f* < 1 is still an auction - the winning bid costs
59% of the note, the thief picks his own output shape and can batch notes (S8),
and all k hot keys stolen means he holds that leaf; the key-path variant assumes
the cold key is a real taproot key (MuSig2 in practice), while the default note
keeps NUMS. A cold key leak loses the note through either path, and refresh
or sweep must still beat maturity.

**(c) seq-bound pin and SAS.** `recipient_tag(spk, epoch_salt, seq, bind_seq=True)`
hashes `dynamic_salt(epoch_salt, seq) = len(salt) || salt || seq` with the
script, so the same address pins differently under different transaction `seq`
values (`seq_for_outpoint(txid, vout)` derives one deterministically from the
funding outpoint). A 2**32 collision table precomputed for one seq no longer
matches a payment under another seq; the wire format is unchanged (payload
16 B + signature 64 B = 80 B, `bx1:` 111 characters, 0 bits added).
`Directory(bind_seq=..., seq=...)` and the `seq=/bind_seq=` arguments on
`make_payload`, `expand_tx`, `sign`, `verify`, `build_signed_tx` and
`decode_text` carry it; a directory on another seq fails with
`recipient pin mismatch` before the signature is checked. `sas_code(spk,
epoch_salt)` returns a separate-domain 6-digit code (or, with `word_form=True`,
three words from a 256-word list, 24 bits) for a one-time human comparison over
a trusted channel (`tests/test_codec.py` is 28 checks).

What remains: the pin is still 32 bits - once seq is known a targeted grind is
still about 2**32 trials; the dynamic salt kills universal precomputation, not
per-target work. The phone still needs the recipient script and its own coin
from a channel the directory does not control; SAS is a 1e-6 / 2**-24 check,
not authentication, and can be relayed if the comparison channel is
compromised. SMS plaintext privacy and change-address reuse are unchanged.

## Round 5: the pre-maturity move (primary) and the 0x81 ladder (insurance)

Measured on Core 32.1 (`regtest_e2e_ladder.py` 22/22, `vault_proto.py` S15,
`docs/regtest-ladder-results.json`).

**Primary defence: move the note before maturity.** At tip `hc+142` a
delayed-hot thief is refused `non-BIP68-final` at every bracket tested
(1/5/15/50/150/500 sat/vB), while six pre-signed 0x81 rungs are accepted
(L1a/L1b). At tip `hc+143` the mempool accepts the thief because BIP-68 is
judged against `tip+1`, so `hc+142` is the last unopposed tip. The cheapest
rung (152 sat) is accepted and mines unopposed in the block after it, and the
thief is dead for good (`missing-inputs`) (L2a/L2b). Before maturity the move
costs `ceil(rate * 137)` sat - 137 / 685 / 2,055 / 6,850 / 20,550 / 68,500 sat
- with no +14-sat buffer and no race.

**Insurance if the deadline is missed: the geometric 0x81 ladder.** Brackets
1/5/15/50/150/500 sat/vB, note 1,000,000 sat, thief 138 vB (551 WU), rung
137 vB (546 WU), all signed 0x81 at deposit (S15, L3/L4):

| bracket (sat/vB) | thief fee (sat) | rung fee (sat) | rung f* | % of 1M note | tower-change min (238 vB / 949 WU) | package min (303 vB / 1,208 WU) | next rung for a thief at bracket+0.01 |
|---|---|---|---|---|---|---|---|
| 1 | 138 | 152 | 1.101 | 0.015% | 238 (f* 1.725) | 303 (f* 2.196) | 704 sat (5.03x) |
| 5 | 690 | 704 | 1.020 | 0.070% | 1,189 (1.723) | 1,513 (2.193) | 2,084 (3.01x) |
| 15 | 2,070 | 2,084 | 1.007 | 0.208% | 3,566 (1.723) | 4,539 (2.193) | 6,914 (3.34x) |
| 50 | 6,900 | 6,914 | 1.002 | 0.691% | 11,885 (1.722) | 15,128 (2.192) | 20,714 (3.00x) |
| 150 | 20,700 | 20,714 | 1.001 | 2.071% | 35,653 (1.722) | 45,383 (2.192) | 69,014 (3.33x) |
| 500 | 69,000 | 69,014 | 1.000 | 6.901% | 118,841 (1.722) | 151,275 (2.192) | uncovered |

What the node measured, and what it changes:

* **Core 32.1 incrementalrelayfee is 0.1 sat/vB, not 1.** `getmempoolinfo`
  reports `1e-6 BTC/kvB` for both `minrelaytxfee` and `incrementalrelayfee`.
  A replacement must improve the feerate diagram in WU **and** pay the old fee
  plus `ceil(0.1 * new_vsize)` sat. For a 137-vB rung that is +14 sat: two
  same-shape rungs go 1,000 -> 1,014 sat and 1,013 is refused `insufficient fee`
  (L5).
* **A same-rate rung loses without the buffer.** The WU diagram alone would
  let a 137-vB rung (546 WU) beat a 138-vB thief (551 WU) at the same nominal
  rate (`ceil(thief * 546/551) <= thief`), but the +14 rule dominates. At all
  six brackets the unbuffered rung `ceil(rate*137)` was refused
  `insufficient fee`; the buffered rung `ceil(rate*138)+14` was accepted,
  replaced the thief, and mined (L3: bisection minimum = 152/704/2,084/6,914/
  20,714/69,014 sat, exactly thief fee + 14).
* **The reverse direction is asymmetric.** With the rung already in the
  mempool, a thief at the same nominal rate is refused `insufficient fee` at
  every bracket (L4). The smallest thief fee that replaces the rung is
  `max(ceil(rung_fee * 551/546), rung_fee + 14)` = 166 / 718 / 2,104 / 6,978 /
  20,904 / 69,646 sat; the bump dominates at 1-5 sat/vB and the WU diagram at
  15-500 sat/vB, and each measured minimum matched the formula and mined.
* **Insurance overhead is small; the ladder ceiling is not.** The ladder rung
  costs the thief-sized fee plus the 14-sat buffer, 15/19/29/64/164/514 sat more
  than the unopposed pre-maturity move (0.0015%-0.051% of a 1M-sat note). But a
  thief just above a bracket forces the next rung: 3.00-3.34x the thief's fee
  at the middle/top brackets and 5.03x at the bottom, and above 500 sat/vB the
  ladder is uncovered - a 500.01 sat/vB thief (69,002 sat) beats the top rung
  (69,014 sat; the minimum is 69,016), refused `insufficient fee` (L9). The
  top bracket has to be chosen against the threat you are willing to cover.
* **Tower-change versus rung at a 20 sat/vB thief (2,760 sat).** The buffered
  0x81 rung is 2,774 sat and replaces (L8a); the 0x83 tower-change cancel
  (238 vB, 949 WU) is refused at 4,753 sat and replaces at 4,754 sat
  (`f* = 1.722`), returning 15,246 sat change from a 20,000-sat UTXO (L8b) -
  1,980 sat more than the rung. The self-rescue 1P1C package (303 vB, 1,208 WU)
  needs 6,051 sat (`f* = 2.192`).
* **Dust boundaries.** A 330-sat P2TR cold output relays and 329 sat is refused
  `dust` (L6); `build_single_cancel` refuses a fee-paying cancel that would
  leave less than 330 sat. The 0x83 tower change has the same boundary
  (330 sat relays, 329 refused and rejected by `attach_tower_fee_with_change`;
  L7).

## Where this does not work

* **The thief's fee race is lowered, not solved.** `f* = 0.993` is a ratio of two shapes,
  not a defence: the cancel wins at equal total fee by 1 vB, so a thief willing
  to spend the note can always match it, and the defender's winning bid costs
  99.3% of the note. The thief also chooses his shape after the cancel is
  signed. Scenario S8 measures the same race with the thief paying to a 22-byte
  v0 output instead of a P2TR one (126 vB, `f* = 1.087`), and with two and five
  notes batched into one transaction (105.0 and 92.6 vB per note, `f* = 1.305`
  and `1.479`). Above 1 no bid wins at all. The optional 2-of-2 hot leaf lifts
  the thief's spend to 163 vB (151 vB with a v0 output), so `f*` = 0.840 /
  0.907 (S11, H1) - but that assumes the thief holds both hot keys, the winning
  bid still burns 84-91% of the note, and batched thief spends still lower the
  per-note vB. A 3-of-3 hot leaf plus the key-path cold cancel lowers `f*` to
  0.590 (Round 4b), still at 59% of the note. The only real defence is moving
  the coins before maturity, and that depends on the client being online.
  Refresh interval must be shorter than the delay, or the note is simply a hot
  wallet. A pre-signed 0x81 ladder (Round 5) is insurance only up to its top
  bracket: a thief just above a bracket forces the next rung (3.0-3.34x at the
  middle/top brackets, 5.03x at the bottom), and a thief above 500 sat/vB is
  not covered by that ladder at all (L9).
* **Refreshing costs money, less with profiles and batching.** One refresh per
  note is 137 vB through the cold leaf, or 303 vB as a 1P1C package through
  the refresh chain (150 + 153), or 191 vB with the batched child (150 + 41);
  the whole burn is the fee at the chosen feerate (the 0-sat anchor carries no
  value, so nothing leaves the note). At a daily delay with a 12-hour refresh
  that is 730 refreshes a year: 221,190 vB/yr package (139,430 batched), about
  $97 a year at 1 sat/vB and $9.7k at 100 sat/vB (at $43,899/BTC - CoinGecko,
  18:33 UTC on 2026-12-05; an illustrative conversion, not a 2026-12-16 close). The 7-day
  profile (504-block refresh) is 104.3 refreshes a year: 31,599 vB/yr package
  (3.16M sat/yr at 100 sat/vB; 1.99M batched, 91% below the standard package);
  the 14-day profile (1,008) is 15,799 vB/yr (1.58M sat/yr package; 996k
  batched, 95.5% below). A long fee spike still costs real money, and each note
  needs its own input and output (batching does not merge the refresh note).
  The sane default stays the float-only mode, which costs nothing to refresh.
* **Watchtowers: availability and censorship are not solved.** K towers raise
  reachability to 1-(1-u)^K and a surviving tower can replace a low-fee cancel
  by BIP-125 with the same cold signature (H3), but if all K towers are down for
  the whole window, or a miner refuses to include the cancel at all, BIP-68's
  delay expires and the thief wins. Consensus has no rule that forces a miner
  to include a transaction, so this cannot be fixed in the vault script. On the
  `ANYONECANPAY|ALL` cancel each tower burns its own fee UTXO; the
  `SINGLE|ANYONECANPAY` cancel and its change output (Round 4a) remove that
  burn but not the fee. A tower that holds the signed chain still has a
  liveness veto (N4). RBF escalation also needs the newer cancel to reach
  miners before the older one confirms.
* **The refresh chain makes the race avoidable, not winnable.** Measured: a
  refresh pushed at 1 sat/vB while the thief's v2 spend is already relayable is
  replaced by him (14.5 sat/vB against 1.0), and a package that does displace a
  thief already in the mempool needs 20 sat/vB. What the chain removes is the
  cold key from the critical path, so the refresh can happen on time; the
  deadline itself is one block sharp. It also leaves the chain-length problem:
  the pre-signed stages are a spend schedule, and the BIP-68 spacing on each
  stage only slows a thief who has them down, it does not make a long chain
  safe. Chain length must be chosen against the delay, and the tower rule is
  policy, not consensus. The node refuses the delayed-hot spend at
  tip `hc+142` and relays it at `hc+143`, because the mempool judges BIP-68
  against `tip+1`.
* **Pinning is decisive once the note is mature.** X3 walks the thief's v2
  spend in, then attaches a 86,113 vB child at 1 sat/vB (86,113 sat, inside the
  100 kvB standard tx limit and the 101 kvB cluster limit). The smallest cancel
  the node then accepts is 88,127 sat - 43.8x the 2,014 sat it costs without the
  pin - and it equals the evicted fees plus 14 sat, so the cost tracks whatever
  the thief burns: at a 2 sat/vB pin it is 174,240 sat. A bare replacement needs
  exactly the thief's fee plus 14 sat. The thief pays his pin out of the note he
  is stealing, so on a note he can burn half of, the cancel cannot be funded at
  all. This is why the design's answer is the schedule, not the fee auction.
* **Mempool congestion is out of scope.** A miner or a large wallet can price
  the defender out of blocks for a while. Only a downtime model applies.
* **The float cap is a wallet invariant, not a consensus rule.** A buggy wallet
  can issue more.
* **Not implemented:** MuSig2 (the cold side is a single key here; the hot side
  has the optional k-of-k leaf and the key-path cold variant above, and `cold2`
  exists in the keyring but is not used), fee estimation, miniscript, descriptor
  support, a wallet, and a mainnet run. PSBT is implemented (`psbt_export.py`) but as version 0 only,
  and without derivation paths.
* **The policy simulator is a model.** It reproduces Core's constants (25
  ancestors and descendants, 101 kvB descendant size, TRUC 2/1000 vB, sibling
  eviction) and its three load-bearing assumptions were checked against a real
  node, but it is not Core.

## PSBT: handing the key to a wallet that is not this repository

Everything above builds its own transactions, which is fine for a prototype and
useless for someone with a hardware wallet. `psbt_export.py` is a BIP-174
(version 0) writer and reader for the four transactions here - deposit, cancel,
refresh stage, voucher spend - plus the BIP-371 taproot fields a signer needs in
order to produce the signature itself:

```
witness_utxo            what the input spends (value + scriptPubKey)
tap_internal_key        NUMS, so the signer cannot take the key path
tap_merkle_root         the root over the note's two leaves
tap_leaf_script         control block -> <script> <leaf version>
PSBT_IN_SIGHASH_TYPE    the mode the signature has to use
```

That last field is load-bearing. The cancel is `ANYONECANPAY|ALL` so a tower can
attach its own fee input; a signer that signs `SIGHASH_ALL` produces a signature
nothing can broadcast, and with a pre-signed cancel nobody finds out until the
day it is needed. The file states the mode, and BIP-174 requires the finalizer
to refuse a signature that contradicts it - `finalize()` here does.

What is deliberately not written: derivation paths. The keys in this repository
are hashes, not a seed, so there is no path to record. A real wallet adds
`tap_bip32_derivation` itself, and that is also what lets a hardware signer
recognise the key as its own; the field is read on import, never invented on
export. Version 2 (BIP-370) is read and refused rather than half-supported.

| PSBT | bytes | base64 |
|---|---|---|
| deposit, unsigned | 288 | 384 |
| deposit, signed and finalized | 322 | 432 |
| cancel, unsigned (both leaves + merkle root + sighash) | 439 | 588 |
| cancel, signed and finalized | 322 | 432 |
| refresh stage, unsigned | 453 | 604 |

Checked three ways, because a file format is worth nothing until someone else's
code accepts it.

**Against the specification.** `tests/test_psbt.py` reads the official test
vector sections out of `vectors/bip-0174.mediawiki` and
`vectors/bip-0371.mediawiki` at run time. Every invalid PSBT in those sections
must be refused (31 of them, 20 in BIP-174 and 11 in BIP-371) and every valid
one must parse and re-serialize byte for byte (33). The valid taproot vector
that carries a script path, three leaves, derivation paths, a merkle root and
three script-path signatures is the same shape as a vault note, and its
signatures really verify once the witness is assembled from the file.

**Round trip loses nothing.** Export, parse, sign *from the parsed file alone*
(the sighash is computed from the PSBT's own UTXO field), finalize, extract: the
bytes must equal what `vault_proto.py` and `refresh_chain.py` build directly.
Equal signature, equal witness, equal txid - including the refresh stages, whose
input txids name transactions that do not exist yet.

**Against Bitcoin Core 32.1.** `psbt_node_check.py` puts the files in a real
node: `decodepsbt` returns every field with the value that was written (P1, P2);
`finalizepsbt` rebuilds the cancel, a refresh stage and the deposit witness from
the signature alone, byte for byte identical to ours (P3-P5); and a cancel built
from a PSBT against a real coinbase paid to the note script is accepted into the
mempool and confirms in a block (P6). 6/6. One behaviour recorded rather than
scored: `walletprocesspsbt` against a wallet without the key does not complete a
file that the stateless `finalizepsbt` completes, so the operator that matters
for a signature arriving from another signer is the stateless one.

One thing the vectors caught that nothing else would have:
`PSBT_IN_TAP_LEAF_SCRIPT` stores `<script> <leaf version>` with no length in
front. Writing a compact-size length there produced a file that `decodepsbt`
happily printed - Core showed the 0x22 length byte as the script's first opcode
- and that `finalizepsbt` then refused. Passing the official vectors is not the
same as being right, which is the same lesson as the BIP-342 epoch byte above.

## The demo: one HTML file, one timetable

`demo/bx_vault_demo.html` opens from disk and answers the question the design
turns on: who can move the note, at which block, and how much lead the tower
gets. sha256, secp256k1, BIP-340, BIP-341, BIP-350, the transaction serializer,
the script-path sighash, the vault's own transactions and the bx1 codec are
written out in JavaScript inside the page, because a demo that displays numbers
it did not compute is a picture, not a demo. No build step, no network, no login.

```
① the timetable        4 scenes (normal, thief, thief + tower, an early refresh)
                       x 4 spacings (0, 36, 72, 144) on one block axis 0..399.
                       Three bar rows - where the funds are, whether the hot leaf
                       is locked or open, what the tower did - and a slider that
                       moves the height. Spacing 144 is refused on the spot: no
                       honest refresh window would be left.
② the eight signed       deposit (240-sat anchor, fee 19,760), R1..R3 with
   transactions         nSequence = the spacing, C0..C3. Changing the note size
                       or the spacing re-signs them and the txids move.
③ bx1                  the 80-byte message, and two buttons that make the
                       signature fail: one more satoshi, one flipped bit.
④ the 0x81 ladder     six rungs (1/5/15/50/150/500 sat/vB), fees 152..69,014 sat,
   and the f* fix      0x81 hash type, the same-rate thief fee and the cold
                       return; the corrected f*: tower 4,754 sat / 1.722, CPFP
                       package 6,051 sat / 2.192. A footer repeats the verified
                       counts (offline, regtest + fixcheck, signet, self test).
```

The page carries a self test that runs on load and reports 31/31: the note
address, merkle root and control block, the deposit's txid, size, anchor and
fee, the four cancels' txids, the three stages' txids and nSequence, the
refresh and cancel sizes, the bx1 blob, the six 0x81 ladder rungs (152/704/
2,084/6,914/20,714/69,014 sat; 137 vB, 546 WU, hash byte 0x81) and the corrected
f* values (tower 4,754/1.722, package 6,051/2.192) all have to match values
taken from the Python in this repository. `demo/gen_expect.py` writes that
block (36 values) from `btclib_min.py`, `vault_proto.py`, `refresh_chain.py`,
`smscodec.py` and the docs result files (for the footer counts);
`demo/check_demo_js.py` recomputes it and fails if the page has drifted, so the
page can never agree with itself instead of with the prototype. The same script
runs the page's four script blocks under quickjs with a DOM shim and checks the
rest: the timetable model's burn blocks and tower lead against
`refresh_chain.burn_blocks()` and `tower_response()`, all 16 scene x spacing
combinations rendered, the slider, a re-priced note, the ladder table, the f*
line, the footer counts, and the tamper buttons. `demo/check_demo_playwright.py`
opens the same file as `file://` in headless Chromium and checks what quickjs
cannot: 0 console errors, 0 page errors, 0 failed requests, the self-test badge,
8 signed-transaction rows, the ladder/f*/footer text, scene and spacing radios,
the height slider, a re-priced note (ladder returns move with it), the three
bx1 buttons and a 390-px viewport with no horizontal overflow.
`demo/check_timetable_node.js` is the same harness for node where node is
installed. The v4 page is kept as `demo/bx_vault_demo_v4.html` for comparison.

## bx1: 80 bytes for a feature phone

`smscodec.py` is a second, independent use of the same idea, aimed at people who
have GSM coverage and no data connection. A completed taproot key-path spend is
described in 16 bytes and carries its own 64-byte signature:

```
version        2      blob version, currently 1
height_delta  20      confirmation height - EPOCH_BASE_HEIGHT
pos_in_block  22      index of the funding transaction in its block
vout          12      index of the funding output
recipient     32      recipient scriptPubKey pin (recipient_tag)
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
three are inside the hash. The destination is the recipient's scriptPubKey,
committed by a 32-bit pin (`recipient_tag(script_pubkey)`, the top 4 bytes of a
domain-separated hash) in the `recipient` field instead of a sequential
directory id. The relay resolves the pin to a scriptPubKey and refuses the
blob if `recipient_tag(script) != recipient`; a malicious directory cannot
re-map the same id to another script (see Hardening 3). The alert phone can
also check the pin itself before signing. `bind_seq=True` mixes a per-
transaction `seq` into the pin's salt so precomputed tables do not transfer,
and `sas_code(spk)` gives a 6-digit / 3-word code for a one-time trusted
comparison (Hardening Round 4c). The pin keeps the recipient address out of
the message but not the sender.

Payload version 2 has a 6-bit **fee code** (1 to 993 sat/vB) and returns the
change to the funding script, so the fee is inside the signature and a small
payment no longer burns the rest of the coin, as version 1 did. Signer and
verifier both refuse a fee above `max_feerate`. There is **no counter**: a
replayed payment spends an outpoint that is already spent, so the network
rejects it. bx1 spends a plain key-path P2TR output only; it cannot spend a
vault note, whose internal key is NUMS. The phone must still learn its own UTXO
and the recipient's script from someone, and that source can redirect the
payment unless it is checked; the 32-bit pin catches a directory that swaps
the script behind an id, but 32 bits is only about 2**32 trials to grind a
collision, and the phone still needs the intended scriptPubKey from a channel
the directory does not control. An SMS is plain text, so the carrier can link
the phone number, the outpoint and the amount.

Consequences, stated plainly:

* The relay learns which outpoint you spend. That is the privacy cost.
* `pos_in_block` and `vout` are why two payments in the same block are
  distinguishable at all; a scheme that stops at "height and amount" collides.
* Every bit of the payload is either covered by the signature or rejected
  outright, so a single flipped bit in any of the 80 bytes fails.
* Records: 4.29 billion recipient pins, 4096 outputs per transaction, 10,995 BTC
  per payment, about 20 years of blocks from the epoch base.

This is a transport for someone else's self-custody, not a wallet. Whether a
relay exists, and who runs it, is a separate question. The alternative in the
field is custodial: Machankura, a USSD wallet that describes itself as fully
custodial (`8333.mobi/faqs`), runs its own Lightning nodes and holds users'
keys, and its service depends on its servers and the carriers' USSD gateways.
In August 2026 Machankura temporarily disabled some receive paths while it
applied a fix, and restored two-way sending and receiving the following week
(Blink Weekly Brief 2026/33, 16 August 2026; African Bitcoiners, 15 August
2026). That week BTCPay Server published an advisory (7 August 2026) for a
critical vulnerability in all versions before 2.4.2 that let an unauthenticated
attacker obtain LND macaroon credentials; the public reports we found do not
say that Machankura's interruption was caused by that vulnerability. A signed
payload has no such server to compromise - only a relay that can say no.

## Running it

Standard library only. Python 3.10 or newer.

```bash
python3 test_vectors.py        # official BIP-340 / BIP-341 vectors, 66/66
python3 vault_proto.py         # S1-S15: sizes, float cap, pinning, refresh cost,
                               #         shape sensitivity, k-of-k leaf, fee-spike profiles,
                               #         zero-burn single cancel, key-path cancel, ladder
python3 refresh_chain.py       # S9 + S12: the pre-signed refresh chain, profiles,
                               #         batched child, multi-tower escalation, zero-burn (offline)
python3 psbt_export.py         # the deposit, cancel, refresh and voucher PSBTs
python3 smscodec.py            # sign a payment, print the SMS, verify it back
python3 tests/run_tests.py     # everything: codec, vault, refresh, psbt, CI contract, hygiene,
                               #           vectors, conformance (130/130 + 66/66 + 7/7)
python3 demo/gen_expect.py     # rewrite the demo's expectation block from Python
python3 demo/check_demo_js.py  # quickjs: the demo page against the prototype, 0 failed
python3 demo/check_demo_playwright.py  # headless Chromium: console errors 0, UI, counts
```

`vault_proto.py` runs offline. `BX_NETWORK=1 python3 vault_proto.py` additionally
queries mempool.space for fees, mempool depth and the chain tip, and submits a
cancel to a signet node to confirm it parses (a missing-input error is the pass
condition there).

The regtest scripts need Bitcoin Core 32.1 under `core/bitcoin-32.1`:

```bash
mkdir -p core && cd core
curl -sSLO https://bitcoincore.org/bin/bitcoin-core-32.1/bitcoin-32.1-x86_64-linux-gnu.tar.gz
tar xzf bitcoin-32.1-x86_64-linux-gnu.tar.gz
cd ..
sh run_regtest.sh regtest_e2e.py regtest_e2e_extra.py regtest_e2e_refresh.py \
                 regtest_e2e_y9.py psbt_node_check.py regtest_e2e_hardening.py \
                 regtest_e2e_zeroburn.py exp_v62_fixcheck.py regtest_e2e_ladder.py
                               # 15/15, 6/6, 13/13, 8/8, 6/6, 13/13, 13/13, 2/2, 22/22 = 98/98
                               # each script gets its own fresh node (FRESH=1); a failed
                               # script exits non-zero and run_regtest.sh exits with the count
python3 make_summary.py        # docs/regtest-fixed3-results.json (98/98), docs/signet-check-results.json
```

Signet needs no coins and no sync for the first two tiers, and one faucet press
for the third:

```bash
sh run_signet.sh               # both nodes, four passes, one transcript
python3 signet_e2e.py --offline                        # build + verify, no network
python3 signet_e2e.py --node http://btc:btc@127.0.0.1:38332   # + a signet-mode node
python3 signet_e2e.py --fund-txid <faucet txid> --wait 900    # + public signet coins
```

Each script wants a fresh regtest datadir; `run_regtest.sh` starts a fresh node
per script by default (`FRESH=1`), copies `core/bitcoin.conf.example` to
`core/bitcoin.conf` when that is missing, and exits with the number of scripts
that failed.

## Files

```
btclib_min.py        secp256k1, BIP-340, BIP-341, BIP-342, BIP-350, transactions
test_vectors.py      harness for the official vectors
vault_proto.py       the note, the float, the scenarios, the policy model,
                     VAULT_PROFILES / maintenance_cost(), the k-of-k hot leaf,
                     0x83 zero-fee single cancel, tower change, 0x81 tiered ladder, self-rescue,
                     build_keypath_cancel() (111-vB key-path cold cancel)
refresh_chain.py     the pre-signed refresh chain, the 1P1C push, chain_horizon(),
                     refresh_deadline(), the BIP-68 stage spacing and the tower rule,
                     build_batched_child(), build_tower_cancel(), tower_availability(),
                     single stage cancels and the zero-burn helpers
psbt_export.py       BIP-174 PSBT v0 export/import, BIP-371 taproot fields,
                     sign-from-the-file and finalize
psbt_node_check.py   the exported PSBTs in Bitcoin Core: decodepsbt, finalizepsbt,
                     and one cancel mined (P1-P6)
smscodec.py          the 16-byte payload and the 80-byte blob, recipient_tag() pin
                     with optional seq-bound dynamic salt, sas_code() bootstrap check
regtest_e2e.py       real node on regtest
signet_e2e.py        the flow on Signet: tb1p, signet mode, signet policy, faucet
                     coins; 240-sat deposit anchor, package-only refresh
test_signet_dryrun.py  the assertions behind signet_e2e.py, three tiers
run_signet.sh        a signet-mode node and a signet-policy regtest node, run both
regtest_e2e_extra.py CSV boundary, post-maturity race, pinning (X1-X3)
regtest_e2e_refresh.py  the refresh chain on a real node (Y0-Y8)
regtest_e2e_y9.py    Y9 on a real node: 0-sat anchor, bump ladder, BIP-68 spacing
regtest_e2e_hardening.py  2-of-2 hot leaf, long-delay profiles, batched child,
                     multi-tower BIP-125 escalation on a real node (H1-H3)
regtest_e2e_zeroburn.py  0x83 zero-fee single cancel with tower change, no-tower CPFP
                     self rescue, 0x81 fee ladder, 3-of-3 leaf + key-path cancel (Z1-Z3, K1)
regtest_e2e_ladder.py  pre-maturity at hc+142, six-bracket 0x81 ladder races both ways,
                     +14-sat bump, 330-sat dust boundaries, 20 sat/vB tower threshold,
                     the 500.01 sat/vB ceiling (L1-L9, 22 checks)
exp_v62_fixcheck.py  0x81 100 sat/vB rung accepted and mined; capture refused (F1/F2)
regtest_diag_probe.py  the two policy questions asked before the design (P1-P3)
make_summary.py      collects docs/*.json into the two summary files
run_regtest.sh       fresh node per script (FRESH=1); exits with the failed-script count
demo/                bx_vault_demo.html (timetable + signed txs + bx1 + ladder, one file),
                     bx_vault_demo_v4.html (the previous page, kept),
                     gen_expect.py (writes the page's expectation block),
                     check_demo_js.py (the same numbers, checked with quickjs),
                     check_demo_playwright.py (the page in headless Chromium),
                     timetable_model.js + check_timetable_node.js (the model,
                     and the same check under node where node exists)
tests/               codec, vault, refresh, psbt, conformance, CI-contract and hygiene
                     tests, plus a runner
vectors/             BIP-340, BIP-341, BIP-174 and BIP-371 official test data
docs/                regtest / signet transcripts and result files, demo transcripts
```

## References

* [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki),
  [BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki),
  [BIP-342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki),
  [BIP-350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)
* [BIP-174, PSBT](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki),
  [BIP-371, Taproot fields for PSBT](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki)
* [BIP-431, Topology Restrictions for Pinning](https://github.com/bitcoin/bips/blob/master/bip-0431.mediawiki)
* [BIP-433, Pay to Anchor](https://github.com/bitcoin/bips/blob/master/bip-0433.mediawiki) (merged; discussion in [bips#1982](https://github.com/bitcoin/bips/pull/1982))
* [Bitcoin Optech: package relay](https://bitcoinops.org/en/topics/package-relay/),
  [vaults](https://bitcoinops.org/en/topics/vaults/)
* [The unsuitability of pre-signed transactions for vaults](https://delvingbitcoin.org/t/the-unsuitability-of-presigned-transactions-for-vaults/113)
* Bitcoin Core 28.0 release notes (TRUC standard, limited 1P1C)
* Price illustration: $43,899/BTC is the CoinGecko reading at 18:33 UTC on
  2026-12-05 (11.95% daily drop), as reported at
  `bitcoinfoundation.org/news/bitcoin/encryption-fears-drive-bitcoin-down-12-as-rebound-above-44k-fades/`
* Machankura custody: its FAQ (`8333.mobi/faqs`) says "fully custodial"; the
  August 2026 interruption and restoration: Blink Weekly Brief 2026/33 (16 Aug
  2026), African Bitcoiners (15 Aug 2026); BTCPay Server security advisory
  (7 Aug 2026, `blog.btcpayserver.org/security-advisory-btcpay-server-2-4-2/`)

## License

MIT. See LICENSE.
