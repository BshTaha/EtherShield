# ES-03 - Denial of Service

## ES-03a - Auction frozen by a failing refund (`VulnerableAuction`)
| Field | Value |
|---|---|
| Severity | **High** (permanent freeze of the core function; the attacker also keeps the winning position) |
| Root cause | `bid()` refunds the previous bidder with an external call and `require`s success. The previous bidder is attacker-controlled (`receive() { revert }`). |
| Impact | After `RevertingBidder` bids 2 ETH, every later bid reverts with `refund failed` - even a 1000 ETH bid. |
| Proof | `test_exploit_auctionFrozenForever` |
| Fix | **Pull payments** (`SafeAuction`): `bid()` only records `pendingReturns[prev] += amount`; each user calls `withdraw()` (CEI + `ReentrancyGuard`). |
| Validation | `test_fixed_auctionCannotBeBlocked` (Bob's bid succeeds; attacker's refund is stuck but harms only himself; Alice withdraws normally), `test_fixed_withdrawTwiceFails`, `testFuzz_fixed_higherBidAlwaysAccepted` (512 runs of random honest/hostile bidder mixes: a higher bid is never blocked). |

## ES-03b - Unbounded loop and reverting recipient (`VulnerableDistributor`)
| Field | Value |
|---|---|
| Severity | **High** (distribution becomes impossible; funds locked) |
| Root cause | A: `register()` is permissionless and `distribute()` iterates over the **whole** array in one transaction. B: each payment is `require`d, so one reverting recipient blocks everyone. |
| Measured impact | With **1500 recipients**, `distribute()` needs **52,143,877 gas** vs a block gas limit of **30,000,000** -> impossible to execute. With one reverting recipient the whole call reverts (`payment failed`) and nobody is paid. |
| Proof | `test_exploit_unboundedLoopExceedsBlockGasLimit`, `test_exploit_oneRevertingRecipientBlocksEveryone` |
| Fix | `SafeDistributor`: `distribute(maxCount)` is capped by `MAX_BATCH = 200` and resumable (`nextIndex`); it only **credits** balances (no external call); recipients `claim()` themselves. |
| Validation | `test_fixed_batchesStayUnderGasBound` (1501 recipients incl. a hostile one: largest batch = **4,571,655 gas**, about 15% of the limit), `test_fixed_claimOnlyFailsForHostileRecipient`, `testFuzz_fixed_batchGasBounded` (512 runs, list sizes 1..600). |

## Residual limits
- The attacker can still *grow* the list; distribution takes more transactions (griefing cost moves to gas/time, not to a hard block). Mitigation: registration fee, allow-list, or Merkle-distributor (off-chain list, on-chain proof) - not implemented.
- Pull payments shift the burden to recipients (they must send a claim transaction).
- `MAX_BATCH = 200` was chosen for the 30M limit; if the opcode costs or limit change, re-measure.
