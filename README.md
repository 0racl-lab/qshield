# QShield

**In short:** QShield is a shared fund that pays for security audits of new Qubic smart contracts and pays bug hunters who find problems in live ones.

**The problem.** On Qubic, nobody reliably pays for contract security:
- Audits are optional, and there's no money set aside for them before a contract launches.
- After launch, there's no standing bounty fund. Shareholders won't give up revenue for one, so someone who finds a bug has no guaranteed reward for reporting it instead of exploiting it.
- If a contract is exploited, its users and shareholders carry the whole loss.

**What QShield does.** It holds one pool of QU, funded by donations or a Computor Controlled Fund allocation, and uses it in two ways:
1. **Before launch, it helps pay for an audit.** A team puts in its share and the pool matches part of it. The money sits in escrow until the auditor delivers. The auditor posts a deposit it loses if the work is late or rejected.
2. **After launch, it pays bug bounties.** A bug hunter registers a fingerprint (hash) of their report on-chain, which proves they found it first without revealing the bug. A small review council rates how serious it is, and the contract pays a fixed share of that contract's cover. Better-audited contracts get higher cover.

**How it stays trustworthy.**
- There's no admin key. The contract enforces the money rules itself.
- The review council can only approve or reject what's in front of it, and large payouts need a vote by Qubic's computors.
- Computors also choose the council members and set every limit.
- Money that isn't used within a set time is burned, so the pool can't quietly turn into a slush fund.

---

QShield is written as a Qubic (QPI) contract. One pool pays for two things:

- **Audit matching, before launch.** A team opens an audit vault, pays its share of an independent audit and asks the pool to match part of it. The auditor posts a bond, is paid in two stages, and loses part of the bond if the report is rejected or late. An accepted report records the audited source hash as covered.
- **Bug bounties, after launch.** A whitehat commits a hash of a report against a covered contract. The review council rates it, and the payout is a set share of that contract's cap. Large payouts go to a computor vote.

Unspent money doesn't pile up: donations are kept in lots by epoch, and a lot that outlives its lifespan is burned.

This is the on-chain version (phase 2) of the QShield proposal. Phase 1 runs the same process with the Computor Controlled Fund and an MsVault multisig, with no new contract.

> **Status: pre-alpha, not audited.** It passes `contract-verify`, type-checks against qubic/core's real headers and passes its native test suite, but it hasn't run inside qubic/core's own test harness or on a testnet. Don't hold real funds with it.

## Files

| Path | What it is |
|---|---|
| `QShield.h` | The contract |
| `test/qshield_mock_test.cpp` | Native test suite (60 tests, including a randomised stress test) |
| `test/mock_qpi.h` | A minimal mock of the QPI functions the contract uses |
| `test/run.sh` | Builds and runs the tests |
| `test/mutations.py` | Mutation check: disables each safeguard in turn and confirms a test fails |
| `core-integration/qshield_typecheck.cpp` | Type-checks `QShield.h` against qubic/core's real QPI headers on Linux |
| `.github/workflows/check.yml` | CI: contract-verify, type-check, tests with sanitizers, mutation check |

## How it works

### Roles

| Role | Who | Can |
|---|---|---|
| Donor | Anyone, including the CCF | Add QU to the pool (`Donate`, or any plain transfer) or to operations (`DonateOps`) |
| Team | Whoever opens a vault | Open and cancel its vault before the auditor accepts |
| Auditor | Anyone who posts the minimum bond | Accept a vault that names it, submit the report |
| Whitehat | Anyone except council members | Commit a claim against a covered contract |
| Review council | Up to 7 seats, filled by computor vote | Decide matches, reports, claims and coverage records by majority |
| Computors | The current 676 | Seat and remove council members, change parameters, approve large claims |

There is no owner, admin key or upgrade path inside the contract. Changing the code means a new contract version through Qubic's normal process.

### Money

Every QU the contract holds is in exactly one of these, and the tests check after every step that they add up to the balance:

| Bucket | What it is | Leaves by |
|---|---|---|
| Pool lots | Donations, by epoch | Audit matching, bounty payouts, or burning at the end of the lifespan |
| Operations | `DonateOps`, kept claim deposits, the optional auditor fee | Council vote fees |
| Vault escrow | Team share plus pool match | Payments to the auditor, refunds |
| Auditor bonds | Free and locked bond | Withdrawal (free bond only), slashing into the pool |
| Claim deposits | Held while a claim is open | Refund on approval, operations on rejection |

Rules:

- **Oldest money is spent first, and burned when it expires.** A lot from epoch E lives through epochs E to E + lifespan − 1 and is burned at the end of the last one.
- **The reserve floor protects bounties.** Audit matching only uses money above the floor, minus what approved bounties are still owed. Bounty payouts can use the whole pool.
- **Security money and running costs never mix.** Council fees come only from operations.

### Audit vault lifecycle

```
OpenVault ──(match requested)──► OPEN ──council yes──► APPROVED ──AcceptEngagement──► ENGAGED
    │                              │ council no / CancelVault      │ CancelVault          │
    └──(no match)──► APPROVED      └──► CANCELLED (refunds)        └──► CANCELLED         │
                                                                                         │
            ExpireVault after the deadline ◄─────────────────────────────────────────────┤
            (refunds, bond slashed) ──► FAILED                                     SubmitReport
                                                                                         ▼
                                     FAILED ◄──council no (refunds, slash)── REPORTED ──council yes──► ACCEPTED
```

- **Matching:** the pool's share is at most `matchPercent` of the total (50% by default, so up to the team's own share). The council's approval moves what's available into escrow, which may be less than requested.
- **Accepting:** the auditor's bond (20% of the vault) is locked, and 30% of the vault is paid upfront. Payments come from team and pool funds in proportion, so refunds go back in the same proportion.
- **Reporting:** the auditor posts the report hash and the hash of the source after fixes, by the deadline.
- **Accepted:** the auditor gets the rest of the escrow, minus the optional 0–3% fee for operations, and its bond is unlocked. The fixed-source hash is recorded at level 2, or level 3 if a different auditor had already accepted the same hash.
- **Rejected or late:** the escrow goes back to the team and the pool, and half the locked bond (by default) goes to the pool.

### Coverage

| Level | Meaning | Bounty cap (default) |
|---|---|---|
| 1 | Core review recorded by the council | 1B QU |
| 2 | One accepted independent audit | 20B QU |
| 3 | Two accepted audits by different auditors | 50B QU |

The council also records three coverage actions (`ProposeAction`):

- **LINK** ties an audited source hash to a deployed contract index.
- **UPGRADE** marks a contract's code as changed. Its cover drops to the level 1 cap until an audit of the new hash is accepted, which restores the earlier level.
- **CORE_REVIEWED** records level 1.

Contracts can't read other contracts' code, so checking that the deployed code matches the recorded hash happens off-chain.

### Bounty claims

1. The whitehat calls `CommitClaim` with the contract index, a hash of the report and the deposit. The hash timestamps who found the bug first without revealing it. The full report goes to the council privately.
2. Council members vote. An approving vote carries a severity from 1 (low) to 4 (critical), and the lowest severity among the approving votes sets the payout: 5%, 15%, 40% or 100% of the cap by default.
3. A payout up to the council's limit (10B QU by default) is paid at once, with the deposit refunded. If the pool is short, the rest is recorded as owed and paid by `CollectClaim` when money arrives. Owed bounties come before new audit matching.
4. A larger payout becomes `ESCALATED` and needs a computor `PAY_CLAIM` proposal.
5. If the claim is rejected, the deposit goes to operations.

### Council rules

- A case is approved when more than half of the seated, non-recused members vote yes. It's rejected as soon as approval becomes impossible, so ties reject.
- Members can change their vote while a case is open. The vote fee is paid only for the first vote, and only if operations can cover it.
- A member can recuse itself from a case, which withdraws its vote. Recusals are recorded on the case.
- Nobody votes on their own vault (as team or auditor) or their own claim, even if seated afterwards. Council members can't register as auditors, accept audits or make claims.
- When a seat changes, its votes and recusals on open cases are cleared, and open cases are re-checked against the new council size.

### Computor governance

The contract has its own computor voting rather than core's `ProposalVoting` template:

- A current computor (`qpi.computor(i)`) can have one proposal per epoch, with up to 16 proposals per epoch in total.
- Each current computor has one vote per proposal and can change it.
- At `END_EPOCH`, a proposal passes with at least `QUORUM` (451) votes and more yes than no. Proposals last one epoch.
- There are three kinds: `SEAT` (seat 0–6, or `NULL_ID` to empty it), `PARAM` (one parameter, within its bounds) and `PAY_CLAIM` (an escalated claim). Each is checked again when applied.

## Interface

**Procedures**

| # | Name | Who | Input | QU sent |
|---|---|---|---|---|
| 1 | Donate | Anyone | none | The donation |
| 2 | DonateOps | Anyone | none | The donation |
| 3 | PostBond | Auditor | none | Bond (minimum to register) |
| 4 | WithdrawBond | Auditor | amount | none |
| 5 | OpenVault | Team | sourceHash, scopeHash, auditor, matchRequested, deadlineEpochs | Team share |
| 6 | CancelVault | Team | vaultIndex | none |
| 7 | AcceptEngagement | Named auditor | vaultIndex | none |
| 8 | SubmitReport | Named auditor | vaultIndex, reportHash, finalHash | none |
| 9 | ExpireVault | Anyone | vaultIndex | none |
| 10 | CommitClaim | Whitehat | contractIndex, reportHash | Deposit (extra refunded) |
| 11 | CollectClaim | Anyone (pays the claimant) | claimIndex | none |
| 12 | VoteCase | Council | caseIndex, approve, severity | none |
| 13 | Recuse | Council | caseIndex | none |
| 14 | ProposeAction | Council | hash, contractIndex, kind (4 LINK, 5 UPGRADE, 6 CORE_REVIEWED) | none |
| 15 | ComputorPropose | Computor | who, value, index, kind (1 SEAT, 2 PARAM, 3 PAY_CLAIM) | none |
| 16 | ComputorVote | Computor | proposalIndex, approve | none |

QU sent to a procedure that takes none is returned. QU sent by plain transfer, or by another contract outside a procedure call, joins the pool.

**Functions**

| # | Name | Returns |
|---|---|---|
| 1 | GetInfo | Parameters, council, pool (total and above the floor), every balance bucket, lifetime totals |
| 2 | GetVault | One vault |
| 3 | GetAuditor | An auditor's bonds and track record (completed, failed) |
| 4 | GetCoverage | A coverage record and its current cap, by source hash or by contract index |
| 5 | GetClaim | One claim |
| 6 | GetCase | One council case, with its votes and recusals |
| 7 | GetComputorProposal | One computor proposal and its tally |

### Parameters

Each is changed only by computor vote, within its bounds.

| # | Parameter | Default | Bounds |
|---|---|---|---|
| 0 | Lot lifespan (epochs) | 52 | 4–104 |
| 1 | Reserve floor | 0 | 0–10^15 |
| 2 | Pool's maximum share of an audit (%) | 50 | 0–50 |
| 3 | Council claim limit | 10B | 0–10^15 |
| 4–6 | Bounty cap, levels 1–3 | 1B, 20B, 50B | 0–10^15 |
| 7 | Claim deposit | 10M | 0–10^15 |
| 8 | Auditor bond (% of vault) | 20 | 0–100 |
| 9 | Upfront payment (%) | 30 | 0–50 |
| 10 | Slash on failure (% of locked bond) | 50 | 0–100 |
| 11 | Council fee per first vote | 0 | 0–10^15 |
| 12 | Fee on the final audit payment (%) | 0 | 0–3 |
| 13 | Minimum bond to register | 100M | 0–10^15 |
| 14–17 | Payout per severity (% of cap) | 5, 15, 40, 100 | 0–100 |
| 18 | Longest audit deadline (epochs) | 13 | 1–52 |

Capacity: 128 lots, 256 auditors, 256 vaults, 512 coverage records, 512 claims, 1,024 council cases, 16 computor proposals per epoch. Closed vaults, claims and cases stay readable for 52 epochs before their slot is reused. Contract state is about 280 KB.

## Testing

```sh
test/run.sh                       # needs g++ (C++20) and GoogleTest (apt install libgtest-dev)
python3 test/mutations.py         # about 8 minutes
```

If GoogleTest isn't installed system-wide, set `GTEST_INC` and `GTEST_LIB` to its include and library folders.

- **60 tests pass, also under AddressSanitizer and UBSan.** They cover:
  - pool lots, expiry and burning
  - auditor bonds
  - every vault path, including refunds, slashing, deadlines and the team/pool split
  - coverage levels, upgrades and re-audits
  - claims: severity, the council limit, escalation, owed payouts and their priority
  - council majorities, ties, recusals, vote changes, fees and conflicts of interest
  - computor quorum and majority, seat changes and parameter bounds
  - capacity and slot reuse
- **Randomised stress test:** 300 runs of 400 random actions. After every action it checks that every QU is accounted for and that no balance goes negative, then that every lot burns once its lifespan has passed.
- **Mutation check:** 81 safeguards, each disabled in turn; a test catches every one. One check is left out because no test can tell it apart, and the reason is noted in the script.
- **contract-verify:** passes.
- **Type-check:** compiles with g++ and clang against qubic/core's real QPI headers.

## Known limits and open questions

- **Not yet run inside qubic/core.** It needs a GoogleTest file in core's own harness (`test/contract_qshield.cpp`, Windows/MSVC), core developer review, an independent audit and a testnet run before any proposal.
- **Its own computor voting.** Core developers may prefer the standard `ProposalVoting` with `ProposalAndVotingByComputors`, which would change the governance procedures.
- **Judgement stays human.** The contract enforces money, deadlines and process, not whether a report is good or a bug is real.
- **Code matching is off-chain.** Someone has to compare deployed code with the recorded hashes. An HttpRead oracle, if one is added to Qubic, could let computors attest a source hash instead.
- **A council that doesn't decide stalls a reported vault.** There is no timeout for a report under review, because that would penalise the auditor for the council's delay. Computors can replace members.
- **Safe-harbour offers to exploiters are off-chain.** The committed pool backs them, but the contract doesn't negotiate them.
- **Funding.** As a standalone contract QShield would have its own IPO, and its execution fees would come from that reserve. Adding these features to the CCF through a core update may avoid that; core developers need to confirm.

## License

MIT. See `LICENSE`. A contract merged into qubic/core falls under core's own license.
