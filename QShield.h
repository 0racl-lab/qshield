using namespace QPI;

// ============================================================================
// QShield (contract QSHIELD) - a shared security pool for Qubic smart contracts
//
// One pool pays for two things:
//   1. Audit matching (before launch): a team opens an audit vault, pays its
//      share of an independent audit, names a registered auditor and asks the
//      pool to match part of the cost. The review council approves the match.
//      The auditor posts a bond, is paid in two stages and is slashed if the
//      report is rejected or late. An accepted report records the audited
//      source hash as covered (level 2, or level 3 after a second auditor).
//   2. Bug bounties (after launch): a whitehat commits a hash of a report
//      against a covered contract. The council rates it; payouts are a set
//      percentage of the contract's cap. Payouts above the council's limit go
//      to a computor vote.
//
// Money:
//   - Pool: donations (any QU sent to the contract, including CCF transfers)
//     are kept in lots by epoch. Spending takes the oldest lots first. A lot
//     older than the lifespan is burned at END_EPOCH, so unspent money never
//     piles up.
//   - Reserve floor: audit matching only uses money above the floor; bounty
//     payouts may use all of it.
//   - Operations: a separate balance (DonateOps, rejected-claim deposits,
//     the optional auditor fee) pays the council's per-vote fee. Security money
//     and running costs never mix.
//   - Everything else held is owed to someone: vault escrow, auditor bonds,
//     claim deposits.
//
// Governance: no owner and no admin key.
//   - The review council (up to 7 seats) decides matches, reports, claims and
//     coverage records by majority of the seated, non-recused members.
//   - Computors (the current 676) seat and remove council members, change
//     parameters within compile-time bounds and approve escalated claims.
//     A computor proposal passes at END_EPOCH with at least QUORUM votes and
//     a yes majority.
// ============================================================================

constexpr uint64 QSHIELD_MAX_LOTS = 128;
constexpr uint64 QSHIELD_MAX_AUDITORS = 256;
constexpr uint64 QSHIELD_MAX_VAULTS = 256;
constexpr uint64 QSHIELD_MAX_COVERAGE = 512;
constexpr uint64 QSHIELD_MAX_CLAIMS = 512;
constexpr uint64 QSHIELD_MAX_CASES = 1024;
constexpr uint64 QSHIELD_MAX_CPROPOSALS = 16;
constexpr uint64 QSHIELD_COUNCIL_SEATS = 7;
constexpr uint64 QSHIELD_VOTE_SLOTS = 1024;           // >= NUMBER_OF_COMPUTORS
constexpr uint64 QSHIELD_REUSE_EPOCHS = 52;           // closed vaults, claims and cases stay readable this long
constexpr sint64 QSHIELD_MAX_QU = 1000000000000000LL; // 10^15: bounds every amount so products fit in 64 bits

// parameters (Array<sint64, 32>), each changed only by computor vote within its bounds
constexpr uint64 QSHIELD_P_LIFESPAN = 0;        // epochs a lot lives before it is burned
constexpr uint64 QSHIELD_P_FLOOR = 1;           // bounty reserve floor: matching never goes below it
constexpr uint64 QSHIELD_P_MATCH_PCT = 2;       // pool share of an audit, at most (percent of the total)
constexpr uint64 QSHIELD_P_COUNCIL_CAP = 3;     // largest claim payout the council may approve alone
constexpr uint64 QSHIELD_P_CAP1 = 4;            // bounty cap, level 1 (core review) and contracts pending re-audit
constexpr uint64 QSHIELD_P_CAP2 = 5;            // bounty cap, level 2 (independent audit)
constexpr uint64 QSHIELD_P_CAP3 = 6;            // bounty cap, level 3 (two auditors)
constexpr uint64 QSHIELD_P_CLAIM_DEPOSIT = 7;   // refunded if the claim is approved, kept for operations if rejected
constexpr uint64 QSHIELD_P_BOND_PCT = 8;        // auditor bond, percent of the vault
constexpr uint64 QSHIELD_P_UPFRONT_PCT = 9;     // paid to the auditor on accepting the job
constexpr uint64 QSHIELD_P_SLASH_PCT = 10;      // share of the locked bond taken on a failed audit
constexpr uint64 QSHIELD_P_VOTE_FEE = 11;       // paid from operations for a member's first vote on a case
constexpr uint64 QSHIELD_P_AUDITOR_FEE_PCT = 12;// taken from the final audit payment for operations
constexpr uint64 QSHIELD_P_MIN_BOND = 13;       // minimum to register as an auditor
constexpr uint64 QSHIELD_P_SEV1 = 14;           // payout percent of the cap per severity (low .. critical)
constexpr uint64 QSHIELD_P_SEV2 = 15;
constexpr uint64 QSHIELD_P_SEV3 = 16;
constexpr uint64 QSHIELD_P_SEV4 = 17;
constexpr uint64 QSHIELD_P_MAX_DEADLINE = 18;   // longest audit deadline a vault may set, in epochs
constexpr uint64 QSHIELD_PARAM_COUNT = 19;

// return codes
constexpr uint8 QSHIELD_OK = 0;
constexpr uint8 QSHIELD_ERR_INVALID = 1;
constexpr uint8 QSHIELD_ERR_NOT_FOUND = 2;
constexpr uint8 QSHIELD_ERR_NOT_AUTHORIZED = 3;
constexpr uint8 QSHIELD_ERR_WRONG_STATE = 4;
constexpr uint8 QSHIELD_ERR_INSUFFICIENT = 5;
constexpr uint8 QSHIELD_ERR_CAPACITY = 6;
constexpr uint8 QSHIELD_ERR_CONFLICT = 7;

// vault status
constexpr uint8 QSHIELD_VAULT_FREE = 0;
constexpr uint8 QSHIELD_VAULT_OPEN = 1;       // waiting for the council to approve the match
constexpr uint8 QSHIELD_VAULT_APPROVED = 2;   // funded, waiting for the auditor to accept
constexpr uint8 QSHIELD_VAULT_ENGAGED = 3;
constexpr uint8 QSHIELD_VAULT_REPORTED = 4;
constexpr uint8 QSHIELD_VAULT_ACCEPTED = 5;
constexpr uint8 QSHIELD_VAULT_FAILED = 6;
constexpr uint8 QSHIELD_VAULT_CANCELLED = 7;

// claim status
constexpr uint8 QSHIELD_CLAIM_FREE = 0;
constexpr uint8 QSHIELD_CLAIM_OPEN = 1;
constexpr uint8 QSHIELD_CLAIM_PAID = 2;       // approved; `owed` is what the pool couldn't pay yet
constexpr uint8 QSHIELD_CLAIM_ESCALATED = 3;  // approved by the council, above its cap: computor vote
constexpr uint8 QSHIELD_CLAIM_REJECTED = 4;

// council case kinds and status
constexpr uint8 QSHIELD_CASE_MATCH = 1;          // ref = vault
constexpr uint8 QSHIELD_CASE_REPORT = 2;         // ref = vault
constexpr uint8 QSHIELD_CASE_CLAIM = 3;          // ref = claim
constexpr uint8 QSHIELD_CASE_LINK = 4;           // record hashA is deployed as contractIndex
constexpr uint8 QSHIELD_CASE_UPGRADE = 5;        // contractIndex changed to hashA: cover pending re-audit
constexpr uint8 QSHIELD_CASE_CORE_REVIEWED = 6;  // hashA passed core review (level 1), optionally deployed as contractIndex
constexpr uint8 QSHIELD_CASE_FREE = 0;
constexpr uint8 QSHIELD_CASE_OPEN = 1;
constexpr uint8 QSHIELD_CASE_APPROVED = 2;
constexpr uint8 QSHIELD_CASE_REJECTED = 3;

// computor proposal kinds
constexpr uint8 QSHIELD_CP_SEAT = 1;       // index = seat, who = member (NULL_ID empties the seat)
constexpr uint8 QSHIELD_CP_PARAM = 2;      // index = parameter, value = new value
constexpr uint8 QSHIELD_CP_PAY_CLAIM = 3;  // index = escalated claim

// log types
constexpr uint32 QSHIELD_LOG_DONATION = 1;
constexpr uint32 QSHIELD_LOG_OPS_DONATION = 2;
constexpr uint32 QSHIELD_LOG_BURN = 3;
constexpr uint32 QSHIELD_LOG_AUDITOR_BOND = 4;
constexpr uint32 QSHIELD_LOG_VAULT_OPENED = 5;
constexpr uint32 QSHIELD_LOG_VAULT_MATCHED = 6;
constexpr uint32 QSHIELD_LOG_VAULT_ENGAGED = 7;
constexpr uint32 QSHIELD_LOG_AUDITOR_PAID = 8;
constexpr uint32 QSHIELD_LOG_VAULT_ACCEPTED = 9;
constexpr uint32 QSHIELD_LOG_VAULT_FAILED = 10;
constexpr uint32 QSHIELD_LOG_VAULT_CANCELLED = 11;
constexpr uint32 QSHIELD_LOG_CLAIM_COMMITTED = 12;
constexpr uint32 QSHIELD_LOG_CLAIM_PAID = 13;
constexpr uint32 QSHIELD_LOG_CLAIM_ESCALATED = 14;
constexpr uint32 QSHIELD_LOG_CLAIM_REJECTED = 15;
constexpr uint32 QSHIELD_LOG_CASE_VOTE = 16;
constexpr uint32 QSHIELD_LOG_CASE_RECUSAL = 17;
constexpr uint32 QSHIELD_LOG_CASE_DECIDED = 18;
constexpr uint32 QSHIELD_LOG_COVERAGE = 19;
constexpr uint32 QSHIELD_LOG_SEAT = 20;
constexpr uint32 QSHIELD_LOG_PARAM = 21;
constexpr uint32 QSHIELD_LOG_BOND_SLASHED = 22;

struct QSHIELDLogger
{
    uint32 _contractIndex;
    uint32 _type;
    uint64 refId;
    id actor;
    sint64 amount;
    sint8 _terminator;
};

struct QSHIELD2
{
};

struct QSHIELD : public ContractBase
{
public:
    struct Lot
    {
        sint64 amount;
        uint16 epoch;
    };

    struct Auditor
    {
        id who;
        sint64 freeBond;
        sint64 lockedBond;
        uint32 completed;
        uint32 failed;
        uint16 registeredEpoch;
    };

    struct Vault
    {
        id team;
        id auditor;
        id sourceHash;    // hash of the source the audit covers (as put to the computor vote)
        id scopeHash;     // hash of the agreed scope document
        id reportHash;    // hash of the published report
        id finalHash;     // hash of the source after fixes, as confirmed by the auditor
        sint64 teamFunds; // escrow still held, by source
        sint64 poolFunds;
        sint64 matchRequested;
        sint64 lockedBond;
        uint64 poolShareBps; // pool's share of every payment, fixed when the auditor accepts
        uint32 caseIndex;
        uint16 openedEpoch;
        uint16 deadlineEpochs;
        uint16 deadlineEpoch;
        uint16 closedEpoch;
        uint8 status;
    };

    struct Coverage
    {
        id sourceHash;
        id pendingHash;   // new code awaiting re-audit (pending = 1)
        id lastAuditor;
        uint32 contractIndex; // 0 = not linked to a deployed contract yet
        uint16 updatedEpoch;
        uint8 level;
        uint8 pending;
        uint8 used;
    };

    struct Claim
    {
        id claimant;
        id reportHash;    // timestamps who found the bug first without revealing it
        sint64 deposit;
        sint64 payout;
        sint64 owed;
        uint32 coverageIndex;
        uint32 caseIndex;
        uint32 contractIndex;
        uint16 openedEpoch;
        uint16 closedEpoch;
        uint8 severity;
        uint8 status;
    };

    struct Case
    {
        id hashA;
        Array<uint8, 8> severities; // per seat, claim cases only
        uint32 ref;
        uint32 contractIndex;
        uint16 openedEpoch;
        uint16 closedEpoch;
        uint8 kind;
        uint8 yesMask;
        uint8 noMask;
        uint8 recusedMask;
        uint8 status;
    };

    struct CProposal
    {
        id who;
        sint64 value;
        Array<uint8, QSHIELD_VOTE_SLOTS> votes; // per computor index: 0 none, 1 yes, 2 no
        uint32 index;
        uint16 proposer;
        uint16 epoch;
        uint16 yes;
        uint16 no;
        uint8 kind;
        uint8 used;
    };

    struct StateData
    {
        Array<sint64, 32> params;
        Array<Lot, QSHIELD_MAX_LOTS> lots;
        Array<Auditor, QSHIELD_MAX_AUDITORS> auditors;
        Array<Vault, QSHIELD_MAX_VAULTS> vaults;
        Array<Coverage, QSHIELD_MAX_COVERAGE> coverage;
        Array<Claim, QSHIELD_MAX_CLAIMS> claims;
        Array<Case, QSHIELD_MAX_CASES> cases;
        Array<CProposal, QSHIELD_MAX_CPROPOSALS> cproposals;
        Array<id, 8> council;
        sint64 opsBalance;
        sint64 totalBonds;    // free + locked, all auditors
        sint64 totalEscrow;   // all vaults
        sint64 totalDeposits; // open claims
        sint64 totalBurned;
        sint64 totalBountiesPaid;
        sint64 totalAuditPaid;
        uint64 auditorCount;
    };

    // ------------------------------------------------------------------------
    // Private helpers
    // ------------------------------------------------------------------------

    struct PoolTotal_input
    {
    };
    struct PoolTotal_output
    {
        sint64 total;
    };
    struct PoolTotal_locals
    {
        uint64 i;
    };
    PRIVATE_FUNCTION_WITH_LOCALS(PoolTotal)
    {
        output.total = 0;
        for (locals.i = 0; locals.i < QSHIELD_MAX_LOTS; locals.i++)
        {
            output.total += state.get().lots.get(locals.i).amount;
        }
    }

    // Adds QU to this epoch's lot (or to the newest lot when every slot is taken).
    struct AddToPool_input
    {
        sint64 amount;
    };
    struct AddToPool_output
    {
    };
    struct AddToPool_locals
    {
        Lot lot;
        sint64 slot;
        sint64 freeSlot;
        sint64 newest;
        uint64 i;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(AddToPool)
    {
        if (input.amount <= 0)
        {
            return;
        }
        locals.slot = -1;
        locals.freeSlot = -1;
        locals.newest = -1;
        for (locals.i = 0; locals.i < QSHIELD_MAX_LOTS; locals.i++)
        {
            locals.lot = state.get().lots.get(locals.i);
            if (locals.lot.amount > 0 && locals.lot.epoch == qpi.epoch())
            {
                locals.slot = (sint64)locals.i;
            }
            if (locals.lot.amount == 0 && locals.freeSlot < 0)
            {
                locals.freeSlot = (sint64)locals.i;
            }
            if (locals.lot.amount > 0
                && (locals.newest < 0 || locals.lot.epoch > state.get().lots.get((uint64)locals.newest).epoch))
            {
                locals.newest = (sint64)locals.i;
            }
        }
        if (locals.slot < 0)
        {
            locals.slot = locals.freeSlot;
        }
        if (locals.slot < 0)
        {
            locals.slot = locals.newest;
        }
        locals.lot = state.get().lots.get((uint64)locals.slot);
        if (locals.lot.amount == 0)
        {
            locals.lot.epoch = qpi.epoch();
        }
        locals.lot.amount += input.amount;
        state.mut().lots.set((uint64)locals.slot, locals.lot);
    }

    // Takes up to `amount` from the pool, oldest lots first. Returns what it took.
    struct TakeFromPool_input
    {
        sint64 amount;
    };
    struct TakeFromPool_output
    {
        sint64 taken;
    };
    struct TakeFromPool_locals
    {
        Lot lot;
        sint64 oldest;
        sint64 part;
        uint64 i;
        uint64 round;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(TakeFromPool)
    {
        output.taken = 0;
        for (locals.round = 0; locals.round < QSHIELD_MAX_LOTS && output.taken < input.amount; locals.round++)
        {
            locals.oldest = -1;
            for (locals.i = 0; locals.i < QSHIELD_MAX_LOTS; locals.i++)
            {
                locals.lot = state.get().lots.get(locals.i);
                if (locals.lot.amount > 0
                    && (locals.oldest < 0 || locals.lot.epoch < state.get().lots.get((uint64)locals.oldest).epoch))
                {
                    locals.oldest = (sint64)locals.i;
                }
            }
            if (locals.oldest < 0)
            {
                return;
            }
            locals.lot = state.get().lots.get((uint64)locals.oldest);
            locals.part = input.amount - output.taken;
            if (locals.part > locals.lot.amount)
            {
                locals.part = locals.lot.amount;
            }
            locals.lot.amount -= locals.part;
            output.taken += locals.part;
            state.mut().lots.set((uint64)locals.oldest, locals.lot);
        }
    }

    struct SeatOf_input
    {
        id who;
    };
    struct SeatOf_output
    {
        sint64 seat; // -1 when not a council member
    };
    struct SeatOf_locals
    {
        uint64 i;
    };
    PRIVATE_FUNCTION_WITH_LOCALS(SeatOf)
    {
        output.seat = -1;
        if (input.who == NULL_ID)
        {
            return;
        }
        for (locals.i = 0; locals.i < QSHIELD_COUNCIL_SEATS; locals.i++)
        {
            if (state.get().council.get(locals.i) == input.who)
            {
                output.seat = (sint64)locals.i;
                return;
            }
        }
    }

    struct ComputorIndexOf_input
    {
        id who;
    };
    struct ComputorIndexOf_output
    {
        sint64 index; // -1 when not a current computor
    };
    struct ComputorIndexOf_locals
    {
        uint64 i;
    };
    PRIVATE_FUNCTION_WITH_LOCALS(ComputorIndexOf)
    {
        output.index = -1;
        for (locals.i = 0; locals.i < NUMBER_OF_COMPUTORS; locals.i++)
        {
            if (qpi.computor((uint16)locals.i) == input.who)
            {
                output.index = (sint64)locals.i;
                return;
            }
        }
    }

    struct AuditorIndexOf_input
    {
        id who;
    };
    struct AuditorIndexOf_output
    {
        sint64 index;
    };
    struct AuditorIndexOf_locals
    {
        uint64 i;
    };
    PRIVATE_FUNCTION_WITH_LOCALS(AuditorIndexOf)
    {
        output.index = -1;
        if (input.who == NULL_ID)
        {
            return;
        }
        for (locals.i = 0; locals.i < state.get().auditorCount; locals.i++)
        {
            if (state.get().auditors.get(locals.i).who == input.who)
            {
                output.index = (sint64)locals.i;
                return;
            }
        }
    }

    struct CoverageByHash_input
    {
        id hash;
    };
    struct CoverageByHash_output
    {
        sint64 index;
    };
    struct CoverageByHash_locals
    {
        uint64 i;
    };
    PRIVATE_FUNCTION_WITH_LOCALS(CoverageByHash)
    {
        output.index = -1;
        for (locals.i = 0; locals.i < QSHIELD_MAX_COVERAGE; locals.i++)
        {
            if (state.get().coverage.get(locals.i).used && state.get().coverage.get(locals.i).sourceHash == input.hash)
            {
                output.index = (sint64)locals.i;
                return;
            }
        }
    }

    struct CoverageByContract_input
    {
        uint32 contractIndex;
    };
    struct CoverageByContract_output
    {
        sint64 index;
    };
    struct CoverageByContract_locals
    {
        uint64 i;
    };
    PRIVATE_FUNCTION_WITH_LOCALS(CoverageByContract)
    {
        output.index = -1;
        if (input.contractIndex == 0)
        {
            return;
        }
        for (locals.i = 0; locals.i < QSHIELD_MAX_COVERAGE; locals.i++)
        {
            if (state.get().coverage.get(locals.i).used && state.get().coverage.get(locals.i).contractIndex == input.contractIndex)
            {
                output.index = (sint64)locals.i;
                return;
            }
        }
    }

    // Bounty cap of a coverage record: by level, and level 1's cap while a change awaits re-audit.
    struct CapOf_input
    {
        uint64 coverageIndex;
    };
    struct CapOf_output
    {
        sint64 cap;
    };
    struct CapOf_locals
    {
        Coverage c;
    };
    PRIVATE_FUNCTION_WITH_LOCALS(CapOf)
    {
        output.cap = 0;
        locals.c = state.get().coverage.get(input.coverageIndex);
        if (!locals.c.used || locals.c.level == 0)
        {
            return;
        }
        if (locals.c.pending || locals.c.level == 1)
        {
            output.cap = state.get().params.get(QSHIELD_P_CAP1);
        }
        else if (locals.c.level == 2)
        {
            output.cap = state.get().params.get(QSHIELD_P_CAP2);
        }
        else
        {
            output.cap = state.get().params.get(QSHIELD_P_CAP3);
        }
    }

    struct OpenCase_input
    {
        id hashA;
        uint32 ref;
        uint32 contractIndex;
        uint8 kind;
    };
    struct OpenCase_output
    {
        sint64 caseIndex; // -1 when the table is full
    };
    struct OpenCase_locals
    {
        Case c;
        uint64 i;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(OpenCase)
    {
        output.caseIndex = -1;
        for (locals.i = 0; locals.i < QSHIELD_MAX_CASES; locals.i++)
        {
            locals.c = state.get().cases.get(locals.i);
            if (locals.c.status == QSHIELD_CASE_FREE
                || (locals.c.status != QSHIELD_CASE_OPEN && (uint32)locals.c.closedEpoch + QSHIELD_REUSE_EPOCHS <= (uint32)qpi.epoch()))
            {
                setMemory(locals.c, 0);
                locals.c.hashA = input.hashA;
                locals.c.ref = input.ref;
                locals.c.contractIndex = input.contractIndex;
                locals.c.kind = input.kind;
                locals.c.openedEpoch = qpi.epoch();
                locals.c.status = QSHIELD_CASE_OPEN;
                state.mut().cases.set(locals.i, locals.c);
                output.caseIndex = (sint64)locals.i;
                return;
            }
        }
    }

    // Pays `amount` to the auditor from a vault's escrow, split between team and pool funds by poolShareBps.
    struct PayFromVault_input
    {
        uint64 vaultIndex;
        sint64 amount;
        id to;
    };
    struct PayFromVault_output
    {
    };
    struct PayFromVault_locals
    {
        Vault v;
        sint64 fromPool;
        sint64 fromTeam;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(PayFromVault)
    {
        locals.v = state.get().vaults.get(input.vaultIndex);
        if (input.amount <= 0 || input.amount > locals.v.teamFunds + locals.v.poolFunds)
        {
            return;
        }
        locals.fromPool = (sint64)div((uint64)input.amount * locals.v.poolShareBps, 10000ULL);
        if (locals.fromPool > locals.v.poolFunds)
        {
            locals.fromPool = locals.v.poolFunds;
        }
        locals.fromTeam = input.amount - locals.fromPool;
        if (locals.fromTeam > locals.v.teamFunds)
        {
            locals.fromTeam = locals.v.teamFunds;
            locals.fromPool = input.amount - locals.fromTeam;
        }
        locals.v.poolFunds -= locals.fromPool;
        locals.v.teamFunds -= locals.fromTeam;
        state.mut().vaults.set(input.vaultIndex, locals.v);
        state.mut().totalEscrow -= input.amount;
        state.mut().totalAuditPaid += input.amount;
        qpi.transfer(input.to, input.amount);
    }

    // Returns a vault's remaining escrow: team funds to the team, pool funds to the pool.
    struct RefundVault_input
    {
        uint64 vaultIndex;
    };
    struct RefundVault_output
    {
    };
    struct RefundVault_locals
    {
        Vault v;
        AddToPool_input addIn;
        AddToPool_output addOut;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(RefundVault)
    {
        locals.v = state.get().vaults.get(input.vaultIndex);
        state.mut().totalEscrow -= locals.v.teamFunds + locals.v.poolFunds;
        if (locals.v.teamFunds > 0)
        {
            qpi.transfer(locals.v.team, locals.v.teamFunds);
        }
        locals.addIn.amount = locals.v.poolFunds;
        CALL(AddToPool, locals.addIn, locals.addOut);
        locals.v.teamFunds = 0;
        locals.v.poolFunds = 0;
        state.mut().vaults.set(input.vaultIndex, locals.v);
    }

    // Records an accepted audit against the audited source hash.
    struct ApplyAudit_input
    {
        id hash;
        id auditor;
    };
    struct ApplyAudit_output
    {
    };
    struct ApplyAudit_locals
    {
        CoverageByHash_input byHashIn;
        CoverageByHash_output byHashOut;
        Coverage c;
        sint64 idx;
        uint64 i;
        QSHIELDLogger log;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(ApplyAudit)
    {
        locals.byHashIn.hash = input.hash;
        CALL(CoverageByHash, locals.byHashIn, locals.byHashOut);
        locals.idx = locals.byHashOut.index;
        if (locals.idx >= 0)
        {
            locals.c = state.get().coverage.get((uint64)locals.idx);
            if (locals.c.level >= 2 && !(locals.c.lastAuditor == input.auditor))
            {
                locals.c.level = 3;
            }
            else if (locals.c.level < 2)
            {
                locals.c.level = 2;
            }
        }
        else
        {
            // a re-audit of a pending upgrade restores full cover
            for (locals.i = 0; locals.i < QSHIELD_MAX_COVERAGE && locals.idx < 0; locals.i++)
            {
                locals.c = state.get().coverage.get(locals.i);
                if (locals.c.used && locals.c.pending && locals.c.pendingHash == input.hash)
                {
                    locals.idx = (sint64)locals.i;
                    locals.c.sourceHash = input.hash;
                    locals.c.pendingHash = NULL_ID;
                    locals.c.pending = 0;
                    if (locals.c.level < 2)
                    {
                        locals.c.level = 2;
                    }
                }
            }
        }
        if (locals.idx < 0)
        {
            for (locals.i = 0; locals.i < QSHIELD_MAX_COVERAGE && locals.idx < 0; locals.i++)
            {
                if (!state.get().coverage.get(locals.i).used)
                {
                    locals.idx = (sint64)locals.i;
                    setMemory(locals.c, 0);
                    locals.c.used = 1;
                    locals.c.sourceHash = input.hash;
                    locals.c.level = 2;
                }
            }
        }
        if (locals.idx < 0)
        {
            return; // registry full: the audit is still paid, the record needs a council action later
        }
        locals.c.lastAuditor = input.auditor;
        locals.c.updatedEpoch = qpi.epoch();
        state.mut().coverage.set((uint64)locals.idx, locals.c);

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_COVERAGE;
        locals.log.refId = (uint64)locals.idx;
        locals.log.actor = input.auditor;
        locals.log.amount = locals.c.level;
        LOG_INFO(locals.log);
    }

    // Pays an approved claim from the pool; whatever the pool can't cover now stays owed.
    struct PayClaim_input
    {
        uint64 claimIndex;
    };
    struct PayClaim_output
    {
    };
    struct PayClaim_locals
    {
        Claim cl;
        TakeFromPool_input takeIn;
        TakeFromPool_output takeOut;
        QSHIELDLogger log;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(PayClaim)
    {
        locals.cl = state.get().claims.get(input.claimIndex);
        locals.takeIn.amount = locals.cl.owed;
        CALL(TakeFromPool, locals.takeIn, locals.takeOut);
        locals.cl.owed -= locals.takeOut.taken;
        locals.cl.status = QSHIELD_CLAIM_PAID;
        locals.cl.closedEpoch = qpi.epoch();
        state.mut().claims.set(input.claimIndex, locals.cl);
        state.mut().totalBountiesPaid += locals.takeOut.taken;
        if (locals.takeOut.taken > 0)
        {
            qpi.transfer(locals.cl.claimant, locals.takeOut.taken);
        }
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_CLAIM_PAID;
        locals.log.refId = input.claimIndex;
        locals.log.actor = locals.cl.claimant;
        locals.log.amount = locals.takeOut.taken;
        LOG_INFO(locals.log);
    }

    // Applies a council decision.
    struct DecideCase_input
    {
        uint64 caseIndex;
        bit approved;
    };
    struct DecideCase_output
    {
    };
    struct DecideCase_locals
    {
        Case c;
        Vault v;
        Claim cl;
        Coverage cov;
        Auditor a;
        TakeFromPool_input takeIn;
        TakeFromPool_output takeOut;
        PoolTotal_input totalIn;
        PoolTotal_output totalOut;
        PayFromVault_input payIn;
        PayFromVault_output payOut;
        RefundVault_input refundIn;
        RefundVault_output refundOut;
        ApplyAudit_input auditIn;
        ApplyAudit_output auditOut;
        PayClaim_input payClaimIn;
        PayClaim_output payClaimOut;
        AddToPool_input addIn;
        AddToPool_output addOut;
        CapOf_input capIn;
        CapOf_output capOut;
        CoverageByHash_input byHashIn;
        CoverageByHash_output byHashOut;
        CoverageByContract_input byContractIn;
        CoverageByContract_output byContractOut;
        AuditorIndexOf_input audIn;
        AuditorIndexOf_output audOut;
        sint64 available;
        sint64 amount;
        sint64 fee;
        sint64 slash;
        uint64 i;
        uint8 sev;
        uint8 minSev;
        QSHIELDLogger log;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(DecideCase)
    {
        locals.c = state.get().cases.get(input.caseIndex);
        locals.c.status = input.approved ? QSHIELD_CASE_APPROVED : QSHIELD_CASE_REJECTED;
        locals.c.closedEpoch = qpi.epoch();
        state.mut().cases.set(input.caseIndex, locals.c);

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_CASE_DECIDED;
        locals.log.refId = input.caseIndex;
        locals.log.actor = NULL_ID;
        locals.log.amount = input.approved ? 1 : 0;
        LOG_INFO(locals.log);

        if (locals.c.kind == QSHIELD_CASE_MATCH)
        {
            locals.v = state.get().vaults.get(locals.c.ref);
            if (locals.v.status != QSHIELD_VAULT_OPEN)
            {
                return;
            }
            if (!input.approved)
            {
                locals.refundIn.vaultIndex = locals.c.ref;
                CALL(RefundVault, locals.refundIn, locals.refundOut);
                locals.v = state.get().vaults.get(locals.c.ref);
                locals.v.status = QSHIELD_VAULT_CANCELLED;
                locals.v.closedEpoch = qpi.epoch();
                state.mut().vaults.set(locals.c.ref, locals.v);
                return;
            }
            // match only from money above the reserve floor and what approved bounties are still owed
            CALL(PoolTotal, locals.totalIn, locals.totalOut);
            locals.available = locals.totalOut.total - state.get().params.get(QSHIELD_P_FLOOR);
            for (locals.i = 0; locals.i < QSHIELD_MAX_CLAIMS; locals.i++)
            {
                if (state.get().claims.get(locals.i).status == QSHIELD_CLAIM_PAID)
                {
                    locals.available -= state.get().claims.get(locals.i).owed;
                }
            }
            if (locals.available < 0)
            {
                locals.available = 0;
            }
            locals.amount = locals.v.matchRequested;
            if (locals.amount > locals.available)
            {
                locals.amount = locals.available;
            }
            locals.takeIn.amount = locals.amount;
            CALL(TakeFromPool, locals.takeIn, locals.takeOut);
            locals.v.poolFunds += locals.takeOut.taken;
            locals.v.status = QSHIELD_VAULT_APPROVED;
            state.mut().vaults.set(locals.c.ref, locals.v);
            state.mut().totalEscrow += locals.takeOut.taken;

            locals.log._type = QSHIELD_LOG_VAULT_MATCHED;
            locals.log.refId = locals.c.ref;
            locals.log.actor = locals.v.team;
            locals.log.amount = locals.takeOut.taken;
            LOG_INFO(locals.log);
            return;
        }

        if (locals.c.kind == QSHIELD_CASE_REPORT)
        {
            locals.v = state.get().vaults.get(locals.c.ref);
            if (locals.v.status != QSHIELD_VAULT_REPORTED)
            {
                return;
            }
            locals.audIn.who = locals.v.auditor;
            CALL(AuditorIndexOf, locals.audIn, locals.audOut);
            locals.a = state.get().auditors.get((uint64)locals.audOut.index);
            if (input.approved)
            {
                locals.amount = locals.v.teamFunds + locals.v.poolFunds;
                locals.fee = (sint64)div((uint64)locals.amount * (uint64)state.get().params.get(QSHIELD_P_AUDITOR_FEE_PCT), 100ULL);
                locals.payIn.vaultIndex = locals.c.ref;
                locals.payIn.amount = locals.amount - locals.fee;
                locals.payIn.to = locals.v.auditor;
                CALL(PayFromVault, locals.payIn, locals.payOut);
                // what is left in escrow is exactly the fee: it stays here as operations money
                locals.v = state.get().vaults.get(locals.c.ref);
                state.mut().totalEscrow -= locals.v.teamFunds + locals.v.poolFunds;
                state.mut().opsBalance += locals.v.teamFunds + locals.v.poolFunds;
                locals.v.teamFunds = 0;
                locals.v.poolFunds = 0;
                locals.a.freeBond += locals.v.lockedBond;
                locals.a.lockedBond -= locals.v.lockedBond;
                locals.a.completed += 1;
                locals.v.lockedBond = 0;
                locals.v.status = QSHIELD_VAULT_ACCEPTED;
                locals.v.closedEpoch = qpi.epoch();
                state.mut().vaults.set(locals.c.ref, locals.v);
                state.mut().auditors.set((uint64)locals.audOut.index, locals.a);
                locals.auditIn.hash = locals.v.finalHash;
                locals.auditIn.auditor = locals.v.auditor;
                CALL(ApplyAudit, locals.auditIn, locals.auditOut);

                locals.log._type = QSHIELD_LOG_VAULT_ACCEPTED;
                locals.log.refId = locals.c.ref;
                locals.log.actor = locals.v.auditor;
                locals.log.amount = locals.amount - locals.fee;
                LOG_INFO(locals.log);
            }
            else
            {
                locals.refundIn.vaultIndex = locals.c.ref;
                CALL(RefundVault, locals.refundIn, locals.refundOut);
                locals.v = state.get().vaults.get(locals.c.ref);
                locals.slash = (sint64)div((uint64)locals.v.lockedBond * (uint64)state.get().params.get(QSHIELD_P_SLASH_PCT), 100ULL);
                locals.a.lockedBond -= locals.v.lockedBond;
                locals.a.freeBond += locals.v.lockedBond - locals.slash;
                locals.a.failed += 1;
                state.mut().totalBonds -= locals.slash;
                locals.addIn.amount = locals.slash;
                CALL(AddToPool, locals.addIn, locals.addOut);
                locals.v.lockedBond = 0;
                locals.v.status = QSHIELD_VAULT_FAILED;
                locals.v.closedEpoch = qpi.epoch();
                state.mut().vaults.set(locals.c.ref, locals.v);
                state.mut().auditors.set((uint64)locals.audOut.index, locals.a);

                locals.log._type = QSHIELD_LOG_BOND_SLASHED;
                locals.log.refId = locals.c.ref;
                locals.log.actor = locals.v.auditor;
                locals.log.amount = locals.slash;
                LOG_INFO(locals.log);
            }
            return;
        }

        if (locals.c.kind == QSHIELD_CASE_CLAIM)
        {
            locals.cl = state.get().claims.get(locals.c.ref);
            if (locals.cl.status != QSHIELD_CLAIM_OPEN)
            {
                return;
            }
            state.mut().totalDeposits -= locals.cl.deposit;
            if (!input.approved)
            {
                state.mut().opsBalance += locals.cl.deposit;
                locals.cl.status = QSHIELD_CLAIM_REJECTED;
                locals.cl.closedEpoch = qpi.epoch();
                state.mut().claims.set(locals.c.ref, locals.cl);
                locals.log._type = QSHIELD_LOG_CLAIM_REJECTED;
                locals.log.refId = locals.c.ref;
                locals.log.actor = locals.cl.claimant;
                locals.log.amount = locals.cl.deposit;
                LOG_INFO(locals.log);
                return;
            }
            if (locals.cl.deposit > 0)
            {
                qpi.transfer(locals.cl.claimant, locals.cl.deposit);
            }
            // the lowest severity among the approving votes decides the payout
            locals.minSev = 4;
            for (locals.i = 0; locals.i < QSHIELD_COUNCIL_SEATS; locals.i++)
            {
                if ((locals.c.yesMask >> locals.i) & 1)
                {
                    locals.sev = locals.c.severities.get(locals.i);
                    if (locals.sev < locals.minSev)
                    {
                        locals.minSev = locals.sev;
                    }
                }
            }
            locals.capIn.coverageIndex = locals.cl.coverageIndex;
            CALL(CapOf, locals.capIn, locals.capOut);
            locals.cl.severity = locals.minSev;
            locals.cl.payout = (sint64)div((uint64)locals.capOut.cap
                * (uint64)state.get().params.get(QSHIELD_P_SEV1 + locals.minSev - 1), 100ULL);
            locals.cl.owed = locals.cl.payout;
            if (locals.cl.payout > state.get().params.get(QSHIELD_P_COUNCIL_CAP))
            {
                locals.cl.status = QSHIELD_CLAIM_ESCALATED;
                state.mut().claims.set(locals.c.ref, locals.cl);
                locals.log._type = QSHIELD_LOG_CLAIM_ESCALATED;
                locals.log.refId = locals.c.ref;
                locals.log.actor = locals.cl.claimant;
                locals.log.amount = locals.cl.payout;
                LOG_INFO(locals.log);
                return;
            }
            state.mut().claims.set(locals.c.ref, locals.cl);
            locals.payClaimIn.claimIndex = locals.c.ref;
            CALL(PayClaim, locals.payClaimIn, locals.payClaimOut);
            return;
        }

        if (!input.approved)
        {
            return;
        }

        if (locals.c.kind == QSHIELD_CASE_LINK)
        {
            CALL(DecideCaseLink, input, output);
            return;
        }

        if (locals.c.kind == QSHIELD_CASE_UPGRADE)
        {
            locals.byContractIn.contractIndex = locals.c.contractIndex;
            CALL(CoverageByContract, locals.byContractIn, locals.byContractOut);
            if (locals.byContractOut.index < 0)
            {
                return;
            }
            locals.cov = state.get().coverage.get((uint64)locals.byContractOut.index);
            if (locals.cov.sourceHash == locals.c.hashA)
            {
                return;
            }
            locals.cov.pendingHash = locals.c.hashA;
            locals.cov.pending = 1;
            locals.cov.updatedEpoch = qpi.epoch();
            state.mut().coverage.set((uint64)locals.byContractOut.index, locals.cov);
            return;
        }

        if (locals.c.kind == QSHIELD_CASE_CORE_REVIEWED)
        {
            locals.byHashIn.hash = locals.c.hashA;
            CALL(CoverageByHash, locals.byHashIn, locals.byHashOut);
            locals.available = locals.byHashOut.index;
            if (locals.available < 0)
            {
                for (locals.i = 0; locals.i < QSHIELD_MAX_COVERAGE && locals.available < 0; locals.i++)
                {
                    if (!state.get().coverage.get(locals.i).used)
                    {
                        locals.available = (sint64)locals.i;
                    }
                }
                if (locals.available < 0)
                {
                    return;
                }
                setMemory(locals.cov, 0);
                locals.cov.used = 1;
                locals.cov.sourceHash = locals.c.hashA;
            }
            else
            {
                locals.cov = state.get().coverage.get((uint64)locals.available);
            }
            if (locals.cov.level < 1)
            {
                locals.cov.level = 1;
            }
            locals.cov.updatedEpoch = qpi.epoch();
            state.mut().coverage.set((uint64)locals.available, locals.cov);
            if (locals.c.contractIndex != 0)
            {
                CALL(DecideCaseLink, input, output);
            }
            return;
        }
    }

    // Links a coverage record (case hashA) to a deployed contract (case contractIndex).
    typedef DecideCase_input DecideCaseLink_input;
    typedef DecideCase_output DecideCaseLink_output;
    struct DecideCaseLink_locals
    {
        Case c;
        Coverage cov;
        CoverageByHash_input byHashIn;
        CoverageByHash_output byHashOut;
        CoverageByContract_input byContractIn;
        CoverageByContract_output byContractOut;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(DecideCaseLink)
    {
        locals.c = state.get().cases.get(input.caseIndex);
        locals.byHashIn.hash = locals.c.hashA;
        CALL(CoverageByHash, locals.byHashIn, locals.byHashOut);
        if (locals.byHashOut.index < 0)
        {
            return;
        }
        locals.byContractIn.contractIndex = locals.c.contractIndex;
        CALL(CoverageByContract, locals.byContractIn, locals.byContractOut);
        if (locals.byContractOut.index >= 0 && locals.byContractOut.index != locals.byHashOut.index)
        {
            locals.cov = state.get().coverage.get((uint64)locals.byContractOut.index);
            locals.cov.contractIndex = 0;
            state.mut().coverage.set((uint64)locals.byContractOut.index, locals.cov);
        }
        locals.cov = state.get().coverage.get((uint64)locals.byHashOut.index);
        locals.cov.contractIndex = locals.c.contractIndex;
        locals.cov.updatedEpoch = qpi.epoch();
        state.mut().coverage.set((uint64)locals.byHashOut.index, locals.cov);
    }

    // Decides a case once a majority of the seated, non-recused members is reached either way.
    // Approval needs more than half; rejection happens as soon as approval is impossible.
    struct CheckCase_input
    {
        uint64 caseIndex;
    };
    struct CheckCase_output
    {
    };
    struct CheckCase_locals
    {
        Case c;
        DecideCase_input decideIn;
        DecideCase_output decideOut;
        uint64 i;
        uint64 eligible;
        uint64 yes;
        uint64 no;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(CheckCase)
    {
        locals.c = state.get().cases.get(input.caseIndex);
        if (locals.c.status != QSHIELD_CASE_OPEN)
        {
            return;
        }
        locals.eligible = 0;
        locals.yes = 0;
        locals.no = 0;
        for (locals.i = 0; locals.i < QSHIELD_COUNCIL_SEATS; locals.i++)
        {
            if (!(state.get().council.get(locals.i) == NULL_ID) && !((locals.c.recusedMask >> locals.i) & 1))
            {
                locals.eligible++;
                if ((locals.c.yesMask >> locals.i) & 1)
                {
                    locals.yes++;
                }
                if ((locals.c.noMask >> locals.i) & 1)
                {
                    locals.no++;
                }
            }
        }
        if (locals.eligible == 0)
        {
            return;
        }
        locals.decideIn.caseIndex = input.caseIndex;
        if (locals.yes * 2 > locals.eligible)
        {
            locals.decideIn.approved = true;
            CALL(DecideCase, locals.decideIn, locals.decideOut);
        }
        else if (locals.no * 2 >= locals.eligible)
        {
            locals.decideIn.approved = false;
            CALL(DecideCase, locals.decideIn, locals.decideOut);
        }
    }

    // Bounds for every parameter.
    struct ParamInBounds_input
    {
        uint64 param;
        sint64 value;
    };
    struct ParamInBounds_output
    {
        bit ok;
    };
    PRIVATE_FUNCTION(ParamInBounds)
    {
        output.ok = false;
        if (input.value < 0 || input.param >= QSHIELD_PARAM_COUNT)
        {
            return;
        }
        if (input.param == QSHIELD_P_LIFESPAN)
        {
            output.ok = (input.value >= 4 && input.value <= 104);
        }
        else if (input.param == QSHIELD_P_MATCH_PCT)
        {
            output.ok = (input.value <= 50);
        }
        else if (input.param == QSHIELD_P_BOND_PCT || input.param == QSHIELD_P_SLASH_PCT
            || (input.param >= QSHIELD_P_SEV1 && input.param <= QSHIELD_P_SEV4))
        {
            output.ok = (input.value <= 100);
        }
        else if (input.param == QSHIELD_P_UPFRONT_PCT)
        {
            output.ok = (input.value <= 50);
        }
        else if (input.param == QSHIELD_P_AUDITOR_FEE_PCT)
        {
            output.ok = (input.value <= 3);
        }
        else if (input.param == QSHIELD_P_MAX_DEADLINE)
        {
            output.ok = (input.value >= 1 && input.value <= 52);
        }
        else
        {
            output.ok = (input.value <= QSHIELD_MAX_QU);
        }
    }

    // ------------------------------------------------------------------------
    // Pool and operations funding
    // ------------------------------------------------------------------------

    struct Donate_input
    {
    };
    struct Donate_output
    {
        uint8 returnCode;
    };
    struct Donate_locals
    {
        AddToPool_input addIn;
        AddToPool_output addOut;
        QSHIELDLogger log;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(Donate)
    {
        if (qpi.invocationReward() <= 0)
        {
            output.returnCode = QSHIELD_ERR_INVALID;
            return;
        }
        locals.addIn.amount = qpi.invocationReward();
        CALL(AddToPool, locals.addIn, locals.addOut);
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_DONATION;
        locals.log.refId = 0;
        locals.log.actor = qpi.invocator();
        locals.log.amount = qpi.invocationReward();
        LOG_INFO(locals.log);
        output.returnCode = QSHIELD_OK;
    }

    struct DonateOps_input
    {
    };
    struct DonateOps_output
    {
        uint8 returnCode;
    };
    struct DonateOps_locals
    {
        QSHIELDLogger log;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(DonateOps)
    {
        if (qpi.invocationReward() <= 0)
        {
            output.returnCode = QSHIELD_ERR_INVALID;
            return;
        }
        state.mut().opsBalance += qpi.invocationReward();
        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_OPS_DONATION;
        locals.log.refId = 0;
        locals.log.actor = qpi.invocator();
        locals.log.amount = qpi.invocationReward();
        LOG_INFO(locals.log);
        output.returnCode = QSHIELD_OK;
    }

    // ------------------------------------------------------------------------
    // Auditors
    // ------------------------------------------------------------------------

    // Registers the invocator as an auditor, or adds to its bond. The QU sent is the bond.
    struct PostBond_input
    {
    };
    struct PostBond_output
    {
        uint8 returnCode;
    };
    struct PostBond_locals
    {
        AuditorIndexOf_input audIn;
        AuditorIndexOf_output audOut;
        SeatOf_input seatIn;
        SeatOf_output seatOut;
        Auditor a;
        QSHIELDLogger log;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(PostBond)
    {
        if (qpi.invocationReward() <= 0)
        {
            output.returnCode = QSHIELD_ERR_INVALID;
            return;
        }
        locals.seatIn.who = qpi.invocator();
        CALL(SeatOf, locals.seatIn, locals.seatOut);
        if (locals.seatOut.seat >= 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
            output.returnCode = QSHIELD_ERR_CONFLICT;
            return;
        }
        locals.audIn.who = qpi.invocator();
        CALL(AuditorIndexOf, locals.audIn, locals.audOut);
        if (locals.audOut.index < 0)
        {
            if (qpi.invocationReward() < state.get().params.get(QSHIELD_P_MIN_BOND))
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
                output.returnCode = QSHIELD_ERR_INSUFFICIENT;
                return;
            }
            if (state.get().auditorCount >= QSHIELD_MAX_AUDITORS)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
                output.returnCode = QSHIELD_ERR_CAPACITY;
                return;
            }
            setMemory(locals.a, 0);
            locals.a.who = qpi.invocator();
            locals.a.registeredEpoch = qpi.epoch();
            locals.audOut.index = (sint64)state.get().auditorCount;
            state.mut().auditorCount += 1;
        }
        else
        {
            locals.a = state.get().auditors.get((uint64)locals.audOut.index);
        }
        locals.a.freeBond += qpi.invocationReward();
        state.mut().auditors.set((uint64)locals.audOut.index, locals.a);
        state.mut().totalBonds += qpi.invocationReward();

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_AUDITOR_BOND;
        locals.log.refId = (uint64)locals.audOut.index;
        locals.log.actor = qpi.invocator();
        locals.log.amount = qpi.invocationReward();
        LOG_INFO(locals.log);
        output.returnCode = QSHIELD_OK;
    }

    // Withdraws bond that isn't locked by an engagement.
    struct WithdrawBond_input
    {
        sint64 amount;
    };
    struct WithdrawBond_output
    {
        uint8 returnCode;
    };
    struct WithdrawBond_locals
    {
        AuditorIndexOf_input audIn;
        AuditorIndexOf_output audOut;
        Auditor a;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(WithdrawBond)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        locals.audIn.who = qpi.invocator();
        CALL(AuditorIndexOf, locals.audIn, locals.audOut);
        if (locals.audOut.index < 0)
        {
            output.returnCode = QSHIELD_ERR_NOT_FOUND;
            return;
        }
        locals.a = state.get().auditors.get((uint64)locals.audOut.index);
        if (input.amount <= 0 || input.amount > locals.a.freeBond)
        {
            output.returnCode = QSHIELD_ERR_INSUFFICIENT;
            return;
        }
        locals.a.freeBond -= input.amount;
        state.mut().auditors.set((uint64)locals.audOut.index, locals.a);
        state.mut().totalBonds -= input.amount;
        qpi.transfer(qpi.invocator(), input.amount);
        output.returnCode = QSHIELD_OK;
    }

    // ------------------------------------------------------------------------
    // Audit vaults
    // ------------------------------------------------------------------------

    // A team opens a vault; the QU sent is the team's share. The pool's match needs council approval.
    struct OpenVault_input
    {
        id sourceHash;
        id scopeHash;
        id auditor;
        sint64 matchRequested;
        uint16 deadlineEpochs;
    };
    struct OpenVault_output
    {
        uint8 returnCode;
        uint64 vaultIndex;
    };
    struct OpenVault_locals
    {
        AuditorIndexOf_input audIn;
        AuditorIndexOf_output audOut;
        SeatOf_input seatIn;
        SeatOf_output seatOut;
        OpenCase_input caseIn;
        OpenCase_output caseOut;
        Vault v;
        sint64 slot;
        sint64 maxMatch;
        uint64 i;
        QSHIELDLogger log;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(OpenVault)
    {
        locals.maxMatch = (sint64)div((uint64)qpi.invocationReward() * (uint64)state.get().params.get(QSHIELD_P_MATCH_PCT),
            (uint64)(100 - state.get().params.get(QSHIELD_P_MATCH_PCT)));
        if (qpi.invocationReward() <= 0 || qpi.invocationReward() > QSHIELD_MAX_QU
            || input.matchRequested < 0 || input.matchRequested > locals.maxMatch
            || input.sourceHash == NULL_ID
            || input.deadlineEpochs == 0 || (sint64)input.deadlineEpochs > state.get().params.get(QSHIELD_P_MAX_DEADLINE))
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            output.returnCode = QSHIELD_ERR_INVALID;
            return;
        }
        locals.audIn.who = input.auditor;
        CALL(AuditorIndexOf, locals.audIn, locals.audOut);
        locals.seatIn.who = input.auditor;
        CALL(SeatOf, locals.seatIn, locals.seatOut);
        if (locals.audOut.index < 0 || input.auditor == qpi.invocator() || locals.seatOut.seat >= 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
            output.returnCode = QSHIELD_ERR_CONFLICT;
            return;
        }
        locals.slot = -1;
        for (locals.i = 0; locals.i < QSHIELD_MAX_VAULTS && locals.slot < 0; locals.i++)
        {
            locals.v = state.get().vaults.get(locals.i);
            if (locals.v.status == QSHIELD_VAULT_FREE
                || ((locals.v.status == QSHIELD_VAULT_ACCEPTED || locals.v.status == QSHIELD_VAULT_FAILED || locals.v.status == QSHIELD_VAULT_CANCELLED)
                    && (uint32)locals.v.closedEpoch + QSHIELD_REUSE_EPOCHS <= (uint32)qpi.epoch()))
            {
                locals.slot = (sint64)locals.i;
            }
        }
        if (locals.slot < 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
            output.returnCode = QSHIELD_ERR_CAPACITY;
            return;
        }
        setMemory(locals.v, 0);
        locals.v.team = qpi.invocator();
        locals.v.auditor = input.auditor;
        locals.v.sourceHash = input.sourceHash;
        locals.v.scopeHash = input.scopeHash;
        locals.v.teamFunds = qpi.invocationReward();
        locals.v.matchRequested = input.matchRequested;
        locals.v.deadlineEpochs = input.deadlineEpochs;
        locals.v.openedEpoch = qpi.epoch();
        locals.v.status = QSHIELD_VAULT_APPROVED;
        if (input.matchRequested > 0)
        {
            locals.caseIn.kind = QSHIELD_CASE_MATCH;
            locals.caseIn.ref = (uint32)locals.slot;
            locals.caseIn.hashA = input.sourceHash;
            locals.caseIn.contractIndex = 0;
            CALL(OpenCase, locals.caseIn, locals.caseOut);
            if (locals.caseOut.caseIndex < 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
                output.returnCode = QSHIELD_ERR_CAPACITY;
                return;
            }
            locals.v.caseIndex = (uint32)locals.caseOut.caseIndex;
            locals.v.status = QSHIELD_VAULT_OPEN;
        }
        state.mut().vaults.set((uint64)locals.slot, locals.v);
        state.mut().totalEscrow += qpi.invocationReward();

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_VAULT_OPENED;
        locals.log.refId = (uint64)locals.slot;
        locals.log.actor = qpi.invocator();
        locals.log.amount = qpi.invocationReward();
        LOG_INFO(locals.log);
        output.vaultIndex = (uint64)locals.slot;
        output.returnCode = QSHIELD_OK;
    }

    // The team withdraws before the auditor accepts. Everything goes back where it came from.
    struct CancelVault_input
    {
        uint64 vaultIndex;
    };
    struct CancelVault_output
    {
        uint8 returnCode;
    };
    struct CancelVault_locals
    {
        Vault v;
        Case c;
        RefundVault_input refundIn;
        RefundVault_output refundOut;
        QSHIELDLogger log;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(CancelVault)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        if (input.vaultIndex >= QSHIELD_MAX_VAULTS)
        {
            output.returnCode = QSHIELD_ERR_NOT_FOUND;
            return;
        }
        locals.v = state.get().vaults.get(input.vaultIndex);
        if (!(locals.v.team == qpi.invocator()))
        {
            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;
            return;
        }
        if (locals.v.status != QSHIELD_VAULT_OPEN && locals.v.status != QSHIELD_VAULT_APPROVED)
        {
            output.returnCode = QSHIELD_ERR_WRONG_STATE;
            return;
        }
        if (locals.v.status == QSHIELD_VAULT_OPEN)
        {
            locals.c = state.get().cases.get(locals.v.caseIndex);
            locals.c.status = QSHIELD_CASE_REJECTED;
            locals.c.closedEpoch = qpi.epoch();
            state.mut().cases.set(locals.v.caseIndex, locals.c);
        }
        locals.refundIn.vaultIndex = input.vaultIndex;
        CALL(RefundVault, locals.refundIn, locals.refundOut);
        locals.v = state.get().vaults.get(input.vaultIndex);
        locals.v.status = QSHIELD_VAULT_CANCELLED;
        locals.v.closedEpoch = qpi.epoch();
        state.mut().vaults.set(input.vaultIndex, locals.v);

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_VAULT_CANCELLED;
        locals.log.refId = input.vaultIndex;
        locals.log.actor = qpi.invocator();
        locals.log.amount = 0;
        LOG_INFO(locals.log);
        output.returnCode = QSHIELD_OK;
    }

    // The named auditor accepts: its bond is locked, the upfront share is paid and the deadline starts.
    struct AcceptEngagement_input
    {
        uint64 vaultIndex;
    };
    struct AcceptEngagement_output
    {
        uint8 returnCode;
    };
    struct AcceptEngagement_locals
    {
        Vault v;
        Auditor a;
        AuditorIndexOf_input audIn;
        AuditorIndexOf_output audOut;
        SeatOf_input seatIn;
        SeatOf_output seatOut;
        PayFromVault_input payIn;
        PayFromVault_output payOut;
        sint64 total;
        sint64 bond;
        QSHIELDLogger log;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(AcceptEngagement)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        if (input.vaultIndex >= QSHIELD_MAX_VAULTS)
        {
            output.returnCode = QSHIELD_ERR_NOT_FOUND;
            return;
        }
        locals.v = state.get().vaults.get(input.vaultIndex);
        if (!(locals.v.auditor == qpi.invocator()) || locals.v.status == QSHIELD_VAULT_FREE)
        {
            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;
            return;
        }
        if (locals.v.status != QSHIELD_VAULT_APPROVED)
        {
            output.returnCode = QSHIELD_ERR_WRONG_STATE;
            return;
        }
        locals.seatIn.who = qpi.invocator();
        CALL(SeatOf, locals.seatIn, locals.seatOut);
        if (locals.seatOut.seat >= 0)
        {
            output.returnCode = QSHIELD_ERR_CONFLICT;
            return;
        }
        locals.audIn.who = qpi.invocator();
        CALL(AuditorIndexOf, locals.audIn, locals.audOut);
        locals.a = state.get().auditors.get((uint64)locals.audOut.index);
        locals.total = locals.v.teamFunds + locals.v.poolFunds;
        locals.bond = (sint64)div((uint64)locals.total * (uint64)state.get().params.get(QSHIELD_P_BOND_PCT), 100ULL);
        if (locals.a.freeBond < locals.bond)
        {
            output.returnCode = QSHIELD_ERR_INSUFFICIENT;
            return;
        }
        locals.a.freeBond -= locals.bond;
        locals.a.lockedBond += locals.bond;
        state.mut().auditors.set((uint64)locals.audOut.index, locals.a);
        locals.v.lockedBond = locals.bond;
        locals.v.poolShareBps = div((uint64)locals.v.poolFunds * 10000ULL, (uint64)locals.total);
        locals.v.deadlineEpoch = (uint16)(qpi.epoch() + locals.v.deadlineEpochs);
        locals.v.status = QSHIELD_VAULT_ENGAGED;
        state.mut().vaults.set(input.vaultIndex, locals.v);

        locals.payIn.vaultIndex = input.vaultIndex;
        locals.payIn.amount = (sint64)div((uint64)locals.total * (uint64)state.get().params.get(QSHIELD_P_UPFRONT_PCT), 100ULL);
        locals.payIn.to = qpi.invocator();
        CALL(PayFromVault, locals.payIn, locals.payOut);

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_VAULT_ENGAGED;
        locals.log.refId = input.vaultIndex;
        locals.log.actor = qpi.invocator();
        locals.log.amount = locals.payIn.amount;
        LOG_INFO(locals.log);
        output.returnCode = QSHIELD_OK;
    }

    // The auditor posts the report hash and the hash of the fixed source; the council reviews it.
    struct SubmitReport_input
    {
        uint64 vaultIndex;
        id reportHash;
        id finalHash;
    };
    struct SubmitReport_output
    {
        uint8 returnCode;
    };
    struct SubmitReport_locals
    {
        Vault v;
        OpenCase_input caseIn;
        OpenCase_output caseOut;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(SubmitReport)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        if (input.vaultIndex >= QSHIELD_MAX_VAULTS)
        {
            output.returnCode = QSHIELD_ERR_NOT_FOUND;
            return;
        }
        locals.v = state.get().vaults.get(input.vaultIndex);
        if (!(locals.v.auditor == qpi.invocator()) || locals.v.status == QSHIELD_VAULT_FREE)
        {
            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;
            return;
        }
        if (locals.v.status != QSHIELD_VAULT_ENGAGED || qpi.epoch() > locals.v.deadlineEpoch)
        {
            output.returnCode = QSHIELD_ERR_WRONG_STATE;
            return;
        }
        if (input.reportHash == NULL_ID || input.finalHash == NULL_ID)
        {
            output.returnCode = QSHIELD_ERR_INVALID;
            return;
        }
        locals.caseIn.kind = QSHIELD_CASE_REPORT;
        locals.caseIn.ref = (uint32)input.vaultIndex;
        locals.caseIn.hashA = input.finalHash;
        locals.caseIn.contractIndex = 0;
        CALL(OpenCase, locals.caseIn, locals.caseOut);
        if (locals.caseOut.caseIndex < 0)
        {
            output.returnCode = QSHIELD_ERR_CAPACITY;
            return;
        }
        locals.v.reportHash = input.reportHash;
        locals.v.finalHash = input.finalHash;
        locals.v.caseIndex = (uint32)locals.caseOut.caseIndex;
        locals.v.status = QSHIELD_VAULT_REPORTED;
        state.mut().vaults.set(input.vaultIndex, locals.v);
        output.returnCode = QSHIELD_OK;
    }

    // Anyone can close an engagement whose deadline passed without a report: refunds and slash.
    struct ExpireVault_input
    {
        uint64 vaultIndex;
    };
    struct ExpireVault_output
    {
        uint8 returnCode;
    };
    struct ExpireVault_locals
    {
        Vault v;
        Auditor a;
        AuditorIndexOf_input audIn;
        AuditorIndexOf_output audOut;
        RefundVault_input refundIn;
        RefundVault_output refundOut;
        AddToPool_input addIn;
        AddToPool_output addOut;
        sint64 slash;
        QSHIELDLogger log;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(ExpireVault)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        if (input.vaultIndex >= QSHIELD_MAX_VAULTS)
        {
            output.returnCode = QSHIELD_ERR_NOT_FOUND;
            return;
        }
        locals.v = state.get().vaults.get(input.vaultIndex);
        if (locals.v.status != QSHIELD_VAULT_ENGAGED || qpi.epoch() <= locals.v.deadlineEpoch)
        {
            output.returnCode = QSHIELD_ERR_WRONG_STATE;
            return;
        }
        locals.refundIn.vaultIndex = input.vaultIndex;
        CALL(RefundVault, locals.refundIn, locals.refundOut);
        locals.v = state.get().vaults.get(input.vaultIndex);
        locals.audIn.who = locals.v.auditor;
        CALL(AuditorIndexOf, locals.audIn, locals.audOut);
        locals.a = state.get().auditors.get((uint64)locals.audOut.index);
        locals.slash = (sint64)div((uint64)locals.v.lockedBond * (uint64)state.get().params.get(QSHIELD_P_SLASH_PCT), 100ULL);
        locals.a.lockedBond -= locals.v.lockedBond;
        locals.a.freeBond += locals.v.lockedBond - locals.slash;
        locals.a.failed += 1;
        state.mut().auditors.set((uint64)locals.audOut.index, locals.a);
        state.mut().totalBonds -= locals.slash;
        locals.addIn.amount = locals.slash;
        CALL(AddToPool, locals.addIn, locals.addOut);
        locals.v.lockedBond = 0;
        locals.v.status = QSHIELD_VAULT_FAILED;
        locals.v.closedEpoch = qpi.epoch();
        state.mut().vaults.set(input.vaultIndex, locals.v);

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_VAULT_FAILED;
        locals.log.refId = input.vaultIndex;
        locals.log.actor = locals.v.auditor;
        locals.log.amount = locals.slash;
        LOG_INFO(locals.log);
        output.returnCode = QSHIELD_OK;
    }

    // ------------------------------------------------------------------------
    // Bounty claims
    // ------------------------------------------------------------------------

    // A whitehat commits a report hash against a covered contract. The QU sent must cover the deposit.
    struct CommitClaim_input
    {
        uint32 contractIndex;
        id reportHash;
    };
    struct CommitClaim_output
    {
        uint8 returnCode;
        uint64 claimIndex;
    };
    struct CommitClaim_locals
    {
        CoverageByContract_input byContractIn;
        CoverageByContract_output byContractOut;
        SeatOf_input seatIn;
        SeatOf_output seatOut;
        OpenCase_input caseIn;
        OpenCase_output caseOut;
        Claim cl;
        sint64 deposit;
        sint64 slot;
        uint64 i;
        QSHIELDLogger log;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(CommitClaim)
    {
        locals.deposit = state.get().params.get(QSHIELD_P_CLAIM_DEPOSIT);
        if (input.reportHash == NULL_ID || qpi.invocationReward() < locals.deposit)
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            output.returnCode = QSHIELD_ERR_INVALID;
            return;
        }
        locals.byContractIn.contractIndex = input.contractIndex;
        CALL(CoverageByContract, locals.byContractIn, locals.byContractOut);
        if (locals.byContractOut.index < 0 || state.get().coverage.get((uint64)locals.byContractOut.index).level == 0)
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            output.returnCode = QSHIELD_ERR_NOT_FOUND;
            return;
        }
        locals.seatIn.who = qpi.invocator();
        CALL(SeatOf, locals.seatIn, locals.seatOut);
        if (locals.seatOut.seat >= 0)
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            output.returnCode = QSHIELD_ERR_CONFLICT;
            return;
        }
        locals.slot = -1;
        for (locals.i = 0; locals.i < QSHIELD_MAX_CLAIMS && locals.slot < 0; locals.i++)
        {
            locals.cl = state.get().claims.get(locals.i);
            if (locals.cl.status == QSHIELD_CLAIM_FREE
                || ((locals.cl.status == QSHIELD_CLAIM_REJECTED || (locals.cl.status == QSHIELD_CLAIM_PAID && locals.cl.owed == 0))
                    && (uint32)locals.cl.closedEpoch + QSHIELD_REUSE_EPOCHS <= (uint32)qpi.epoch()))
            {
                locals.slot = (sint64)locals.i;
            }
        }
        if (locals.slot >= 0)
        {
            locals.caseIn.kind = QSHIELD_CASE_CLAIM;
            locals.caseIn.ref = (uint32)locals.slot;
            locals.caseIn.hashA = input.reportHash;
            locals.caseIn.contractIndex = input.contractIndex;
            CALL(OpenCase, locals.caseIn, locals.caseOut);
        }
        if (locals.slot < 0 || locals.caseOut.caseIndex < 0)
        {
            if (qpi.invocationReward() > 0)
            {
                qpi.transfer(qpi.invocator(), qpi.invocationReward());
            }
            output.returnCode = QSHIELD_ERR_CAPACITY;
            return;
        }
        if (qpi.invocationReward() > locals.deposit)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward() - locals.deposit);
        }
        setMemory(locals.cl, 0);
        locals.cl.claimant = qpi.invocator();
        locals.cl.reportHash = input.reportHash;
        locals.cl.deposit = locals.deposit;
        locals.cl.coverageIndex = (uint32)locals.byContractOut.index;
        locals.cl.caseIndex = (uint32)locals.caseOut.caseIndex;
        locals.cl.contractIndex = input.contractIndex;
        locals.cl.openedEpoch = qpi.epoch();
        locals.cl.status = QSHIELD_CLAIM_OPEN;
        state.mut().claims.set((uint64)locals.slot, locals.cl);
        state.mut().totalDeposits += locals.deposit;

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_CLAIM_COMMITTED;
        locals.log.refId = (uint64)locals.slot;
        locals.log.actor = qpi.invocator();
        locals.log.amount = locals.deposit;
        LOG_INFO(locals.log);
        output.claimIndex = (uint64)locals.slot;
        output.returnCode = QSHIELD_OK;
    }

    // Collects what an approved claim is still owed, once the pool has it.
    struct CollectClaim_input
    {
        uint64 claimIndex;
    };
    struct CollectClaim_output
    {
        uint8 returnCode;
    };
    struct CollectClaim_locals
    {
        Claim cl;
        PayClaim_input payIn;
        PayClaim_output payOut;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(CollectClaim)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        if (input.claimIndex >= QSHIELD_MAX_CLAIMS)
        {
            output.returnCode = QSHIELD_ERR_NOT_FOUND;
            return;
        }
        locals.cl = state.get().claims.get(input.claimIndex);
        if (locals.cl.status != QSHIELD_CLAIM_PAID || locals.cl.owed <= 0)
        {
            output.returnCode = QSHIELD_ERR_WRONG_STATE;
            return;
        }
        locals.payIn.claimIndex = input.claimIndex;
        CALL(PayClaim, locals.payIn, locals.payOut);
        output.returnCode = QSHIELD_OK;
    }

    // ------------------------------------------------------------------------
    // Review council
    // ------------------------------------------------------------------------

    // A member votes on a case. Claim approvals carry a severity (1 low .. 4 critical).
    // A member may change its vote while the case is open; the fee is paid only for the first vote.
    struct VoteCase_input
    {
        uint64 caseIndex;
        bit approve;
        uint8 severity;
    };
    struct VoteCase_output
    {
        uint8 returnCode;
    };
    struct VoteCase_locals
    {
        SeatOf_input seatIn;
        SeatOf_output seatOut;
        CheckCase_input checkIn;
        CheckCase_output checkOut;
        Case c;
        Vault v;
        Claim cl;
        uint8 bitMask;
        bit firstVote;
        sint64 fee;
        QSHIELDLogger log;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(VoteCase)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        locals.seatIn.who = qpi.invocator();
        CALL(SeatOf, locals.seatIn, locals.seatOut);
        if (locals.seatOut.seat < 0)
        {
            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;
            return;
        }
        if (input.caseIndex >= QSHIELD_MAX_CASES)
        {
            output.returnCode = QSHIELD_ERR_NOT_FOUND;
            return;
        }
        locals.c = state.get().cases.get(input.caseIndex);
        if (locals.c.status != QSHIELD_CASE_OPEN)
        {
            output.returnCode = QSHIELD_ERR_WRONG_STATE;
            return;
        }
        locals.bitMask = (uint8)(1 << locals.seatOut.seat);
        if (locals.c.recusedMask & locals.bitMask)
        {
            output.returnCode = QSHIELD_ERR_CONFLICT;
            return;
        }
        // nobody judges their own vault or claim, even if seated after it was opened
        if (locals.c.kind == QSHIELD_CASE_MATCH || locals.c.kind == QSHIELD_CASE_REPORT)
        {
            locals.v = state.get().vaults.get(locals.c.ref);
            if (locals.v.team == qpi.invocator() || locals.v.auditor == qpi.invocator())
            {
                output.returnCode = QSHIELD_ERR_CONFLICT;
                return;
            }
        }
        if (locals.c.kind == QSHIELD_CASE_CLAIM)
        {
            locals.cl = state.get().claims.get(locals.c.ref);
            if (locals.cl.claimant == qpi.invocator())
            {
                output.returnCode = QSHIELD_ERR_CONFLICT;
                return;
            }
        }
        if (locals.c.kind == QSHIELD_CASE_CLAIM && input.approve && (input.severity < 1 || input.severity > 4))
        {
            output.returnCode = QSHIELD_ERR_INVALID;
            return;
        }
        locals.firstVote = !((locals.c.yesMask | locals.c.noMask) & locals.bitMask);
        locals.c.yesMask = (uint8)(locals.c.yesMask & ~locals.bitMask);
        locals.c.noMask = (uint8)(locals.c.noMask & ~locals.bitMask);
        if (input.approve)
        {
            locals.c.yesMask = (uint8)(locals.c.yesMask | locals.bitMask);
            locals.c.severities.set((uint64)locals.seatOut.seat, input.severity);
        }
        else
        {
            locals.c.noMask = (uint8)(locals.c.noMask | locals.bitMask);
        }
        state.mut().cases.set(input.caseIndex, locals.c);

        locals.fee = state.get().params.get(QSHIELD_P_VOTE_FEE);
        if (locals.firstVote && locals.fee > 0 && state.get().opsBalance >= locals.fee)
        {
            state.mut().opsBalance -= locals.fee;
            qpi.transfer(qpi.invocator(), locals.fee);
        }

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_CASE_VOTE;
        locals.log.refId = input.caseIndex;
        locals.log.actor = qpi.invocator();
        locals.log.amount = input.approve ? 1 : 0;
        LOG_INFO(locals.log);

        locals.checkIn.caseIndex = input.caseIndex;
        CALL(CheckCase, locals.checkIn, locals.checkOut);
        output.returnCode = QSHIELD_OK;
    }

    // A member steps aside from a case (it wrote, audited or holds a stake in the contract). Recorded on-chain.
    struct Recuse_input
    {
        uint64 caseIndex;
    };
    struct Recuse_output
    {
        uint8 returnCode;
    };
    struct Recuse_locals
    {
        SeatOf_input seatIn;
        SeatOf_output seatOut;
        CheckCase_input checkIn;
        CheckCase_output checkOut;
        Case c;
        uint8 bitMask;
        QSHIELDLogger log;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(Recuse)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        locals.seatIn.who = qpi.invocator();
        CALL(SeatOf, locals.seatIn, locals.seatOut);
        if (locals.seatOut.seat < 0)
        {
            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;
            return;
        }
        if (input.caseIndex >= QSHIELD_MAX_CASES)
        {
            output.returnCode = QSHIELD_ERR_NOT_FOUND;
            return;
        }
        locals.c = state.get().cases.get(input.caseIndex);
        if (locals.c.status != QSHIELD_CASE_OPEN)
        {
            output.returnCode = QSHIELD_ERR_WRONG_STATE;
            return;
        }
        locals.bitMask = (uint8)(1 << locals.seatOut.seat);
        locals.c.recusedMask = (uint8)(locals.c.recusedMask | locals.bitMask);
        locals.c.yesMask = (uint8)(locals.c.yesMask & ~locals.bitMask);
        locals.c.noMask = (uint8)(locals.c.noMask & ~locals.bitMask);
        state.mut().cases.set(input.caseIndex, locals.c);

        locals.log._contractIndex = SELF_INDEX;
        locals.log._type = QSHIELD_LOG_CASE_RECUSAL;
        locals.log.refId = input.caseIndex;
        locals.log.actor = qpi.invocator();
        locals.log.amount = 0;
        LOG_INFO(locals.log);

        locals.checkIn.caseIndex = input.caseIndex;
        CALL(CheckCase, locals.checkIn, locals.checkOut);
        output.returnCode = QSHIELD_OK;
    }

    // A member proposes a coverage action: LINK, UPGRADE or CORE_REVIEWED. The proposer's yes vote is counted.
    struct ProposeAction_input
    {
        id hash;
        uint32 contractIndex;
        uint8 kind;
    };
    struct ProposeAction_output
    {
        uint8 returnCode;
        uint64 caseIndex;
    };
    struct ProposeAction_locals
    {
        SeatOf_input seatIn;
        SeatOf_output seatOut;
        CoverageByHash_input byHashIn;
        CoverageByHash_output byHashOut;
        CoverageByContract_input byContractIn;
        CoverageByContract_output byContractOut;
        OpenCase_input caseIn;
        OpenCase_output caseOut;
        CheckCase_input checkIn;
        CheckCase_output checkOut;
        Case c;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(ProposeAction)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        locals.seatIn.who = qpi.invocator();
        CALL(SeatOf, locals.seatIn, locals.seatOut);
        if (locals.seatOut.seat < 0)
        {
            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;
            return;
        }
        if (input.hash == NULL_ID)
        {
            output.returnCode = QSHIELD_ERR_INVALID;
            return;
        }
        if (input.kind == QSHIELD_CASE_LINK)
        {
            locals.byHashIn.hash = input.hash;
            CALL(CoverageByHash, locals.byHashIn, locals.byHashOut);
            if (input.contractIndex == 0 || locals.byHashOut.index < 0)
            {
                output.returnCode = QSHIELD_ERR_INVALID;
                return;
            }
        }
        else if (input.kind == QSHIELD_CASE_UPGRADE)
        {
            locals.byContractIn.contractIndex = input.contractIndex;
            CALL(CoverageByContract, locals.byContractIn, locals.byContractOut);
            if (locals.byContractOut.index < 0)
            {
                output.returnCode = QSHIELD_ERR_INVALID;
                return;
            }
        }
        else if (input.kind != QSHIELD_CASE_CORE_REVIEWED)
        {
            output.returnCode = QSHIELD_ERR_INVALID;
            return;
        }
        locals.caseIn.kind = input.kind;
        locals.caseIn.hashA = input.hash;
        locals.caseIn.ref = 0;
        locals.caseIn.contractIndex = input.contractIndex;
        CALL(OpenCase, locals.caseIn, locals.caseOut);
        if (locals.caseOut.caseIndex < 0)
        {
            output.returnCode = QSHIELD_ERR_CAPACITY;
            return;
        }
        locals.c = state.get().cases.get((uint64)locals.caseOut.caseIndex);
        locals.c.yesMask = (uint8)(1 << locals.seatOut.seat);
        state.mut().cases.set((uint64)locals.caseOut.caseIndex, locals.c);
        locals.checkIn.caseIndex = (uint64)locals.caseOut.caseIndex;
        CALL(CheckCase, locals.checkIn, locals.checkOut);
        output.caseIndex = (uint64)locals.caseOut.caseIndex;
        output.returnCode = QSHIELD_OK;
    }

    // ------------------------------------------------------------------------
    // Computor governance
    // ------------------------------------------------------------------------

    // A current computor proposes a change. Proposals last until the end of the epoch.
    struct ComputorPropose_input
    {
        id who;
        sint64 value;
        uint32 index;
        uint8 kind;
    };
    struct ComputorPropose_output
    {
        uint8 returnCode;
        uint64 proposalIndex;
    };
    struct ComputorPropose_locals
    {
        ComputorIndexOf_input compIn;
        ComputorIndexOf_output compOut;
        SeatOf_input seatIn;
        SeatOf_output seatOut;
        ParamInBounds_input boundsIn;
        ParamInBounds_output boundsOut;
        CProposal p;
        sint64 slot;
        uint64 i;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(ComputorPropose)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        locals.compIn.who = qpi.invocator();
        CALL(ComputorIndexOf, locals.compIn, locals.compOut);
        if (locals.compOut.index < 0)
        {
            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;
            return;
        }
        if (input.kind == QSHIELD_CP_SEAT)
        {
            locals.seatIn.who = input.who;
            CALL(SeatOf, locals.seatIn, locals.seatOut);
            if (input.index >= QSHIELD_COUNCIL_SEATS || (locals.seatOut.seat >= 0 && (uint32)locals.seatOut.seat != input.index))
            {
                output.returnCode = QSHIELD_ERR_INVALID;
                return;
            }
        }
        else if (input.kind == QSHIELD_CP_PARAM)
        {
            locals.boundsIn.param = input.index;
            locals.boundsIn.value = input.value;
            CALL(ParamInBounds, locals.boundsIn, locals.boundsOut);
            if (!locals.boundsOut.ok)
            {
                output.returnCode = QSHIELD_ERR_INVALID;
                return;
            }
        }
        else if (input.kind == QSHIELD_CP_PAY_CLAIM)
        {
            if (input.index >= QSHIELD_MAX_CLAIMS || state.get().claims.get(input.index).status != QSHIELD_CLAIM_ESCALATED)
            {
                output.returnCode = QSHIELD_ERR_INVALID;
                return;
            }
        }
        else
        {
            output.returnCode = QSHIELD_ERR_INVALID;
            return;
        }
        locals.slot = -1;
        for (locals.i = 0; locals.i < QSHIELD_MAX_CPROPOSALS; locals.i++)
        {
            locals.p = state.get().cproposals.get(locals.i);
            if (locals.p.used && locals.p.epoch == qpi.epoch() && (sint64)locals.p.proposer == locals.compOut.index)
            {
                output.returnCode = QSHIELD_ERR_CONFLICT; // one proposal per computor per epoch
                return;
            }
            if (locals.slot < 0 && (!locals.p.used || locals.p.epoch != qpi.epoch()))
            {
                locals.slot = (sint64)locals.i;
            }
        }
        if (locals.slot < 0)
        {
            output.returnCode = QSHIELD_ERR_CAPACITY;
            return;
        }
        setMemory(locals.p, 0);
        locals.p.used = 1;
        locals.p.kind = input.kind;
        locals.p.index = input.index;
        locals.p.value = input.value;
        locals.p.who = input.who;
        locals.p.proposer = (uint16)locals.compOut.index;
        locals.p.epoch = qpi.epoch();
        state.mut().cproposals.set((uint64)locals.slot, locals.p);
        output.proposalIndex = (uint64)locals.slot;
        output.returnCode = QSHIELD_OK;
    }

    struct ComputorVote_input
    {
        uint64 proposalIndex;
        bit approve;
    };
    struct ComputorVote_output
    {
        uint8 returnCode;
    };
    struct ComputorVote_locals
    {
        ComputorIndexOf_input compIn;
        ComputorIndexOf_output compOut;
        CProposal p;
        uint8 prev;
    };
    PUBLIC_PROCEDURE_WITH_LOCALS(ComputorVote)
    {
        if (qpi.invocationReward() > 0)
        {
            qpi.transfer(qpi.invocator(), qpi.invocationReward());
        }
        locals.compIn.who = qpi.invocator();
        CALL(ComputorIndexOf, locals.compIn, locals.compOut);
        if (locals.compOut.index < 0)
        {
            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;
            return;
        }
        if (input.proposalIndex >= QSHIELD_MAX_CPROPOSALS)
        {
            output.returnCode = QSHIELD_ERR_NOT_FOUND;
            return;
        }
        locals.p = state.get().cproposals.get(input.proposalIndex);
        if (!locals.p.used || locals.p.epoch != qpi.epoch())
        {
            output.returnCode = QSHIELD_ERR_WRONG_STATE;
            return;
        }
        locals.prev = locals.p.votes.get((uint64)locals.compOut.index);
        if (locals.prev == 1)
        {
            locals.p.yes -= 1;
        }
        if (locals.prev == 2)
        {
            locals.p.no -= 1;
        }
        if (input.approve)
        {
            locals.p.yes += 1;
            locals.p.votes.set((uint64)locals.compOut.index, 1);
        }
        else
        {
            locals.p.no += 1;
            locals.p.votes.set((uint64)locals.compOut.index, 2);
        }
        state.mut().cproposals.set(input.proposalIndex, locals.p);
        output.returnCode = QSHIELD_OK;
    }

    // Applies one accepted computor proposal (re-checked: state may have changed since it was made).
    struct ApplyCProposal_input
    {
        uint64 proposalIndex;
    };
    struct ApplyCProposal_output
    {
    };
    struct ApplyCProposal_locals
    {
        CProposal p;
        Case c;
        Claim cl;
        SeatOf_input seatIn;
        SeatOf_output seatOut;
        ParamInBounds_input boundsIn;
        ParamInBounds_output boundsOut;
        PayClaim_input payIn;
        PayClaim_output payOut;
        CheckCase_input checkIn;
        CheckCase_output checkOut;
        uint64 i;
        uint8 bitMask;
        QSHIELDLogger log;
    };
    PRIVATE_PROCEDURE_WITH_LOCALS(ApplyCProposal)
    {
        locals.p = state.get().cproposals.get(input.proposalIndex);
        locals.log._contractIndex = SELF_INDEX;
        locals.log.refId = locals.p.index;
        locals.log.actor = locals.p.who;
        locals.log.amount = locals.p.value;
        if (locals.p.kind == QSHIELD_CP_SEAT)
        {
            locals.seatIn.who = locals.p.who;
            CALL(SeatOf, locals.seatIn, locals.seatOut);
            if (locals.p.index >= QSHIELD_COUNCIL_SEATS || (locals.seatOut.seat >= 0 && (uint32)locals.seatOut.seat != locals.p.index))
            {
                return;
            }
            state.mut().council.set(locals.p.index, locals.p.who);
            // the seat's votes and recusals on open cases belonged to the previous member
            locals.bitMask = (uint8)(1 << locals.p.index);
            for (locals.i = 0; locals.i < QSHIELD_MAX_CASES; locals.i++)
            {
                locals.c = state.get().cases.get(locals.i);
                if (locals.c.status == QSHIELD_CASE_OPEN)
                {
                    locals.c.yesMask = (uint8)(locals.c.yesMask & ~locals.bitMask);
                    locals.c.noMask = (uint8)(locals.c.noMask & ~locals.bitMask);
                    locals.c.recusedMask = (uint8)(locals.c.recusedMask & ~locals.bitMask);
                    state.mut().cases.set(locals.i, locals.c);
                }
            }
            // a smaller council may now have a majority on open cases
            for (locals.i = 0; locals.i < QSHIELD_MAX_CASES; locals.i++)
            {
                if (state.get().cases.get(locals.i).status == QSHIELD_CASE_OPEN)
                {
                    locals.checkIn.caseIndex = locals.i;
                    CALL(CheckCase, locals.checkIn, locals.checkOut);
                }
            }
            locals.log._type = QSHIELD_LOG_SEAT;
            LOG_INFO(locals.log);
        }
        else if (locals.p.kind == QSHIELD_CP_PARAM)
        {
            locals.boundsIn.param = locals.p.index;
            locals.boundsIn.value = locals.p.value;
            CALL(ParamInBounds, locals.boundsIn, locals.boundsOut);
            if (!locals.boundsOut.ok)
            {
                return;
            }
            state.mut().params.set(locals.p.index, locals.p.value);
            locals.log._type = QSHIELD_LOG_PARAM;
            LOG_INFO(locals.log);
        }
        else if (locals.p.kind == QSHIELD_CP_PAY_CLAIM)
        {
            if (locals.p.index >= QSHIELD_MAX_CLAIMS || state.get().claims.get(locals.p.index).status != QSHIELD_CLAIM_ESCALATED)
            {
                return;
            }
            locals.payIn.claimIndex = locals.p.index;
            CALL(PayClaim, locals.payIn, locals.payOut);
        }
    }

    // ------------------------------------------------------------------------
    // Read-only functions
    // ------------------------------------------------------------------------

    struct GetInfo_input
    {
    };
    struct GetInfo_output
    {
        Array<sint64, 32> params;
        Array<id, 8> council;
        sint64 pool;
        sint64 poolAboveFloor;
        sint64 opsBalance;
        sint64 totalBonds;
        sint64 totalEscrow;
        sint64 totalDeposits;
        sint64 totalBurned;
        sint64 totalBountiesPaid;
        sint64 totalAuditPaid;
        uint64 auditorCount;
    };
    struct GetInfo_locals
    {
        PoolTotal_input totalIn;
        PoolTotal_output totalOut;
    };
    PUBLIC_FUNCTION_WITH_LOCALS(GetInfo)
    {
        CALL(PoolTotal, locals.totalIn, locals.totalOut);
        output.params = state.get().params;
        output.council = state.get().council;
        output.pool = locals.totalOut.total;
        output.poolAboveFloor = locals.totalOut.total - state.get().params.get(QSHIELD_P_FLOOR);
        if (output.poolAboveFloor < 0)
        {
            output.poolAboveFloor = 0;
        }
        output.opsBalance = state.get().opsBalance;
        output.totalBonds = state.get().totalBonds;
        output.totalEscrow = state.get().totalEscrow;
        output.totalDeposits = state.get().totalDeposits;
        output.totalBurned = state.get().totalBurned;
        output.totalBountiesPaid = state.get().totalBountiesPaid;
        output.totalAuditPaid = state.get().totalAuditPaid;
        output.auditorCount = state.get().auditorCount;
    }

    struct GetVault_input
    {
        uint64 vaultIndex;
    };
    struct GetVault_output
    {
        Vault vault;
    };
    PUBLIC_FUNCTION(GetVault)
    {
        if (input.vaultIndex < QSHIELD_MAX_VAULTS)
        {
            output.vault = state.get().vaults.get(input.vaultIndex);
        }
    }

    struct GetAuditor_input
    {
        id who;
    };
    struct GetAuditor_output
    {
        Auditor auditor;
        bit found;
    };
    struct GetAuditor_locals
    {
        AuditorIndexOf_input audIn;
        AuditorIndexOf_output audOut;
    };
    PUBLIC_FUNCTION_WITH_LOCALS(GetAuditor)
    {
        locals.audIn.who = input.who;
        CALL(AuditorIndexOf, locals.audIn, locals.audOut);
        output.found = (locals.audOut.index >= 0);
        if (output.found)
        {
            output.auditor = state.get().auditors.get((uint64)locals.audOut.index);
        }
    }

    // Coverage by source hash, or by deployed contract index when the hash is NULL_ID.
    struct GetCoverage_input
    {
        id sourceHash;
        uint32 contractIndex;
    };
    struct GetCoverage_output
    {
        Coverage coverage;
        sint64 cap;
        bit found;
    };
    struct GetCoverage_locals
    {
        CoverageByHash_input byHashIn;
        CoverageByHash_output byHashOut;
        CoverageByContract_input byContractIn;
        CoverageByContract_output byContractOut;
        CapOf_input capIn;
        CapOf_output capOut;
        sint64 idx;
    };
    PUBLIC_FUNCTION_WITH_LOCALS(GetCoverage)
    {
        if (input.sourceHash == NULL_ID)
        {
            locals.byContractIn.contractIndex = input.contractIndex;
            CALL(CoverageByContract, locals.byContractIn, locals.byContractOut);
            locals.idx = locals.byContractOut.index;
        }
        else
        {
            locals.byHashIn.hash = input.sourceHash;
            CALL(CoverageByHash, locals.byHashIn, locals.byHashOut);
            locals.idx = locals.byHashOut.index;
        }
        output.found = (locals.idx >= 0);
        if (output.found)
        {
            output.coverage = state.get().coverage.get((uint64)locals.idx);
            locals.capIn.coverageIndex = (uint64)locals.idx;
            CALL(CapOf, locals.capIn, locals.capOut);
            output.cap = locals.capOut.cap;
        }
    }

    struct GetClaim_input
    {
        uint64 claimIndex;
    };
    struct GetClaim_output
    {
        Claim claim;
    };
    PUBLIC_FUNCTION(GetClaim)
    {
        if (input.claimIndex < QSHIELD_MAX_CLAIMS)
        {
            output.claim = state.get().claims.get(input.claimIndex);
        }
    }

    struct GetCase_input
    {
        uint64 caseIndex;
    };
    struct GetCase_output
    {
        Case c;
    };
    PUBLIC_FUNCTION(GetCase)
    {
        if (input.caseIndex < QSHIELD_MAX_CASES)
        {
            output.c = state.get().cases.get(input.caseIndex);
        }
    }

    struct GetComputorProposal_input
    {
        uint64 proposalIndex;
    };
    struct GetComputorProposal_output
    {
        id who;
        sint64 value;
        uint32 index;
        uint16 proposer;
        uint16 epoch;
        uint16 yes;
        uint16 no;
        uint8 kind;
        bit active;
    };
    struct GetComputorProposal_locals
    {
        CProposal p;
    };
    PUBLIC_FUNCTION_WITH_LOCALS(GetComputorProposal)
    {
        if (input.proposalIndex >= QSHIELD_MAX_CPROPOSALS)
        {
            return;
        }
        locals.p = state.get().cproposals.get(input.proposalIndex);
        output.who = locals.p.who;
        output.value = locals.p.value;
        output.index = locals.p.index;
        output.proposer = locals.p.proposer;
        output.epoch = locals.p.epoch;
        output.yes = locals.p.yes;
        output.no = locals.p.no;
        output.kind = locals.p.kind;
        output.active = (locals.p.used && locals.p.epoch == qpi.epoch());
    }

    REGISTER_USER_FUNCTIONS_AND_PROCEDURES()
    {
        REGISTER_USER_FUNCTION(GetInfo, 1);
        REGISTER_USER_FUNCTION(GetVault, 2);
        REGISTER_USER_FUNCTION(GetAuditor, 3);
        REGISTER_USER_FUNCTION(GetCoverage, 4);
        REGISTER_USER_FUNCTION(GetClaim, 5);
        REGISTER_USER_FUNCTION(GetCase, 6);
        REGISTER_USER_FUNCTION(GetComputorProposal, 7);

        REGISTER_USER_PROCEDURE(Donate, 1);
        REGISTER_USER_PROCEDURE(DonateOps, 2);
        REGISTER_USER_PROCEDURE(PostBond, 3);
        REGISTER_USER_PROCEDURE(WithdrawBond, 4);
        REGISTER_USER_PROCEDURE(OpenVault, 5);
        REGISTER_USER_PROCEDURE(CancelVault, 6);
        REGISTER_USER_PROCEDURE(AcceptEngagement, 7);
        REGISTER_USER_PROCEDURE(SubmitReport, 8);
        REGISTER_USER_PROCEDURE(ExpireVault, 9);
        REGISTER_USER_PROCEDURE(CommitClaim, 10);
        REGISTER_USER_PROCEDURE(CollectClaim, 11);
        REGISTER_USER_PROCEDURE(VoteCase, 12);
        REGISTER_USER_PROCEDURE(Recuse, 13);
        REGISTER_USER_PROCEDURE(ProposeAction, 14);
        REGISTER_USER_PROCEDURE(ComputorPropose, 15);
        REGISTER_USER_PROCEDURE(ComputorVote, 16);
    }

    INITIALIZE()
    {
        state.mut().params.set(QSHIELD_P_LIFESPAN, 52);
        state.mut().params.set(QSHIELD_P_FLOOR, 0);
        state.mut().params.set(QSHIELD_P_MATCH_PCT, 50);
        state.mut().params.set(QSHIELD_P_COUNCIL_CAP, 10000000000LL);
        state.mut().params.set(QSHIELD_P_CAP1, 1000000000LL);
        state.mut().params.set(QSHIELD_P_CAP2, 20000000000LL);
        state.mut().params.set(QSHIELD_P_CAP3, 50000000000LL);
        state.mut().params.set(QSHIELD_P_CLAIM_DEPOSIT, 10000000LL);
        state.mut().params.set(QSHIELD_P_BOND_PCT, 20);
        state.mut().params.set(QSHIELD_P_UPFRONT_PCT, 30);
        state.mut().params.set(QSHIELD_P_SLASH_PCT, 50);
        state.mut().params.set(QSHIELD_P_VOTE_FEE, 0);
        state.mut().params.set(QSHIELD_P_AUDITOR_FEE_PCT, 0);
        state.mut().params.set(QSHIELD_P_MIN_BOND, 100000000LL);
        state.mut().params.set(QSHIELD_P_SEV1, 5);
        state.mut().params.set(QSHIELD_P_SEV2, 15);
        state.mut().params.set(QSHIELD_P_SEV3, 40);
        state.mut().params.set(QSHIELD_P_SEV4, 100);
        state.mut().params.set(QSHIELD_P_MAX_DEADLINE, 13);
    }

    // END_EPOCH: apply accepted computor proposals, then burn lots past their lifespan.
    struct END_EPOCH_locals
    {
        ApplyCProposal_input applyIn;
        ApplyCProposal_output applyOut;
        CProposal p;
        Lot lot;
        uint64 i;
        uint32 total;
        QSHIELDLogger log;
    };
    END_EPOCH_WITH_LOCALS()
    {
        for (locals.i = 0; locals.i < QSHIELD_MAX_CPROPOSALS; locals.i++)
        {
            locals.p = state.get().cproposals.get(locals.i);
            if (locals.p.used && locals.p.epoch == qpi.epoch())
            {
                locals.total = (uint32)locals.p.yes + (uint32)locals.p.no;
                if (locals.total >= QUORUM && (uint32)locals.p.yes * 2 > locals.total)
                {
                    locals.applyIn.proposalIndex = locals.i;
                    CALL(ApplyCProposal, locals.applyIn, locals.applyOut);
                }
                locals.p.used = 0;
                state.mut().cproposals.set(locals.i, locals.p);
            }
        }
        for (locals.i = 0; locals.i < QSHIELD_MAX_LOTS; locals.i++)
        {
            locals.lot = state.get().lots.get(locals.i);
            // a lot from epoch E lives through epochs E .. E + lifespan - 1 and is burned at the end of the last one
            if (locals.lot.amount > 0 && (sint64)locals.lot.epoch + state.get().params.get(QSHIELD_P_LIFESPAN) <= (sint64)qpi.epoch() + 1)
            {
                qpi.burn(locals.lot.amount);
                state.mut().totalBurned += locals.lot.amount;
                locals.log._contractIndex = SELF_INDEX;
                locals.log._type = QSHIELD_LOG_BURN;
                locals.log.refId = locals.lot.epoch;
                locals.log.actor = NULL_ID;
                locals.log.amount = locals.lot.amount;
                LOG_INFO(locals.log);
                locals.lot.amount = 0;
                state.mut().lots.set(locals.i, locals.lot);
            }
        }
    }

    // QU sent outside a procedure (a plain transfer, a CCF payment, a donation from another contract) joins the pool.
    struct POST_INCOMING_TRANSFER_locals
    {
        AddToPool_input addIn;
        AddToPool_output addOut;
    };
    POST_INCOMING_TRANSFER_WITH_LOCALS()
    {
        if (input.amount <= 0 || input.type == TransferType::procedureTransaction
            || input.type == TransferType::procedureInvocationByOtherContract)
        {
            return;
        }
        locals.addIn.amount = input.amount;
        CALL(AddToPool, locals.addIn, locals.addOut);
    }
};
