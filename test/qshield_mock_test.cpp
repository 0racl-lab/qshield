// Native tests for QShield.h against mock_qpi.h.
#include <gtest/gtest.h>
#include <random>
#include "mock_qpi.h"
#include "../QShield.h"

typedef QSHIELD Q;

static const id TEAM = id(11, 1, 1, 1), AUDITOR = id(22, 2, 2, 2), AUDITOR2 = id(23, 2, 2, 2), WHITEHAT = id(33, 3, 3, 3),
                DONOR = id(44, 4, 4, 4), STRANGER = id(55, 5, 5, 5), TEAM2 = id(66, 6, 6, 6);
static id member(int i) { return id(900 + i, 9, 9, 9); }
static id computorId(int i) { return id(5000 + i, 7, 7, 7); }
static id hashOf(uint64 n) { return id(n, 0xABCD, 0, 1); }
static sint64 bal(const id& u) { return chain().balances[u]; }

static const sint64 QU_B = 1000000000LL; // 1 billion

struct H
{
    Q::StateData* s;
    ContractState<Q::StateData> cs;
    H()
    {
        chain() = MockChain();
        for (int i = 0; i < 676; i++) chain().computors[i] = computorId(i);
        s = (Q::StateData*)calloc(1, sizeof(Q::StateData));
        cs.s = s;
        QpiCtx q{NULL_ID, 0};
        Q::initialize(q, cs);
    }
    ~H() { free(s); }

#define P(NAME) \
    Q::NAME##_output NAME(const Q::NAME##_input& in, const id& user, sint64 amount = 0) \
    { \
        Q::NAME##_output out; memset(&out, 0xee, sizeof(out)); \
        chain().balances[user] -= amount; chain().balances[MOCK_CONTRACT_ID] += amount; \
        QpiCtx q{user, amount}; auto* l = (Q::NAME##_locals*)calloc(1, sizeof(Q::NAME##_locals)); Q::NAME(q, cs, in, out, *l); free(l); return out; \
    }
#define F(NAME) \
    Q::NAME##_output NAME(const Q::NAME##_input& in) \
    { \
        Q::NAME##_output out; memset(&out, 0, sizeof(out)); \
        QpiCtx q{NULL_ID, 0}; auto inCopy = in; auto* l = (Q::NAME##_locals*)calloc(1, sizeof(Q::NAME##_locals)); Q::NAME(q, cs, inCopy, out, *l); free(l); return out; \
    }
    P(Donate) P(DonateOps) P(PostBond) P(WithdrawBond) P(OpenVault) P(CancelVault) P(AcceptEngagement) P(SubmitReport)
    P(ExpireVault) P(CommitClaim) P(CollectClaim) P(VoteCase) P(Recuse) P(ProposeAction) P(ComputorPropose) P(ComputorVote)
    F(GetInfo) F(GetVault) F(GetAuditor) F(GetCoverage) F(GetClaim) F(GetCase) F(GetComputorProposal)
#undef P
#undef F

    void endEpoch() { QpiCtx q{NULL_ID, 0}; auto* l = (Q::END_EPOCH_locals*)calloc(1, sizeof(Q::END_EPOCH_locals)); Q::endEpoch(q, cs, *l); free(l); chain().epoch++; }
    void incoming(const id& from, sint64 amount, uint8 type)
    {
        chain().balances[from] -= amount; chain().balances[MOCK_CONTRACT_ID] += amount;
        QpiCtx q{NULL_ID, 0}; PostIncomingTransfer_input in{from, amount, type};
        auto* l = (Q::POST_INCOMING_TRANSFER_locals*)calloc(1, sizeof(Q::POST_INCOMING_TRANSFER_locals)); Q::postIncomingTransfer(q, cs, in, *l); free(l);
    }

    // ---- shortcuts ----
    sint64 pool() { return GetInfo({}).pool; }
    void seat(int n) { for (int i = 0; i < n; i++) s->council.set(i, member(i)); }
    void donate(sint64 amt) { EXPECT_EQ(Donate({}, DONOR, amt).returnCode, QSHIELD_OK); }
    void bond(const id& a, sint64 amt) { EXPECT_EQ(PostBond({}, a, amt).returnCode, QSHIELD_OK); }
    uint64 open(sint64 team, sint64 match, const id& aud = AUDITOR, uint64 src = 1, uint16 deadline = 4, const id& who = TEAM)
    {
        Q::OpenVault_input in{}; in.sourceHash = hashOf(src); in.scopeHash = hashOf(1000 + src); in.auditor = aud;
        in.matchRequested = match; in.deadlineEpochs = deadline;
        auto o = OpenVault(in, who, team); EXPECT_EQ(o.returnCode, QSHIELD_OK); return o.vaultIndex;
    }
    uint8 vote(int m, uint64 caseIndex, bool yes, uint8 sev = 0) { return VoteCase({caseIndex, yes, sev}, member(m)).returnCode; }
    void approveCase(uint64 caseIndex, int members = 2) { for (int i = 0; i < members; i++) vote(i, caseIndex, true, 4); }
    void rejectCase(uint64 caseIndex, int members = 2) { for (int i = 0; i < members; i++) vote(i, caseIndex, false); }
    Q::Vault vault(uint64 i) { return GetVault({i}).vault; }
    Q::Auditor auditor(const id& a) { return GetAuditor({a}).auditor; }
    Q::Claim claim(uint64 i) { return GetClaim({i}).claim; }
    uint8 report(uint64 v, uint64 finalSrc, const id& aud = AUDITOR) { return SubmitReport({v, hashOf(5000 + v), hashOf(finalSrc)}, aud).returnCode; }
    // full audit: open (with match approved if any), accept, report, council accepts
    uint64 audit(sint64 team, sint64 match, const id& aud, uint64 src, uint64 finalSrc)
    {
        uint64 v = open(team, match, aud, src);
        if (match > 0) approveCase(vault(v).caseIndex);
        EXPECT_EQ(AcceptEngagement({v}, aud).returnCode, QSHIELD_OK);
        EXPECT_EQ(report(v, finalSrc, aud), QSHIELD_OK);
        approveCase(vault(v).caseIndex);
        EXPECT_EQ(vault(v).status, QSHIELD_VAULT_ACCEPTED);
        return v;
    }
    void link(uint64 src, uint32 contractIndex)
    {
        Q::ProposeAction_input in{}; in.kind = QSHIELD_CASE_LINK; in.hash = hashOf(src); in.contractIndex = contractIndex;
        auto o = ProposeAction(in, member(0)); ASSERT_EQ(o.returnCode, QSHIELD_OK);
        vote(1, o.caseIndex, true);
    }
    uint64 claimOn(uint32 contractIndex, const id& who = WHITEHAT, uint64 n = 77)
    {
        auto o = CommitClaim({contractIndex, hashOf(n)}, who, s->params.get(QSHIELD_P_CLAIM_DEPOSIT));
        EXPECT_EQ(o.returnCode, QSHIELD_OK); return o.claimIndex;
    }
    // every QU the contract holds is accounted for
    void checkBooks()
    {
        auto i = GetInfo({});
        ASSERT_EQ(bal(MOCK_CONTRACT_ID), i.pool + i.opsBalance + i.totalBonds + i.totalEscrow + i.totalDeposits)
            << "pool " << i.pool << " ops " << i.opsBalance << " bonds " << i.totalBonds << " escrow " << i.totalEscrow << " deposits " << i.totalDeposits;
        sint64 escrow = 0, bonds = 0, deposits = 0;
        for (uint64 v = 0; v < QSHIELD_MAX_VAULTS; v++) { auto x = s->vaults.get(v); ASSERT_GE(x.teamFunds, 0); ASSERT_GE(x.poolFunds, 0); escrow += x.teamFunds + x.poolFunds; }
        for (uint64 a = 0; a < s->auditorCount; a++) { auto x = s->auditors.get(a); ASSERT_GE(x.freeBond, 0); ASSERT_GE(x.lockedBond, 0); bonds += x.freeBond + x.lockedBond; }
        for (uint64 c = 0; c < QSHIELD_MAX_CLAIMS; c++) { auto x = s->claims.get(c); if (x.status == QSHIELD_CLAIM_OPEN) deposits += x.deposit; ASSERT_GE(x.owed, 0); }
        for (uint64 l = 0; l < QSHIELD_MAX_LOTS; l++) ASSERT_GE(s->lots.get(l).amount, 0);
        ASSERT_EQ(escrow, i.totalEscrow); ASSERT_EQ(bonds, i.totalBonds); ASSERT_EQ(deposits, i.totalDeposits); ASSERT_GE(i.opsBalance, 0);
    }
    // computor vote helper: `yes` computors vote yes, `no` vote no
    uint64 cpropose(uint8 kind, uint32 index, sint64 value, const id& who = NULL_ID, int proposer = 0)
    {
        Q::ComputorPropose_input in{}; in.kind = kind; in.index = index; in.value = value; in.who = who;
        auto o = ComputorPropose(in, computorId(proposer)); EXPECT_EQ(o.returnCode, QSHIELD_OK); return o.proposalIndex;
    }
    void cvotes(uint64 p, int yes, int no = 0)
    {
        for (int i = 0; i < yes; i++) ASSERT_EQ(ComputorVote({p, true}, computorId(i)).returnCode, QSHIELD_OK);
        for (int i = 0; i < no; i++) ASSERT_EQ(ComputorVote({p, false}, computorId(yes + i)).returnCode, QSHIELD_OK);
    }
};

// ============================================================================
// Pool
// ============================================================================

TEST(QSHIELD, DonationsJoinThePool)
{
    H h;
    h.donate(5 * QU_B);
    EXPECT_EQ(h.pool(), 5 * QU_B);
    h.donate(1);
    EXPECT_EQ(h.pool(), 5 * QU_B + 1);
    EXPECT_EQ(h.Donate({}, DONOR, 0).returnCode, QSHIELD_ERR_INVALID);
    h.checkBooks();
}

TEST(QSHIELD, PlainTransfersJoinThePoolButInvocationRewardsDoNot)
{
    H h;
    h.incoming(DONOR, 100, TransferType::standardTransaction);
    h.incoming(DONOR, 200, TransferType::qpiTransfer); // e.g. a CCF payment
    h.incoming(DONOR, 300, TransferType::revenueDonation);
    EXPECT_EQ(h.pool(), 600);
    // procedure invocation rewards are handled by the procedure itself: the notification must ignore them
    PostIncomingTransfer_input in{DONOR, 50, TransferType::procedureTransaction};
    QpiCtx q{NULL_ID, 0}; Q::POST_INCOMING_TRANSFER_locals l{}; Q::postIncomingTransfer(q, h.cs, in, l);
    in.type = TransferType::procedureInvocationByOtherContract; Q::postIncomingTransfer(q, h.cs, in, l);
    EXPECT_EQ(h.pool(), 600);
    h.checkBooks();
}

TEST(QSHIELD, OpsDonationsAreSeparate)
{
    H h;
    EXPECT_EQ(h.DonateOps({}, DONOR, 700).returnCode, QSHIELD_OK);
    EXPECT_EQ(h.pool(), 0);
    EXPECT_EQ(h.GetInfo({}).opsBalance, 700);
    EXPECT_EQ(h.DonateOps({}, DONOR, 0).returnCode, QSHIELD_ERR_INVALID);
    h.checkBooks();
}

TEST(QSHIELD, LotsBurnExactlyAtTheEndOfTheirLifespan)
{
    H h;
    uint16 start = chain().epoch;
    h.donate(1000);
    h.endEpoch();
    h.donate(500); // next epoch's lot
    while (chain().epoch < start + 51) h.endEpoch();
    EXPECT_EQ(h.pool(), 1500); // still alive during epoch start+51
    h.endEpoch();              // end of epoch start+51: first lot is 52 epochs old
    EXPECT_EQ(h.pool(), 500);
    EXPECT_EQ(chain().burned, 1000);
    EXPECT_EQ(h.GetInfo({}).totalBurned, 1000);
    h.endEpoch();
    EXPECT_EQ(h.pool(), 0);
    EXPECT_EQ(chain().burned, 1500);
    h.checkBooks();
}

TEST(QSHIELD, SpendingTakesTheOldestLotFirst)
{
    H h; h.seat(3);
    h.donate(1000);
    h.endEpoch();
    h.donate(5000);
    h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1500, 1500);
    h.approveCase(h.vault(v).caseIndex);
    EXPECT_EQ(h.vault(v).poolFunds, 1500);
    // the older lot (1000) is gone, the newer one lost 500
    sint64 left[2] = {0, 0}; int n = 0;
    for (uint64 i = 0; i < QSHIELD_MAX_LOTS; i++) if (h.s->lots.get(i).amount > 0) left[n++] = h.s->lots.get(i).amount;
    ASSERT_EQ(n, 1);
    EXPECT_EQ(left[0], 4500);
    h.checkBooks();
}

TEST(QSHIELD, FullLotTableMergesIntoTheNewestLot)
{
    H h;
    for (uint64 i = 0; i < QSHIELD_MAX_LOTS; i++) { Q::Lot l{}; l.amount = 1; l.epoch = (uint16)(chain().epoch - 1 - i); h.s->lots.set(i, l); }
    chain().balances[MOCK_CONTRACT_ID] += QSHIELD_MAX_LOTS;
    h.donate(100);
    EXPECT_EQ(h.s->lots.get(0).amount, 101); // newest lot (epoch - 1) took it
    EXPECT_EQ(h.pool(), (sint64)QSHIELD_MAX_LOTS + 100);
    h.checkBooks();
}

// ============================================================================
// Auditors
// ============================================================================

TEST(QSHIELD, AuditorRegistrationNeedsTheMinimumBond)
{
    H h;
    sint64 minBond = h.s->params.get(QSHIELD_P_MIN_BOND);
    sint64 before = bal(AUDITOR);
    EXPECT_EQ(h.PostBond({}, AUDITOR, minBond - 1).returnCode, QSHIELD_ERR_INSUFFICIENT);
    EXPECT_EQ(bal(AUDITOR), before);
    EXPECT_FALSE(h.GetAuditor({AUDITOR}).found);
    h.bond(AUDITOR, minBond);
    EXPECT_TRUE(h.GetAuditor({AUDITOR}).found);
    // top-ups need no minimum
    h.bond(AUDITOR, 1);
    EXPECT_EQ(h.auditor(AUDITOR).freeBond, minBond + 1);
    EXPECT_EQ(h.PostBond({}, AUDITOR, 0).returnCode, QSHIELD_ERR_INVALID);
    h.checkBooks();
}

TEST(QSHIELD, CouncilMembersCannotBeAuditors)
{
    H h; h.seat(3);
    sint64 before = bal(member(1));
    EXPECT_EQ(h.PostBond({}, member(1), QU_B).returnCode, QSHIELD_ERR_CONFLICT);
    EXPECT_EQ(bal(member(1)), before);
    h.checkBooks();
}

TEST(QSHIELD, OnlyFreeBondCanBeWithdrawn)
{
    H h; h.seat(3);
    h.bond(AUDITOR, QU_B);
    uint64 v = h.open(2 * QU_B, 0); // bond 20% of 2B = 400M locked on accept
    ASSERT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_OK);
    EXPECT_EQ(h.auditor(AUDITOR).lockedBond, 400000000);
    EXPECT_EQ(h.WithdrawBond({600000001}, AUDITOR).returnCode, QSHIELD_ERR_INSUFFICIENT);
    EXPECT_EQ(h.WithdrawBond({0}, AUDITOR).returnCode, QSHIELD_ERR_INSUFFICIENT);
    EXPECT_EQ(h.WithdrawBond({1}, STRANGER).returnCode, QSHIELD_ERR_NOT_FOUND);
    sint64 before = bal(AUDITOR);
    EXPECT_EQ(h.WithdrawBond({600000000}, AUDITOR).returnCode, QSHIELD_OK);
    EXPECT_EQ(bal(AUDITOR), before + 600000000);
    EXPECT_EQ(h.auditor(AUDITOR).freeBond, 0);
    h.checkBooks();
}

// ============================================================================
// Audit vaults
// ============================================================================

TEST(QSHIELD, OpenVaultRejectsBadInputAndRefunds)
{
    H h; h.seat(3);
    h.bond(AUDITOR, QU_B);
    sint64 before = bal(TEAM);
    auto tryOpen = [&](sint64 team, sint64 match, id aud, id src, uint16 deadline, const id& who = TEAM) {
        Q::OpenVault_input in{}; in.sourceHash = src; in.auditor = aud; in.matchRequested = match; in.deadlineEpochs = deadline;
        return h.OpenVault(in, who, team).returnCode;
    };
    EXPECT_EQ(tryOpen(0, 0, AUDITOR, hashOf(1), 4), QSHIELD_ERR_INVALID);
    EXPECT_EQ(tryOpen(1000, 1001, AUDITOR, hashOf(1), 4), QSHIELD_ERR_INVALID); // match above 50% of the total
    EXPECT_EQ(tryOpen(1000, -1, AUDITOR, hashOf(1), 4), QSHIELD_ERR_INVALID);
    EXPECT_EQ(tryOpen(1000, 0, AUDITOR, NULL_ID, 4), QSHIELD_ERR_INVALID);
    EXPECT_EQ(tryOpen(1000, 0, AUDITOR, hashOf(1), 0), QSHIELD_ERR_INVALID);
    EXPECT_EQ(tryOpen(1000, 0, AUDITOR, hashOf(1), 14), QSHIELD_ERR_INVALID);       // max deadline 13
    EXPECT_EQ(tryOpen(QSHIELD_MAX_QU + 1, 0, AUDITOR, hashOf(1), 4), QSHIELD_ERR_INVALID);
    EXPECT_EQ(tryOpen(1000, 0, STRANGER, hashOf(1), 4), QSHIELD_ERR_CONFLICT);     // not a registered auditor
    EXPECT_EQ(tryOpen(1000, 0, AUDITOR, hashOf(1), 4, AUDITOR), QSHIELD_ERR_CONFLICT); // auditing yourself
    EXPECT_EQ(bal(TEAM), before);
    EXPECT_EQ(tryOpen(1000, 1000, AUDITOR, hashOf(1), 13), QSHIELD_OK);            // exactly 50%, longest deadline
    h.checkBooks();
}

TEST(QSHIELD, MatchingShareIsAParameter)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B);
    h.s->params.set(QSHIELD_P_MATCH_PCT, 25); // pool at most 25% of the total: match <= team / 3
    Q::OpenVault_input in{}; in.sourceHash = hashOf(1); in.auditor = AUDITOR; in.deadlineEpochs = 4;
    in.matchRequested = 334; EXPECT_EQ(h.OpenVault(in, TEAM, 1000).returnCode, QSHIELD_ERR_INVALID);
    in.matchRequested = 333; EXPECT_EQ(h.OpenVault(in, TEAM, 1000).returnCode, QSHIELD_OK);
    h.s->params.set(QSHIELD_P_MATCH_PCT, 0);
    in.matchRequested = 1; EXPECT_EQ(h.OpenVault(in, TEAM, 1000).returnCode, QSHIELD_ERR_INVALID);
    h.checkBooks();
}

TEST(QSHIELD, VaultWithoutMatchSkipsTheCouncil)
{
    H h; h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000, 0);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_APPROVED);
    EXPECT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_OK);
    h.checkBooks();
}

TEST(QSHIELD, MatchIsPaidOnlyAfterCouncilApprovalAndAboveTheFloor)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B);
    h.donate(10000);
    h.s->params.set(QSHIELD_P_FLOOR, 8000);
    uint64 v = h.open(5000, 5000);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_OPEN);
    EXPECT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_ERR_WRONG_STATE);
    EXPECT_EQ(h.pool(), 10000); // nothing moves before approval
    h.approveCase(h.vault(v).caseIndex);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_APPROVED);
    EXPECT_EQ(h.vault(v).poolFunds, 2000); // only what is above the floor
    EXPECT_EQ(h.pool(), 8000);
    // with the pool at the floor, a second match gets nothing but the vault still proceeds
    uint64 v2 = h.open(5000, 5000, AUDITOR, 2);
    h.approveCase(h.vault(v2).caseIndex);
    EXPECT_EQ(h.vault(v2).poolFunds, 0);
    EXPECT_EQ(h.vault(v2).status, QSHIELD_VAULT_APPROVED);
    EXPECT_EQ(h.pool(), 8000);
    h.checkBooks();
}

TEST(QSHIELD, RejectedMatchRefundsTheTeam)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B); h.donate(10000);
    sint64 before = bal(TEAM);
    uint64 v = h.open(4000, 4000);
    h.rejectCase(h.vault(v).caseIndex);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_CANCELLED);
    EXPECT_EQ(bal(TEAM), before);
    EXPECT_EQ(h.pool(), 10000);
    h.checkBooks();
}

TEST(QSHIELD, TeamCanCancelOnlyBeforeTheAuditorAccepts)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B); h.donate(10000);
    sint64 before = bal(TEAM);
    uint64 v1 = h.open(1000, 1000, AUDITOR, 1);
    EXPECT_EQ(h.CancelVault({v1}, STRANGER).returnCode, QSHIELD_ERR_NOT_AUTHORIZED);
    EXPECT_EQ(h.CancelVault({v1}, TEAM).returnCode, QSHIELD_OK); // while OPEN: the case closes too
    EXPECT_EQ(h.GetCase({h.vault(v1).caseIndex}).c.status, QSHIELD_CASE_REJECTED);
    EXPECT_EQ(h.vault(v1).status, QSHIELD_VAULT_CANCELLED);
    EXPECT_EQ(h.vote(0, h.vault(v1).caseIndex, true), QSHIELD_ERR_WRONG_STATE);

    uint64 v2 = h.open(1000, 1000, AUDITOR, 2);
    h.approveCase(h.vault(v2).caseIndex);
    EXPECT_EQ(h.pool(), 9000);
    EXPECT_EQ(h.CancelVault({v2}, TEAM).returnCode, QSHIELD_OK); // while APPROVED: the match returns to the pool
    EXPECT_EQ(h.pool(), 10000);
    EXPECT_EQ(bal(TEAM), before);
    EXPECT_EQ(h.CancelVault({v2}, TEAM).returnCode, QSHIELD_ERR_WRONG_STATE);

    uint64 v3 = h.open(1000, 0, AUDITOR, 3);
    ASSERT_EQ(h.AcceptEngagement({v3}, AUDITOR).returnCode, QSHIELD_OK);
    EXPECT_EQ(h.CancelVault({v3}, TEAM).returnCode, QSHIELD_ERR_WRONG_STATE);
    EXPECT_EQ(h.CancelVault({QSHIELD_MAX_VAULTS}, TEAM).returnCode, QSHIELD_ERR_NOT_FOUND);
    h.checkBooks();
}

TEST(QSHIELD, AcceptEngagementLocksTheBondAndPaysUpfront)
{
    H h; h.seat(3); h.donate(10 * QU_B);
    h.bond(AUDITOR, 300000000);
    uint64 v = h.open(QU_B, QU_B); // total 2B: bond 400M, upfront 600M
    h.approveCase(h.vault(v).caseIndex);
    EXPECT_EQ(h.AcceptEngagement({v}, STRANGER).returnCode, QSHIELD_ERR_NOT_AUTHORIZED);
    EXPECT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_ERR_INSUFFICIENT);
    h.bond(AUDITOR, 100000000);
    sint64 before = bal(AUDITOR);
    EXPECT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_OK);
    EXPECT_EQ(bal(AUDITOR), before + 600000000);
    EXPECT_EQ(h.auditor(AUDITOR).lockedBond, 400000000);
    EXPECT_EQ(h.auditor(AUDITOR).freeBond, 0);
    auto x = h.vault(v);
    EXPECT_EQ(x.status, QSHIELD_VAULT_ENGAGED);
    EXPECT_EQ(x.poolShareBps, 5000u);
    EXPECT_EQ(x.teamFunds, 700000000);
    EXPECT_EQ(x.poolFunds, 700000000);
    EXPECT_EQ(x.deadlineEpoch, chain().epoch + 4);
    EXPECT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_ERR_WRONG_STATE);
    h.checkBooks();
}

TEST(QSHIELD, AuditorSeatedOnTheCouncilCannotAccept)
{
    H h; h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000, 0);
    h.s->council.set(0, AUDITOR); // seated after the vault was opened
    EXPECT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_ERR_CONFLICT);
}

TEST(QSHIELD, AcceptedAuditPaysTheAuditorAndRecordsCoverage)
{
    H h; h.seat(3); h.donate(10 * QU_B);
    h.bond(AUDITOR, QU_B);
    sint64 auditorBefore = bal(AUDITOR), teamBefore = bal(TEAM);
    uint64 v = h.open(QU_B, QU_B, AUDITOR, 1);
    h.approveCase(h.vault(v).caseIndex);
    ASSERT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_OK);
    EXPECT_EQ(h.report(v, 2, STRANGER), QSHIELD_ERR_NOT_AUTHORIZED);
    EXPECT_EQ(h.SubmitReport({v, NULL_ID, hashOf(2)}, AUDITOR).returnCode, QSHIELD_ERR_INVALID);
    EXPECT_EQ(h.report(v, 2), QSHIELD_OK);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_REPORTED);
    EXPECT_EQ(h.report(v, 2), QSHIELD_ERR_WRONG_STATE);
    h.approveCase(h.vault(v).caseIndex);
    auto x = h.vault(v);
    EXPECT_EQ(x.status, QSHIELD_VAULT_ACCEPTED);
    EXPECT_EQ(x.teamFunds + x.poolFunds, 0);
    EXPECT_EQ(bal(AUDITOR), auditorBefore + 2 * QU_B); // paid the full 2B; the bond stays posted
    EXPECT_EQ(h.auditor(AUDITOR).freeBond, QU_B);
    EXPECT_EQ(h.auditor(AUDITOR).completed, 1u);
    EXPECT_EQ(bal(TEAM), teamBefore - QU_B);
    auto cov = h.GetCoverage({hashOf(2), 0});
    ASSERT_TRUE(cov.found);
    EXPECT_EQ(cov.coverage.level, 2);
    EXPECT_EQ(cov.cap, h.s->params.get(QSHIELD_P_CAP2));
    EXPECT_FALSE(h.GetCoverage({hashOf(1), 0}).found); // the pre-fix hash isn't what was approved
    EXPECT_EQ(h.GetInfo({}).totalAuditPaid, 2 * QU_B);
    h.checkBooks();
}

TEST(QSHIELD, AuditorFeeGoesToOperations)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B);
    h.s->params.set(QSHIELD_P_AUDITOR_FEE_PCT, 3);
    sint64 before = bal(AUDITOR);
    h.audit(1000000, 0, AUDITOR, 1, 2); // upfront 300000, remainder 700000, fee 21000
    EXPECT_EQ(bal(AUDITOR), before + 1000000 - 21000);
    EXPECT_EQ(h.GetInfo({}).opsBalance, 21000);
    h.checkBooks();
}

TEST(QSHIELD, RejectedReportRefundsBothSidesAndSlashesTheBond)
{
    H h; h.seat(3); h.donate(10 * QU_B);
    h.bond(AUDITOR, QU_B);
    sint64 teamBefore = bal(TEAM);
    uint64 v = h.open(QU_B, QU_B);
    h.approveCase(h.vault(v).caseIndex);
    ASSERT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_OK); // upfront 600M: 300M from each side
    ASSERT_EQ(h.report(v, 2), QSHIELD_OK);
    sint64 poolBefore = h.pool();
    h.rejectCase(h.vault(v).caseIndex);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_FAILED);
    EXPECT_EQ(bal(TEAM), teamBefore - 300000000);      // team gets its unspent 700M back
    EXPECT_EQ(h.pool(), poolBefore + 700000000 + 200000000); // pool's 700M back, plus half the 400M bond
    auto a = h.auditor(AUDITOR);
    EXPECT_EQ(a.lockedBond, 0);
    EXPECT_EQ(a.freeBond, QU_B - 200000000);
    EXPECT_EQ(a.failed, 1u);
    EXPECT_FALSE(h.GetCoverage({hashOf(2), 0}).found);
    h.checkBooks();
}

TEST(QSHIELD, MissedDeadlineCanBeClosedByAnyone)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000000, 0, AUDITOR, 1, 2);
    ASSERT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_OK);
    uint16 deadline = h.vault(v).deadlineEpoch;
    while (chain().epoch < deadline) h.endEpoch();
    EXPECT_EQ(h.ExpireVault({v}, STRANGER).returnCode, QSHIELD_ERR_WRONG_STATE); // the deadline epoch itself still counts
    h.endEpoch();
    EXPECT_EQ(h.report(v, 2), QSHIELD_ERR_WRONG_STATE); // too late to report
    sint64 teamBefore = bal(TEAM);
    EXPECT_EQ(h.ExpireVault({v}, STRANGER).returnCode, QSHIELD_OK);
    EXPECT_EQ(bal(TEAM), teamBefore + 700000);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_FAILED);
    EXPECT_EQ(h.auditor(AUDITOR).failed, 1u);
    EXPECT_EQ(h.auditor(AUDITOR).freeBond, QU_B - 100000); // half of the 200000 bond
    EXPECT_EQ(h.ExpireVault({v}, STRANGER).returnCode, QSHIELD_ERR_WRONG_STATE);
    h.checkBooks();
}

TEST(QSHIELD, ReportOnTheDeadlineEpochIsAccepted)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000, 0, AUDITOR, 1, 1);
    ASSERT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_OK);
    h.endEpoch();
    EXPECT_EQ(h.report(v, 2), QSHIELD_OK);
}

TEST(QSHIELD, SecondIndependentAuditRaisesCoverageToLevel3)
{
    H h; h.seat(3);
    h.bond(AUDITOR, QU_B); h.bond(AUDITOR2, QU_B);
    h.audit(1000, 0, AUDITOR, 1, 2);
    h.audit(1000, 0, AUDITOR, 3, 2); // same auditor again: still level 2
    EXPECT_EQ(h.GetCoverage({hashOf(2), 0}).coverage.level, 2);
    h.audit(1000, 0, AUDITOR2, 4, 2);
    auto cov = h.GetCoverage({hashOf(2), 0});
    EXPECT_EQ(cov.coverage.level, 3);
    EXPECT_EQ(cov.cap, h.s->params.get(QSHIELD_P_CAP3));
    h.checkBooks();
}

TEST(QSHIELD, PaymentsAndRefundsKeepTheTeamPoolSplit)
{
    H h; h.seat(3); h.donate(QU_B);
    h.bond(AUDITOR, QU_B);
    h.s->params.set(QSHIELD_P_UPFRONT_PCT, 10);
    uint64 v = h.open(3000000, 1000000); // pool share 25%
    h.approveCase(h.vault(v).caseIndex);
    ASSERT_EQ(h.AcceptEngagement({v}, AUDITOR).returnCode, QSHIELD_OK); // upfront 400000: 100000 pool, 300000 team
    EXPECT_EQ(h.vault(v).poolShareBps, 2500u);
    EXPECT_EQ(h.vault(v).poolFunds, 900000);
    EXPECT_EQ(h.vault(v).teamFunds, 2700000);
    h.checkBooks();
}

// ============================================================================
// Coverage actions
// ============================================================================

TEST(QSHIELD, CoverageActionsNeedTheCouncil)
{
    H h; h.seat(3);
    Q::ProposeAction_input in{}; in.kind = QSHIELD_CASE_CORE_REVIEWED; in.hash = hashOf(9); in.contractIndex = 40;
    EXPECT_EQ(h.ProposeAction(in, STRANGER).returnCode, QSHIELD_ERR_NOT_AUTHORIZED);
    auto o = h.ProposeAction(in, member(0));
    ASSERT_EQ(o.returnCode, QSHIELD_OK);
    EXPECT_FALSE(h.GetCoverage({hashOf(9), 0}).found); // one yes of three isn't a majority
    h.vote(1, o.caseIndex, true);
    auto cov = h.GetCoverage({NULL_ID, 40});
    ASSERT_TRUE(cov.found);
    EXPECT_EQ(cov.coverage.level, 1);
    EXPECT_EQ(cov.cap, h.s->params.get(QSHIELD_P_CAP1));

    in.kind = QSHIELD_CASE_LINK; in.hash = hashOf(12345);                // no such record
    EXPECT_EQ(h.ProposeAction(in, member(0)).returnCode, QSHIELD_ERR_INVALID);
    in.hash = hashOf(9); in.contractIndex = 0;                            // linking needs an index
    EXPECT_EQ(h.ProposeAction(in, member(0)).returnCode, QSHIELD_ERR_INVALID);
    in.kind = QSHIELD_CASE_UPGRADE; in.contractIndex = 41;                // nothing deployed at 41
    EXPECT_EQ(h.ProposeAction(in, member(0)).returnCode, QSHIELD_ERR_INVALID);
    in.kind = 99;
    EXPECT_EQ(h.ProposeAction(in, member(0)).returnCode, QSHIELD_ERR_INVALID);
    in.kind = QSHIELD_CASE_CORE_REVIEWED; in.hash = NULL_ID;
    EXPECT_EQ(h.ProposeAction(in, member(0)).returnCode, QSHIELD_ERR_INVALID);
}

TEST(QSHIELD, CoreReviewNeverLowersAnAuditedLevel)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B);
    h.audit(1000, 0, AUDITOR, 1, 2);
    Q::ProposeAction_input in{}; in.kind = QSHIELD_CASE_CORE_REVIEWED; in.hash = hashOf(2); in.contractIndex = 40;
    auto o = h.ProposeAction(in, member(0));
    h.vote(1, o.caseIndex, true);
    auto cov = h.GetCoverage({NULL_ID, 40});
    ASSERT_TRUE(cov.found);
    EXPECT_EQ(cov.coverage.level, 2);
}

TEST(QSHIELD, AuditOfACoreReviewedContractRaisesItToLevel2)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B);
    Q::ProposeAction_input in{}; in.kind = QSHIELD_CASE_CORE_REVIEWED; in.hash = hashOf(2); in.contractIndex = 40;
    auto o = h.ProposeAction(in, member(0)); h.vote(1, o.caseIndex, true);
    EXPECT_EQ(h.GetCoverage({NULL_ID, 40}).coverage.level, 1);
    h.audit(1000, 0, AUDITOR, 1, 2);
    EXPECT_EQ(h.GetCoverage({NULL_ID, 40}).coverage.level, 2);
    // a level-1 contract upgraded and then audited gets level 2 for the new code
    in.kind = QSHIELD_CASE_CORE_REVIEWED; in.hash = hashOf(20); in.contractIndex = 41;
    o = h.ProposeAction(in, member(0)); h.vote(1, o.caseIndex, true);
    in.kind = QSHIELD_CASE_UPGRADE; in.hash = hashOf(21);
    o = h.ProposeAction(in, member(0)); h.vote(1, o.caseIndex, true);
    h.audit(1000, 0, AUDITOR, 3, 21);
    auto cov = h.GetCoverage({NULL_ID, 41});
    EXPECT_FALSE(cov.coverage.pending);
    EXPECT_EQ(cov.coverage.level, 2);
    EXPECT_EQ(cov.coverage.sourceHash, hashOf(21));
}

TEST(QSHIELD, LinkingMovesAContractIndexToTheNewRecord)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B);
    h.audit(1000, 0, AUDITOR, 1, 2);
    h.audit(1000, 0, AUDITOR, 3, 4);
    h.link(2, 40);
    EXPECT_EQ(h.GetCoverage({hashOf(2), 0}).coverage.contractIndex, 40u);
    h.link(4, 40);
    EXPECT_EQ(h.GetCoverage({hashOf(2), 0}).coverage.contractIndex, 0u);
    EXPECT_EQ(h.GetCoverage({NULL_ID, 40}).coverage.sourceHash, hashOf(4));
}

TEST(QSHIELD, UpgradeDropsCoverToPendingUntilReaudited)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B); h.bond(AUDITOR2, QU_B);
    h.audit(1000, 0, AUDITOR, 1, 2);
    h.audit(1000, 0, AUDITOR2, 3, 2); // level 3
    h.link(2, 40);
    Q::ProposeAction_input in{}; in.kind = QSHIELD_CASE_UPGRADE; in.hash = hashOf(7); in.contractIndex = 40;
    auto o = h.ProposeAction(in, member(0));
    h.vote(1, o.caseIndex, true);
    auto cov = h.GetCoverage({NULL_ID, 40});
    EXPECT_TRUE(cov.coverage.pending);
    EXPECT_EQ(cov.coverage.pendingHash, hashOf(7));
    EXPECT_EQ(cov.cap, h.s->params.get(QSHIELD_P_CAP1));
    // the re-audit of the new code restores full cover at the earlier level
    h.audit(1000, 0, AUDITOR, 6, 7);
    cov = h.GetCoverage({NULL_ID, 40});
    EXPECT_FALSE(cov.coverage.pending);
    EXPECT_EQ(cov.coverage.sourceHash, hashOf(7));
    EXPECT_EQ(cov.coverage.level, 3);
    EXPECT_EQ(cov.cap, h.s->params.get(QSHIELD_P_CAP3));
    // upgrading to the code already covered changes nothing
    in.hash = hashOf(7);
    o = h.ProposeAction(in, member(0));
    h.vote(1, o.caseIndex, true);
    EXPECT_FALSE(h.GetCoverage({NULL_ID, 40}).coverage.pending);
}

// ============================================================================
// Bounty claims
// ============================================================================

struct Covered : H
{
    // contract 40 at level 2 (cap 20B), pool 100B
    Covered()
    {
        seat(3); bond(AUDITOR, QU_B);
        audit(1000, 0, AUDITOR, 1, 2);
        link(2, 40);
        donate(100 * QU_B);
    }
};

TEST(QSHIELD, CommitClaimValidates)
{
    Covered h;
    sint64 dep = h.s->params.get(QSHIELD_P_CLAIM_DEPOSIT);
    sint64 before = bal(WHITEHAT);
    EXPECT_EQ(h.CommitClaim({41, hashOf(1)}, WHITEHAT, dep).returnCode, QSHIELD_ERR_NOT_FOUND); // not covered
    EXPECT_EQ(h.CommitClaim({0, hashOf(1)}, WHITEHAT, dep).returnCode, QSHIELD_ERR_NOT_FOUND);
    EXPECT_EQ(h.CommitClaim({40, NULL_ID}, WHITEHAT, dep).returnCode, QSHIELD_ERR_INVALID);
    EXPECT_EQ(h.CommitClaim({40, hashOf(1)}, WHITEHAT, dep - 1).returnCode, QSHIELD_ERR_INVALID);
    EXPECT_EQ(h.CommitClaim({40, hashOf(1)}, member(2), dep).returnCode, QSHIELD_ERR_CONFLICT); // members can't claim
    EXPECT_EQ(bal(WHITEHAT), before);
    auto o = h.CommitClaim({40, hashOf(1)}, WHITEHAT, dep + 5); // extra is refunded
    ASSERT_EQ(o.returnCode, QSHIELD_OK);
    EXPECT_EQ(bal(WHITEHAT), before - dep);
    auto c = h.claim(o.claimIndex);
    EXPECT_EQ(c.status, QSHIELD_CLAIM_OPEN);
    EXPECT_EQ(c.reportHash, hashOf(1));
    EXPECT_EQ(c.openedEpoch, chain().epoch);
    h.checkBooks();
}

TEST(QSHIELD, ApprovedClaimPaysTheLowestApprovingSeverity)
{
    Covered h;
    sint64 before = bal(WHITEHAT);
    uint64 c = h.claimOn(40);
    uint64 cs = h.claim(c).caseIndex;
    EXPECT_EQ(h.vote(0, cs, true, 0), QSHIELD_ERR_INVALID); // approval needs a severity
    EXPECT_EQ(h.vote(0, cs, true, 5), QSHIELD_ERR_INVALID);
    EXPECT_EQ(h.vote(0, cs, true, 3), QSHIELD_OK);
    EXPECT_EQ(h.vote(1, cs, true, 2), QSHIELD_OK);
    auto x = h.claim(c);
    EXPECT_EQ(x.status, QSHIELD_CLAIM_PAID);
    EXPECT_EQ(x.severity, 2);
    EXPECT_EQ(x.payout, 20 * QU_B * 15 / 100); // 3B
    EXPECT_EQ(x.owed, 0);
    EXPECT_EQ(bal(WHITEHAT), before + 3 * QU_B); // deposit returned too
    EXPECT_EQ(h.GetInfo({}).totalBountiesPaid, 3 * QU_B);
    h.checkBooks();
}

TEST(QSHIELD, RejectedClaimKeepsTheDepositForOperations)
{
    Covered h;
    sint64 dep = h.s->params.get(QSHIELD_P_CLAIM_DEPOSIT);
    uint64 c = h.claimOn(40);
    h.rejectCase(h.claim(c).caseIndex);
    EXPECT_EQ(h.claim(c).status, QSHIELD_CLAIM_REJECTED);
    EXPECT_EQ(h.GetInfo({}).opsBalance, dep);
    h.checkBooks();
}

TEST(QSHIELD, LargeClaimsGoToAComputorVote)
{
    Covered h;
    sint64 before = bal(WHITEHAT);
    uint64 c = h.claimOn(40);
    h.approveCase(h.claim(c).caseIndex); // critical: 100% of 20B > council cap 10B
    EXPECT_EQ(h.claim(c).status, QSHIELD_CLAIM_ESCALATED);
    EXPECT_EQ(h.claim(c).payout, 20 * QU_B);
    EXPECT_EQ(h.CollectClaim({c}, WHITEHAT).returnCode, QSHIELD_ERR_WRONG_STATE);
    uint64 p = h.cpropose(QSHIELD_CP_PAY_CLAIM, (uint32)c, 0);
    h.cvotes(p, QUORUM);
    h.endEpoch();
    EXPECT_EQ(h.claim(c).status, QSHIELD_CLAIM_PAID);
    EXPECT_EQ(bal(WHITEHAT), before + 20 * QU_B);
    h.checkBooks();
}

TEST(QSHIELD, ClaimAtExactlyTheCouncilCapIsPaidDirectly)
{
    Covered h;
    h.s->params.set(QSHIELD_P_COUNCIL_CAP, 8 * QU_B); // severity 3: 40% of 20B = 8B
    uint64 c = h.claimOn(40);
    h.vote(0, h.claim(c).caseIndex, true, 3);
    h.vote(1, h.claim(c).caseIndex, true, 3);
    EXPECT_EQ(h.claim(c).status, QSHIELD_CLAIM_PAID);
    EXPECT_EQ(h.claim(c).payout, 8 * QU_B);
}

TEST(QSHIELD, PayoutMayUseTheFloorAndOwesWhatThePoolLacks)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B);
    h.audit(1000, 0, AUDITOR, 1, 2);
    h.link(2, 40);
    h.donate(2 * QU_B);
    h.s->params.set(QSHIELD_P_FLOOR, 2 * QU_B); // the floor only blocks matching
    sint64 before = bal(WHITEHAT);
    uint64 c = h.claimOn(40);
    h.vote(0, h.claim(c).caseIndex, true, 2); h.vote(1, h.claim(c).caseIndex, true, 2); // 3B
    EXPECT_EQ(h.claim(c).status, QSHIELD_CLAIM_PAID);
    EXPECT_EQ(h.claim(c).owed, QU_B);
    EXPECT_EQ(bal(WHITEHAT), before + 2 * QU_B);
    EXPECT_EQ(h.pool(), 0);
    EXPECT_EQ(h.CollectClaim({c}, WHITEHAT).returnCode, QSHIELD_OK); // nothing yet: still owed
    EXPECT_EQ(h.claim(c).owed, QU_B);
    h.donate(5 * QU_B);
    EXPECT_EQ(h.CollectClaim({c}, STRANGER).returnCode, QSHIELD_OK); // anyone may trigger; the claimant is paid
    EXPECT_EQ(h.claim(c).owed, 0);
    EXPECT_EQ(bal(WHITEHAT), before + 3 * QU_B);
    EXPECT_EQ(h.pool(), 4 * QU_B);
    EXPECT_EQ(h.CollectClaim({c}, WHITEHAT).returnCode, QSHIELD_ERR_WRONG_STATE);
    h.checkBooks();
}

TEST(QSHIELD, OwedBountiesComeBeforeNewAuditMatching)
{
    H h; h.seat(3); h.bond(AUDITOR, QU_B);
    h.audit(1000, 0, AUDITOR, 1, 2);
    h.link(2, 40);
    h.donate(QU_B);
    uint64 c = h.claimOn(40);
    h.vote(0, h.claim(c).caseIndex, true, 2); h.vote(1, h.claim(c).caseIndex, true, 2); // 3B approved, 1B paid, 2B owed
    ASSERT_EQ(h.claim(c).owed, 2 * QU_B);
    h.donate(3 * QU_B);
    uint64 v = h.open(2 * QU_B, 2 * QU_B, AUDITOR, 5);
    h.approveCase(h.vault(v).caseIndex);
    EXPECT_EQ(h.vault(v).poolFunds, QU_B); // 3B in the pool, 2B of it owed to the whitehat
    EXPECT_EQ(h.CollectClaim({c}, WHITEHAT).returnCode, QSHIELD_OK);
    EXPECT_EQ(h.claim(c).owed, 0);
    h.checkBooks();
}

TEST(QSHIELD, PendingUpgradeLimitsClaimsToTheLevel1Cap)
{
    Covered h;
    Q::ProposeAction_input in{}; in.kind = QSHIELD_CASE_UPGRADE; in.hash = hashOf(8); in.contractIndex = 40;
    auto o = h.ProposeAction(in, member(0)); h.vote(1, o.caseIndex, true);
    uint64 c = h.claimOn(40);
    h.approveCase(h.claim(c).caseIndex);
    EXPECT_EQ(h.claim(c).payout, h.s->params.get(QSHIELD_P_CAP1));
}

TEST(QSHIELD, NobodyJudgesTheirOwnVaultOrClaim)
{
    Covered h;
    // the team and the auditor are seated after the vault opened; the whitehat after its claim
    h.donate(10000);
    uint64 v = h.open(1000, 1000, AUDITOR, 3);
    uint64 c = h.claimOn(40);
    h.s->council.set(3, TEAM); h.s->council.set(4, AUDITOR); h.s->council.set(5, WHITEHAT);
    EXPECT_EQ(h.VoteCase({h.vault(v).caseIndex, true, 0}, TEAM).returnCode, QSHIELD_ERR_CONFLICT);
    EXPECT_EQ(h.VoteCase({h.vault(v).caseIndex, true, 0}, AUDITOR).returnCode, QSHIELD_ERR_CONFLICT);
    EXPECT_EQ(h.VoteCase({h.claim(c).caseIndex, true, 4}, WHITEHAT).returnCode, QSHIELD_ERR_CONFLICT);
    EXPECT_EQ(h.VoteCase({h.claim(c).caseIndex, true, 4}, TEAM).returnCode, QSHIELD_OK);
}

TEST(QSHIELD, ComputorsCanSwitchANoToAYes)
{
    H h;
    uint64 p = h.cpropose(QSHIELD_CP_PARAM, QSHIELD_P_LIFESPAN, 20);
    for (int i = 0; i < (int)QUORUM; i++) h.ComputorVote({p, false}, computorId(i));
    for (int i = 0; i < (int)QUORUM; i++) h.ComputorVote({p, true}, computorId(i));
    auto info = h.GetComputorProposal({p});
    EXPECT_EQ(info.yes, QUORUM); EXPECT_EQ(info.no, 0);
    h.endEpoch();
    EXPECT_EQ(h.s->params.get(QSHIELD_P_LIFESPAN), 20);
}

// ============================================================================
// Council
// ============================================================================

TEST(QSHIELD, CouncilMajorityAndEarlyRejection)
{
    H h; h.seat(5); h.donate(10000); h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000, 1000);
    uint64 cs = h.vault(v).caseIndex;
    h.vote(0, cs, true); h.vote(1, cs, true);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_OPEN); // 2 of 5
    h.vote(2, cs, true);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_APPROVED); // 3 of 5

    uint64 v2 = h.open(1000, 1000, AUDITOR, 2);
    cs = h.vault(v2).caseIndex;
    h.vote(0, cs, false); h.vote(1, cs, false);
    EXPECT_EQ(h.vault(v2).status, QSHIELD_VAULT_OPEN);
    h.vote(2, cs, false); // approval no longer possible
    EXPECT_EQ(h.vault(v2).status, QSHIELD_VAULT_CANCELLED);
}

TEST(QSHIELD, EvenCouncilTieRejects)
{
    H h; h.seat(4); h.donate(10000); h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000, 1000);
    uint64 cs = h.vault(v).caseIndex;
    h.vote(0, cs, true); h.vote(1, cs, true); h.vote(2, cs, false);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_OPEN);
    h.vote(3, cs, false);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_CANCELLED);
}

TEST(QSHIELD, MembersMayChangeTheirVoteAndAreFeedOnce)
{
    H h; h.seat(5); h.donate(10000); h.bond(AUDITOR, QU_B);
    h.s->params.set(QSHIELD_P_VOTE_FEE, 100);
    h.DonateOps({}, DONOR, 250);
    uint64 v = h.open(1000, 1000);
    uint64 cs = h.vault(v).caseIndex;
    sint64 before = bal(member(0));
    h.vote(0, cs, false);
    h.vote(0, cs, true); // change of mind: no second fee
    EXPECT_EQ(bal(member(0)), before + 100);
    auto c = h.GetCase({cs}).c;
    EXPECT_EQ(c.yesMask, 1); EXPECT_EQ(c.noMask, 0);
    h.vote(1, cs, true);
    before = bal(member(2));
    h.vote(2, cs, true); // only 50 left in operations: no fee, vote still counts
    EXPECT_EQ(bal(member(2)), before);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_APPROVED);
    EXPECT_EQ(h.GetInfo({}).opsBalance, 50);
    h.checkBooks();
}

TEST(QSHIELD, RecusalRemovesAMemberFromTheCount)
{
    H h; h.seat(3); h.donate(10000); h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000, 1000);
    uint64 cs = h.vault(v).caseIndex;
    h.vote(0, cs, true);
    EXPECT_EQ(h.Recuse({cs}, STRANGER).returnCode, QSHIELD_ERR_NOT_AUTHORIZED);
    EXPECT_EQ(h.Recuse({cs}, member(0)).returnCode, QSHIELD_OK); // its yes is withdrawn
    EXPECT_EQ(h.vote(0, cs, true), QSHIELD_ERR_CONFLICT);
    EXPECT_EQ(h.GetCase({cs}).c.recusedMask, 1);
    EXPECT_EQ(h.GetCase({cs}).c.yesMask, 0); // the public record shows no vote from a recused member
    h.vote(1, cs, true);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_OPEN); // 1 of 2 eligible
    h.vote(2, cs, true);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_APPROVED);
    EXPECT_EQ(h.Recuse({cs}, member(1)).returnCode, QSHIELD_ERR_WRONG_STATE);
}

TEST(QSHIELD, RecusalCanCompleteAMajority)
{
    H h; h.seat(3); h.donate(10000); h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000, 1000);
    uint64 cs = h.vault(v).caseIndex;
    h.vote(0, cs, true);
    EXPECT_EQ(h.Recuse({cs}, member(1)).returnCode, QSHIELD_OK);
    EXPECT_EQ(h.Recuse({cs}, member(2)).returnCode, QSHIELD_OK); // 1 of 1 eligible
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_APPROVED);
}

TEST(QSHIELD, OnlySeatedMembersVoteOnOpenCases)
{
    H h; h.seat(3); h.donate(10000); h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000, 1000);
    uint64 cs = h.vault(v).caseIndex;
    EXPECT_EQ(h.VoteCase({cs, true, 0}, STRANGER).returnCode, QSHIELD_ERR_NOT_AUTHORIZED);
    EXPECT_EQ(h.vote(0, QSHIELD_MAX_CASES, true), QSHIELD_ERR_NOT_FOUND);
    EXPECT_EQ(h.vote(0, cs + 1, true), QSHIELD_ERR_WRONG_STATE);
}

TEST(QSHIELD, EmptyCouncilDecidesNothing)
{
    H h; h.donate(10000); h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000, 1000);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_OPEN);
    h.s->council.set(0, member(0));
    EXPECT_EQ(h.vote(0, h.vault(v).caseIndex, true), QSHIELD_OK); // 1 of 1
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_APPROVED);
}

// ============================================================================
// Computor governance
// ============================================================================

TEST(QSHIELD, ComputorsSeatTheCouncilWithAQuorum)
{
    H h;
    uint64 p = h.cpropose(QSHIELD_CP_SEAT, 2, 0, member(7));
    h.cvotes(p, QUORUM - 1);
    auto info = h.GetComputorProposal({p});
    EXPECT_TRUE(info.active);
    EXPECT_EQ(info.yes, QUORUM - 1);
    h.endEpoch();
    EXPECT_EQ(h.s->council.get(2), NULL_ID); // one vote short
    EXPECT_FALSE(h.GetComputorProposal({p}).active);

    p = h.cpropose(QSHIELD_CP_SEAT, 2, 0, member(7));
    h.cvotes(p, QUORUM);
    h.endEpoch();
    EXPECT_EQ(h.s->council.get(2), member(7));
}

TEST(QSHIELD, ComputorProposalsNeedAYesMajority)
{
    H h;
    uint64 p = h.cpropose(QSHIELD_CP_PARAM, QSHIELD_P_LIFESPAN, 20);
    h.cvotes(p, 300, 300); // quorum reached, tie
    h.endEpoch();
    EXPECT_EQ(h.s->params.get(QSHIELD_P_LIFESPAN), 52);
    p = h.cpropose(QSHIELD_CP_PARAM, QSHIELD_P_LIFESPAN, 20);
    h.cvotes(p, 301, 300);
    h.endEpoch();
    EXPECT_EQ(h.s->params.get(QSHIELD_P_LIFESPAN), 20);
}

TEST(QSHIELD, OnlyCurrentComputorsProposeAndVote)
{
    H h;
    Q::ComputorPropose_input in{}; in.kind = QSHIELD_CP_PARAM; in.index = QSHIELD_P_LIFESPAN; in.value = 20;
    EXPECT_EQ(h.ComputorPropose(in, STRANGER).returnCode, QSHIELD_ERR_NOT_AUTHORIZED);
    uint64 p = h.cpropose(QSHIELD_CP_PARAM, QSHIELD_P_LIFESPAN, 20);
    EXPECT_EQ(h.ComputorVote({p, true}, STRANGER).returnCode, QSHIELD_ERR_NOT_AUTHORIZED);
    EXPECT_EQ(h.ComputorVote({QSHIELD_MAX_CPROPOSALS, true}, computorId(1)).returnCode, QSHIELD_ERR_NOT_FOUND);
    // the computor set changes: an old computor can no longer vote
    chain().computors[5] = id(777, 7, 7, 7);
    EXPECT_EQ(h.ComputorVote({p, true}, computorId(5)).returnCode, QSHIELD_ERR_NOT_AUTHORIZED);
    EXPECT_EQ(h.ComputorVote({p, true}, id(777, 7, 7, 7)).returnCode, QSHIELD_OK);
}

TEST(QSHIELD, OneProposalPerComputorPerEpochAndVotesCanChange)
{
    H h;
    uint64 p = h.cpropose(QSHIELD_CP_PARAM, QSHIELD_P_LIFESPAN, 20, NULL_ID, 3);
    Q::ComputorPropose_input in{}; in.kind = QSHIELD_CP_PARAM; in.index = QSHIELD_P_FLOOR; in.value = 1;
    EXPECT_EQ(h.ComputorPropose(in, computorId(3)).returnCode, QSHIELD_ERR_CONFLICT);
    h.cvotes(p, QUORUM);
    for (int i = 0; i < 300; i++) h.ComputorVote({p, false}, computorId(i)); // 300 switch to no
    auto info = h.GetComputorProposal({p});
    EXPECT_EQ(info.yes, QUORUM - 300);
    EXPECT_EQ(info.no, 300);
    h.endEpoch();
    EXPECT_EQ(h.s->params.get(QSHIELD_P_LIFESPAN), 52); // quorum reached, but 151 yes against 300 no
}

TEST(QSHIELD, ProposalsAreLimitedAndExpireAtEpochEnd)
{
    H h;
    for (int i = 0; i < (int)QSHIELD_MAX_CPROPOSALS; i++) h.cpropose(QSHIELD_CP_PARAM, QSHIELD_P_FLOOR, i, NULL_ID, i);
    Q::ComputorPropose_input in{}; in.kind = QSHIELD_CP_PARAM; in.index = QSHIELD_P_FLOOR; in.value = 1;
    EXPECT_EQ(h.ComputorPropose(in, computorId(100)).returnCode, QSHIELD_ERR_CAPACITY);
    h.endEpoch();
    EXPECT_EQ(h.ComputorPropose(in, computorId(100)).returnCode, QSHIELD_OK);
    EXPECT_EQ(h.ComputorVote({1, true}, computorId(1)).returnCode, QSHIELD_ERR_WRONG_STATE); // last epoch's
}

TEST(QSHIELD, ParametersStayInsideTheirBounds)
{
    H h;
    struct { uint32 p; sint64 bad; sint64 good; } cases[] = {
        {QSHIELD_P_LIFESPAN, 3, 4}, {QSHIELD_P_LIFESPAN, 105, 104}, {QSHIELD_P_MATCH_PCT, 51, 50},
        {QSHIELD_P_BOND_PCT, 101, 100}, {QSHIELD_P_SLASH_PCT, 101, 0}, {QSHIELD_P_UPFRONT_PCT, 51, 50},
        {QSHIELD_P_AUDITOR_FEE_PCT, 4, 3}, {QSHIELD_P_MAX_DEADLINE, 0, 1}, {QSHIELD_P_MAX_DEADLINE, 53, 52},
        {QSHIELD_P_SEV4, 101, 100}, {QSHIELD_P_CAP3, QSHIELD_MAX_QU + 1, QSHIELD_MAX_QU}, {QSHIELD_P_FLOOR, -1, 0},
        {QSHIELD_PARAM_COUNT, 1, 1},
    };
    for (auto& c : cases)
    {
        Q::ComputorPropose_input in{}; in.kind = QSHIELD_CP_PARAM; in.index = c.p; in.value = c.bad;
        EXPECT_EQ(h.ComputorPropose(in, computorId(0)).returnCode, QSHIELD_ERR_INVALID) << c.p << " " << c.bad;
        if (c.p < QSHIELD_PARAM_COUNT)
        {
            in.value = c.good; in.index = c.p;
            Q::ParamInBounds_input b{c.p, c.good}; Q::ParamInBounds_output bo{}; QpiCtx q{NULL_ID, 0}; Q::ParamInBounds_locals bl{};
            Q::ParamInBounds(q, h.cs, b, bo, bl);
            EXPECT_TRUE(bo.ok) << c.p << " " << c.good;
        }
    }
    Q::ComputorPropose_input in{}; in.kind = 9;
    EXPECT_EQ(h.ComputorPropose(in, computorId(0)).returnCode, QSHIELD_ERR_INVALID);
}

TEST(QSHIELD, PayClaimProposalNeedsAnEscalatedClaim)
{
    Covered h;
    uint64 c = h.claimOn(40);
    Q::ComputorPropose_input in{}; in.kind = QSHIELD_CP_PAY_CLAIM; in.index = (uint32)c;
    EXPECT_EQ(h.ComputorPropose(in, computorId(0)).returnCode, QSHIELD_ERR_INVALID); // still open
    in.index = QSHIELD_MAX_CLAIMS;
    EXPECT_EQ(h.ComputorPropose(in, computorId(0)).returnCode, QSHIELD_ERR_INVALID);
}

TEST(QSHIELD, SeatRulesAndSeatChangesResetVotes)
{
    H h; h.seat(3); h.donate(10000); h.bond(AUDITOR, QU_B);
    Q::ComputorPropose_input in{}; in.kind = QSHIELD_CP_SEAT; in.index = 7; in.who = member(9);
    EXPECT_EQ(h.ComputorPropose(in, computorId(0)).returnCode, QSHIELD_ERR_INVALID); // seats 0..6
    in.index = 4; in.who = member(1);
    EXPECT_EQ(h.ComputorPropose(in, computorId(0)).returnCode, QSHIELD_ERR_INVALID); // already seated elsewhere

    uint64 v = h.open(1000, 1000);
    uint64 cs = h.vault(v).caseIndex;
    h.vote(1, cs, true);
    // replace member 1: its vote goes; remove member 2: the council shrinks to 2
    uint64 p1 = h.cpropose(QSHIELD_CP_SEAT, 1, 0, member(8), 0);
    uint64 p2 = h.cpropose(QSHIELD_CP_SEAT, 2, 0, NULL_ID, 1);
    h.cvotes(p1, QUORUM); h.cvotes(p2, QUORUM);
    h.endEpoch();
    EXPECT_EQ(h.s->council.get(1), member(8));
    EXPECT_EQ(h.s->council.get(2), NULL_ID);
    EXPECT_EQ(h.GetCase({cs}).c.yesMask, 0);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_OPEN);
    h.vote(0, cs, true);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_OPEN); // 1 of 2
    EXPECT_EQ(h.VoteCase({cs, false, 0}, member(8)).returnCode, QSHIELD_OK);
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_CANCELLED); // approval impossible
}

TEST(QSHIELD, TwoSeatsForOnePersonInOneEpochOnlyTheFirstApplies)
{
    H h;
    uint64 p1 = h.cpropose(QSHIELD_CP_SEAT, 1, 0, member(5), 0);
    uint64 p2 = h.cpropose(QSHIELD_CP_SEAT, 4, 0, member(5), 1); // valid when proposed: not seated yet
    h.cvotes(p1, QUORUM); h.cvotes(p2, QUORUM);
    h.endEpoch();
    int seats = 0;
    for (int i = 0; i < 7; i++) if (h.s->council.get(i) == member(5)) seats++;
    EXPECT_EQ(seats, 1);
}

TEST(QSHIELD, RemovingMembersCanCompleteAMajority)
{
    H h; h.seat(3); h.donate(10000); h.bond(AUDITOR, QU_B);
    uint64 v = h.open(1000, 1000);
    h.vote(0, h.vault(v).caseIndex, true);
    uint64 p1 = h.cpropose(QSHIELD_CP_SEAT, 1, 0, NULL_ID, 0);
    uint64 p2 = h.cpropose(QSHIELD_CP_SEAT, 2, 0, NULL_ID, 1);
    h.cvotes(p1, QUORUM); h.cvotes(p2, QUORUM);
    h.endEpoch();
    EXPECT_EQ(h.vault(v).status, QSHIELD_VAULT_APPROVED);
    h.checkBooks();
}

// ============================================================================
// Capacity and slot reuse
// ============================================================================

TEST(QSHIELD, ClosedVaultSlotsAreReusedAfterTheKeepPeriod)
{
    H h; h.bond(AUDITOR, QU_B);
    for (uint64 i = 0; i < QSHIELD_MAX_VAULTS; i++) h.open(10, 0, AUDITOR, i + 1);
    Q::OpenVault_input in{}; in.sourceHash = hashOf(9999); in.auditor = AUDITOR; in.deadlineEpochs = 4;
    EXPECT_EQ(h.OpenVault(in, TEAM, 10).returnCode, QSHIELD_ERR_CAPACITY);
    EXPECT_EQ(h.CancelVault({5}, TEAM).returnCode, QSHIELD_OK);
    EXPECT_EQ(h.OpenVault(in, TEAM, 10).returnCode, QSHIELD_ERR_CAPACITY); // still readable
    for (uint64 e = 0; e < QSHIELD_REUSE_EPOCHS; e++) h.endEpoch();
    auto o = h.OpenVault(in, TEAM, 10);
    EXPECT_EQ(o.returnCode, QSHIELD_OK);
    EXPECT_EQ(o.vaultIndex, 5u);
    h.checkBooks();
}

TEST(QSHIELD, OutOfRangeIndexesAreRejected)
{
    H h; h.seat(3);
    EXPECT_EQ(h.AcceptEngagement({QSHIELD_MAX_VAULTS}, AUDITOR).returnCode, QSHIELD_ERR_NOT_FOUND);
    EXPECT_EQ(h.SubmitReport({QSHIELD_MAX_VAULTS, hashOf(1), hashOf(2)}, AUDITOR).returnCode, QSHIELD_ERR_NOT_FOUND);
    EXPECT_EQ(h.ExpireVault({QSHIELD_MAX_VAULTS}, AUDITOR).returnCode, QSHIELD_ERR_NOT_FOUND);
    EXPECT_EQ(h.CollectClaim({QSHIELD_MAX_CLAIMS}, AUDITOR).returnCode, QSHIELD_ERR_NOT_FOUND);
    EXPECT_EQ(h.Recuse({QSHIELD_MAX_CASES}, member(0)).returnCode, QSHIELD_ERR_NOT_FOUND);
    EXPECT_EQ(h.AcceptEngagement({3}, AUDITOR).returnCode, QSHIELD_ERR_NOT_AUTHORIZED); // empty slot
    EXPECT_EQ(h.SubmitReport({3, hashOf(1), hashOf(2)}, NULL_ID).returnCode, QSHIELD_ERR_NOT_AUTHORIZED);
}

TEST(QSHIELD, StrayRewardsAreReturned)
{
    H h; h.seat(3);
    sint64 before = bal(STRANGER);
    h.CancelVault({0}, STRANGER, 5); h.CollectClaim({0}, STRANGER, 5); h.VoteCase({0, true, 1}, STRANGER, 5);
    h.WithdrawBond({1}, STRANGER, 5); h.ComputorVote({0, true}, STRANGER, 5);
    EXPECT_EQ(bal(STRANGER), before);
    h.checkBooks();
}

// ============================================================================
// Randomised stress test: every QU stays accounted for
// ============================================================================

TEST(QSHIELD, FuzzEveryQuStaysAccountedFor)
{
    for (int run = 0; run < 300; run++)
    {
        H h;
        std::mt19937_64 rng(run * 7919 + 1);
        auto r = [&](uint64 n) { return n ? rng() % n : 0; };
        int seats = 1 + (int)r(7);
        h.seat(seats);
        h.s->params.set(QSHIELD_P_LIFESPAN, 4 + (sint64)r(10));
        h.s->params.set(QSHIELD_P_VOTE_FEE, (sint64)r(3) * 50);
        h.s->params.set(QSHIELD_P_AUDITOR_FEE_PCT, (sint64)r(4));
        h.s->params.set(QSHIELD_P_FLOOR, (sint64)r(3) * 5000);
        h.s->params.set(QSHIELD_P_COUNCIL_CAP, (sint64)r(30000));
        h.s->params.set(QSHIELD_P_CAP1, 1000); h.s->params.set(QSHIELD_P_CAP2, 20000); h.s->params.set(QSHIELD_P_CAP3, 50000);
        h.s->params.set(QSHIELD_P_MIN_BOND, 100);
        h.s->params.set(QSHIELD_P_CLAIM_DEPOSIT, (sint64)r(200));
        id auds[3] = {AUDITOR, AUDITOR2, id(24, 2, 2, 2)};
        id teams[2] = {TEAM, TEAM2};
        for (int step = 0; step < 400; step++)
        {
            switch (r(18))
            {
            case 0: h.Donate({}, DONOR, 1 + (sint64)r(20000)); break;
            case 1: h.DonateOps({}, DONOR, 1 + (sint64)r(500)); break;
            case 2: { uint8 types[3] = {TransferType::standardTransaction, TransferType::qpiTransfer, TransferType::revenueDonation};
                      h.incoming(DONOR, 1 + (sint64)r(5000), types[r(3)]); break; }
            case 3: h.PostBond({}, auds[r(3)], 100 + (sint64)r(5000)); break;
            case 4: h.WithdrawBond({(sint64)r(3000)}, auds[r(3)]); break;
            case 5:
            {
                Q::OpenVault_input in{}; in.sourceHash = hashOf(1 + r(6)); in.auditor = auds[r(3)];
                sint64 team = 1 + (sint64)r(20000); in.matchRequested = (sint64)r((uint64)team + 1); in.deadlineEpochs = (uint16)(1 + r(4));
                h.OpenVault(in, teams[r(2)], team); break;
            }
            case 6: h.CancelVault({r(8)}, teams[r(2)]); break;
            case 7: h.AcceptEngagement({r(8)}, auds[r(3)]); break;
            case 8: h.SubmitReport({r(8), hashOf(77), hashOf(1 + r(6))}, auds[r(3)]); break;
            case 9: h.ExpireVault({r(8)}, STRANGER); break;
            case 10: case 11: h.VoteCase({r(16), r(3) != 0, (uint8)(1 + r(4))}, member((int)r(7))); break;
            case 12: h.Recuse({r(16)}, member((int)r(7))); break;
            case 13:
            {
                Q::ProposeAction_input in{}; in.kind = (uint8)(4 + r(3)); in.hash = hashOf(1 + r(6)); in.contractIndex = (uint32)(40 + r(3));
                h.ProposeAction(in, member((int)r(seats))); break;
            }
            case 14: h.CommitClaim({(uint32)(40 + r(3)), hashOf(100 + r(50))}, WHITEHAT, (sint64)r(300)); break;
            case 15: h.CollectClaim({r(8)}, WHITEHAT); break;
            case 16:
                if (r(4) == 0)
                {
                    for (uint64 c = 0; c < 8; c++)
                        if (h.claim(c).status == QSHIELD_CLAIM_ESCALATED)
                        {
                            Q::ComputorPropose_input in{}; in.kind = QSHIELD_CP_PAY_CLAIM; in.index = (uint32)c;
                            auto o = h.ComputorPropose(in, computorId((int)r(676)));
                            if (o.returnCode == QSHIELD_OK) h.cvotes(o.proposalIndex, QUORUM);
                            break;
                        }
                }
                break;
            case 17: h.endEpoch(); break;
            }
            h.checkBooks();
            if (::testing::Test::HasFatalFailure()) { ADD_FAILURE() << "run " << run << " step " << step; return; }
        }
        // drain: with time, every lot burns and nothing in the pool outlives its lifespan
        for (int e = 0; e < 20; e++) h.endEpoch();
        EXPECT_EQ(h.pool(), 0);
        h.checkBooks();
    }
}
