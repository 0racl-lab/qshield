// Syntax and type check of QShield.h against qubic/core's real QPI headers (Linux; core's own build needs MSVC).
// Build from the repo root, with <core> a qubic/core checkout:
//   g++ -std=c++20 -fsyntax-only -mavx2 -I . -I <core> -I <core>/src -I <core>/src/contracts \
//       -I <core>/lib/platform_common -I <core>/lib/platform_os core-integration/qshield_typecheck.cpp
// Put `-I .` first: a QShield.h inside the core tree would otherwise shadow this one.
#define NO_UEFI
#include "contract_core/pre_qpi_def.h"
#include "qpi/qpi.h"
namespace QPI
{
    // proposal-voting internals that qpi.h declares but only core's contract_def.h defines
    template <uint16 proposalSlotCount, uint64 contractAssetName>
    struct ProposalAndVotingByShareholders { static constexpr uint16 maxProposals = proposalSlotCount; static constexpr uint32 maxVotes = NUMBER_OF_COMPUTORS; };
    template <typename ProposalDataType, uint32 numOfVoters>
    struct ProposalWithAllVoteData { ProposalDataType proposalData; };
}
#define QSHIELD_CONTRACT_INDEX 40
#define CONTRACT_INDEX QSHIELD_CONTRACT_INDEX
#define CONTRACT_STATE_TYPE QSHIELD
#define CONTRACT_STATE2_TYPE QSHIELD2
#include "QShield.h"
static_assert(sizeof(QSHIELD::StateData) < 1024 * 1024 * 1024, "contract state must stay under 1 GiB");
int main() { return 0; }
