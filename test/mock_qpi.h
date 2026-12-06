// Minimal native mock of the QPI surface used by QShield.h.
// Runs the contract logic as plain C++ for unit testing outside qubic/core.
// It does NOT replace a GoogleTest suite inside qubic/core.
#pragma once
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <map>

typedef bool bit;
typedef uint8_t uint8; typedef int8_t sint8;
typedef uint16_t uint16; typedef int16_t sint16;
typedef uint32_t uint32; typedef int32_t sint32;
typedef unsigned long long uint64; typedef long long sint64;

struct id
{
    struct { uint64 _0, _1, _2, _3; } u64;
    id() { u64 = {0, 0, 0, 0}; }
    id(uint64 a, uint64 b, uint64 c, uint64 d) { u64 = {a, b, c, d}; }
    bool operator==(const id& o) const { return !memcmp(&u64, &o.u64, 32); }
    bool operator!=(const id& o) const { return !(*this == o); }
    bool operator<(const id& o) const { return memcmp(&u64, &o.u64, 32) < 0; }
};
static const id NULL_ID(0, 0, 0, 0);

constexpr uint64 NUMBER_OF_COMPUTORS = 676;

namespace QPI
{
    template <typename T> inline static constexpr T div(T a, T b) { return b ? (a / b) : T(0); }
    template <typename T> inline static constexpr T mod(T a, T b) { return b ? (a % b) : 0; }
    template <typename T> inline void setMemory(T& dst, uint8 v) { memset((void*)&dst, v, sizeof(T)); }
    constexpr uint32 QUORUM = (uint32)(NUMBER_OF_COMPUTORS * 2 / 3 + 1);

    template <typename T, uint64 L> struct Array
    {
        T _v[L];
        const T& get(uint64 i) const { return _v[i & (L - 1)]; }
        void set(uint64 i, const T& x) { _v[i & (L - 1)] = x; }
        void setAll(const T& x) { for (uint64 i = 0; i < L; i++) _v[i] = x; }
        static constexpr uint64 capacity() { return L; }
    };

    template <typename S> struct ContractState
    {
        S* s;
        const S& get() const { return *s; }
        S& mut() { return *s; }
    };

    struct NoData {};
    namespace TransferType
    {
        constexpr uint8 standardTransaction = 0;
        constexpr uint8 procedureTransaction = 1;
        constexpr uint8 qpiTransfer = 2;
        constexpr uint8 qpiDistributeDividends = 3;
        constexpr uint8 revenueDonation = 4;
        constexpr uint8 ipoBidRefund = 5;
        constexpr uint8 procedureInvocationByOtherContract = 6;
    };
    struct PostIncomingTransfer_input { id sourceId; sint64 amount; uint8 type; };
}
using namespace QPI;

// ---------------------------------------------------------------- ledger / context
struct MockChain
{
    std::map<id, sint64> balances;
    id computors[676];
    uint32 tick = 1000; uint16 epoch = 250;
    sint64 burned = 0;
};
inline MockChain& chain() { static MockChain c; return c; }

static const id MOCK_CONTRACT_ID(32, 0, 0, 0);
#define SELF MOCK_CONTRACT_ID

struct QpiCtx
{
    id _invocator; sint64 _reward;
    id invocator() const { return _invocator; }
    id originator() const { return _invocator; }
    sint64 invocationReward() const { return _reward; }
    sint64 transfer(const id& to, sint64 amt) const
    {
        auto& b = chain().balances;
        if (amt < 0 || b[MOCK_CONTRACT_ID] < amt) { fprintf(stderr, "MOCK: transfer of %lld exceeds contract balance %lld\n", amt, b[MOCK_CONTRACT_ID]); abort(); }
        b[MOCK_CONTRACT_ID] -= amt; b[to] += amt; return b[MOCK_CONTRACT_ID];
    }
    sint64 burn(sint64 amt) const
    {
        auto& b = chain().balances;
        if (amt < 0 || b[MOCK_CONTRACT_ID] < amt) { fprintf(stderr, "MOCK: burn of %lld exceeds contract balance %lld\n", amt, b[MOCK_CONTRACT_ID]); abort(); }
        b[MOCK_CONTRACT_ID] -= amt; chain().burned += amt; return b[MOCK_CONTRACT_ID];
    }
    uint32 tick() const { return chain().tick; }
    uint16 epoch() const { return chain().epoch; }
    id computor(uint16 i) const { return i < 676 ? chain().computors[i] : NULL_ID; }
};

struct ContractBase {};
#define SELF_INDEX 32
#define LOG_INFO(x) ((void)(x))
#define CALL(fn, in, out) do { fn##_locals* __l = (fn##_locals*)calloc(1, sizeof(fn##_locals)); fn(qpi, state, in, out, *__l); free(__l); } while (0)
#define PUBLIC_PROCEDURE_WITH_LOCALS(n) static void n(const QpiCtx& qpi, ContractState<StateData>& state, const n##_input& input, n##_output& output, n##_locals& locals)
#define PUBLIC_PROCEDURE(n) struct n##_locals {}; PUBLIC_PROCEDURE_WITH_LOCALS(n)
#define PRIVATE_PROCEDURE_WITH_LOCALS(n) static void n(const QpiCtx& qpi, ContractState<StateData>& state, n##_input& input, n##_output& output, n##_locals& locals)
#define PRIVATE_PROCEDURE(n) struct n##_locals {}; PRIVATE_PROCEDURE_WITH_LOCALS(n)
#define PUBLIC_FUNCTION_WITH_LOCALS(n) static void n(const QpiCtx& qpi, ContractState<StateData>& state, n##_input& input, n##_output& output, n##_locals& locals)
#define PUBLIC_FUNCTION(n) struct n##_locals {}; PUBLIC_FUNCTION_WITH_LOCALS(n)
#define PRIVATE_FUNCTION_WITH_LOCALS(n) PUBLIC_FUNCTION_WITH_LOCALS(n)
#define PRIVATE_FUNCTION(n) PUBLIC_FUNCTION(n)
#define REGISTER_USER_FUNCTIONS_AND_PROCEDURES() static void registerAll()
#define REGISTER_USER_FUNCTION(n, i) {}
#define REGISTER_USER_PROCEDURE(n, i) {}
#define POST_INCOMING_TRANSFER_WITH_LOCALS() static void postIncomingTransfer(const QpiCtx& qpi, ContractState<StateData>& state, const PostIncomingTransfer_input& input, POST_INCOMING_TRANSFER_locals& locals)
#define INITIALIZE() static void initialize(const QpiCtx& qpi, ContractState<StateData>& state)
#define END_EPOCH_WITH_LOCALS() static void endEpoch(const QpiCtx& qpi, ContractState<StateData>& state, END_EPOCH_locals& locals)
