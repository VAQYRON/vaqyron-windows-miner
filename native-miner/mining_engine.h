#ifndef VAQYRON_MINER_MINING_ENGINE_H
#define VAQYRON_MINER_MINING_ENGINE_H

#include "yespower_adapter.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace vaqyron::miner {

inline constexpr std::string_view CHAIN_TYPE{"vaqyron-testnet"};
inline constexpr std::string_view GENESIS_HASH{
    "e4bccdb17adaa76a26e23f67f21062674d30f4476493dfb5f8cf297dc523ef97"};
inline constexpr std::uint32_t MAX_FIXTURE_CANDIDATES{8};

struct PowParameters {
    std::string_view algorithm;
    std::string_view version;
    std::uint32_t n;
    std::uint32_t r;
    std::string_view personalization;
};

inline constexpr PowParameters TESTNET_POW{
    "yespower", "1.0", 2048, 16, "VAQYRON:pow:yespower:v1"};

struct NetworkIdentity {
    std::string_view chain_type;
    std::string_view genesis_hash;
    PowParameters pow;
};

inline constexpr NetworkIdentity TESTNET_IDENTITY{
    CHAIN_TYPE, GENESIS_HASH, TESTNET_POW};

using Uint256LE = std::array<std::uint8_t, 32>;

struct MiningJob {
    NetworkIdentity network;
    std::int32_t version;
    Uint256LE previous_block_hash;
    Uint256LE merkle_root;
    std::uint32_t timestamp;
    std::uint32_t compact_target;
    std::uint32_t nonce;
};

struct NonceRange {
    std::uint32_t start;
    std::uint32_t count;
};

struct CandidateResult {
    std::uint32_t nonce;
    BlockHeaderBytes header;
    PowDigestBytes digest;
    bool meets_target;
};

void ValidateNetwork(const NetworkIdentity& network);
Uint256LE DecodeCompactTarget(std::uint32_t compact, const Uint256LE& pow_limit);
Uint256LE DecodeTestnetCompactTarget(std::uint32_t compact);
BlockHeaderBytes SerializeHeader(const MiningJob& job);
bool DigestMeetsTarget(const PowDigestBytes& digest, const Uint256LE& target);
void ValidateJob(const MiningJob& job);
void ValidateNonceRange(const NonceRange& range);
std::vector<CandidateResult> EvaluateFixtureCandidates(
    const MiningJob& job,
    const NonceRange& range);
int RunOfflineSelfTest();

} // namespace vaqyron::miner

#endif
