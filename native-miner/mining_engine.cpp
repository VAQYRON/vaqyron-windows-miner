#include "mining_engine.h"

#include <algorithm>
#include <stdexcept>

namespace vaqyron::miner {
namespace {

constexpr Uint256LE TESTNET_POW_LIMIT{
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};

void StoreLittleEndian32(std::uint32_t value, std::uint8_t* output)
{
    for (unsigned int i = 0; i < 4; ++i) {
        output[i] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

bool LessThanOrEqual(const Uint256LE& left, const Uint256LE& right)
{
    for (std::size_t i = left.size(); i-- > 0;) {
        if (left[i] != right[i]) return left[i] < right[i];
    }
    return true;
}

bool IsZero(const Uint256LE& value)
{
    return std::all_of(value.begin(), value.end(), [](std::uint8_t byte) { return byte == 0; });
}

void Require(bool condition, const char* message)
{
    if (!condition) throw std::invalid_argument{message};
}

} // namespace

void ValidateNetwork(const NetworkIdentity& network)
{
    Require(network.chain_type == CHAIN_TYPE, "fixture is not for VAQYRON TESTNET");
    Require(network.genesis_hash == GENESIS_HASH, "fixture genesis does not match VAQYRON TESTNET");
    Require(network.pow.algorithm == TESTNET_POW.algorithm, "unsupported proof-of-work algorithm");
    Require(network.pow.version == TESTNET_POW.version, "unsupported Yespower version");
    Require(network.pow.n == TESTNET_POW.n, "unsupported Yespower N parameter");
    Require(network.pow.r == TESTNET_POW.r, "unsupported Yespower r parameter");
    Require(
        network.pow.personalization == TESTNET_POW.personalization,
        "unsupported Yespower personalization");
}

Uint256LE DecodeCompactTarget(std::uint32_t compact, const Uint256LE& pow_limit)
{
    const int size = static_cast<int>(compact >> 24);
    std::uint32_t word = compact & 0x007fffff;
    Uint256LE target{};

    if (size <= 3) {
        word >>= 8 * (3 - size);
        for (unsigned int i = 0; i < 4; ++i) {
            target[i] = static_cast<std::uint8_t>(word >> (8 * i));
        }
    } else {
        const std::size_t offset = static_cast<std::size_t>(size - 3);
        for (unsigned int i = 0; i < 3; ++i) {
            if (offset + i < target.size()) {
                target[offset + i] = static_cast<std::uint8_t>(word >> (8 * i));
            }
        }
    }

    const bool negative = word != 0 && (compact & 0x00800000) != 0;
    const bool overflow = word != 0 &&
        (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    Require(!negative, "compact target is negative");
    Require(!overflow, "compact target overflows 256 bits");
    Require(!IsZero(target), "compact target is zero");
    Require(LessThanOrEqual(target, pow_limit), "compact target exceeds network proof-of-work limit");
    return target;
}

Uint256LE DecodeTestnetCompactTarget(std::uint32_t compact)
{
    return DecodeCompactTarget(compact, TESTNET_POW_LIMIT);
}

void ValidateJob(const MiningJob& job)
{
    ValidateNetwork(job.network);
    (void)DecodeTestnetCompactTarget(job.compact_target);
}

BlockHeaderBytes SerializeHeader(const MiningJob& job)
{
    ValidateJob(job);
    BlockHeaderBytes header{};
    StoreLittleEndian32(static_cast<std::uint32_t>(job.version), header.data());
    std::copy(job.previous_block_hash.begin(), job.previous_block_hash.end(), header.begin() + 4);
    std::copy(job.merkle_root.begin(), job.merkle_root.end(), header.begin() + 36);
    StoreLittleEndian32(job.timestamp, header.data() + 68);
    StoreLittleEndian32(job.compact_target, header.data() + 72);
    StoreLittleEndian32(job.nonce, header.data() + 76);
    return header;
}

bool DigestMeetsTarget(const PowDigestBytes& digest, const Uint256LE& target)
{
    return LessThanOrEqual(digest, target);
}

void ValidateNonceRange(const NonceRange& range)
{
    Require(range.count != 0, "fixture nonce range must not be empty");
    Require(range.count <= MAX_FIXTURE_CANDIDATES, "fixture nonce range exceeds the offline bound");
    const std::uint64_t end = static_cast<std::uint64_t>(range.start) + range.count;
    Require(end <= (std::uint64_t{1} << 32), "fixture nonce range exceeds the 32-bit nonce space");
}

std::vector<CandidateResult> EvaluateFixtureCandidates(
    const MiningJob& job,
    const NonceRange& range)
{
    ValidateJob(job);
    ValidateNonceRange(range);
    const Uint256LE target = DecodeTestnetCompactTarget(job.compact_target);
    std::vector<CandidateResult> results;
    results.reserve(range.count);

    for (std::uint32_t index = 0; index < range.count; ++index) {
        MiningJob candidate = job;
        candidate.nonce = static_cast<std::uint32_t>(
            static_cast<std::uint64_t>(range.start) + index);
        const BlockHeaderBytes header = SerializeHeader(candidate);
        const PowDigestBytes digest = YespowerDigest(header);
        results.push_back(CandidateResult{
            candidate.nonce,
            header,
            digest,
            DigestMeetsTarget(digest, target),
        });
    }
    return results;
}

} // namespace vaqyron::miner
