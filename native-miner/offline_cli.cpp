#include "mining_engine.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

constexpr std::array<std::uint8_t, 80> HEADER_ONE{
    0x04, 0x00, 0x00, 0x00,
    0x1f, 0x1e, 0x1d, 0x1c, 0x1b, 0x1a, 0x19, 0x18,
    0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0x10,
    0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08,
    0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x01, 0xf1, 0x53, 0x65, 0xff, 0xff, 0x7f, 0x1c,
    0x2a, 0x00, 0x00, 0x00,
};

constexpr std::array<std::uint8_t, 80> HEADER_TWO{
    0x05, 0x00, 0x00, 0x00,
    0x3f, 0x3e, 0x3d, 0x3c, 0x3b, 0x3a, 0x39, 0x38,
    0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 0x30,
    0x2f, 0x2e, 0x2d, 0x2c, 0x2b, 0x2a, 0x29, 0x28,
    0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21, 0x20,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x7b, 0xf1, 0x53, 0x65, 0xff, 0xff, 0x7f, 0x1c,
    0x63, 0x00, 0x00, 0x00,
};

constexpr std::array<std::uint8_t, 32> EXPECTED_DIGEST_ONE{
    0xa2, 0x35, 0x87, 0x78, 0xee, 0xc3, 0x8c, 0x3c,
    0xea, 0x83, 0xda, 0xb7, 0x2d, 0x3b, 0xc6, 0x18,
    0x7c, 0x07, 0x45, 0x1d, 0x56, 0x97, 0x1c, 0x33,
    0xd8, 0xef, 0x83, 0x3b, 0x2c, 0x6e, 0x3c, 0x5a,
};

constexpr std::array<std::uint8_t, 32> EXPECTED_DIGEST_TWO{
    0x30, 0x73, 0x6e, 0x42, 0xea, 0xc6, 0x9d, 0x2a,
    0x67, 0xa5, 0x4d, 0x20, 0xec, 0x62, 0xf9, 0x33,
    0xa6, 0x0b, 0x4a, 0x10, 0xac, 0xb5, 0x18, 0x43,
    0x9a, 0x04, 0xbd, 0x2e, 0x66, 0xb1, 0xd6, 0xa6,
};

vaqyron::miner::MiningJob JobFromHeader(const vaqyron::miner::BlockHeaderBytes& header)
{
    vaqyron::miner::MiningJob job{};
    job.network = vaqyron::miner::TESTNET_IDENTITY;
    job.version = static_cast<std::int32_t>(
        std::uint32_t{header[0]} |
        (std::uint32_t{header[1]} << 8) |
        (std::uint32_t{header[2]} << 16) |
        (std::uint32_t{header[3]} << 24));
    std::copy_n(header.begin() + 4, 32, job.previous_block_hash.begin());
    std::copy_n(header.begin() + 36, 32, job.merkle_root.begin());
    const auto read_u32 = [&header](std::size_t offset) {
        return std::uint32_t{header[offset]} |
            (std::uint32_t{header[offset + 1]} << 8) |
            (std::uint32_t{header[offset + 2]} << 16) |
            (std::uint32_t{header[offset + 3]} << 24);
    };
    job.timestamp = read_u32(68);
    job.compact_target = read_u32(72);
    job.nonce = read_u32(76);
    return job;
}

std::string Hex(const std::uint8_t* bytes, std::size_t length)
{
    constexpr char DIGITS[] = "0123456789abcdef";
    std::string text(length * 2, '0');
    for (std::size_t i = 0; i < length; ++i) {
        text[2 * i] = DIGITS[bytes[i] >> 4];
        text[2 * i + 1] = DIGITS[bytes[i] & 15];
    }
    return text;
}

std::string BigEndianHex(const vaqyron::miner::Uint256LE& number)
{
    std::array<std::uint8_t, 32> reversed{};
    std::reverse_copy(number.begin(), number.end(), reversed.begin());
    return Hex(reversed.data(), reversed.size());
}

void Require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error{message};
}

void VerifyInvalidInputsFailClosed(const vaqyron::miner::MiningJob& job)
{
    auto wrong_network = job;
    wrong_network.network.chain_type = "testnet";
    bool rejected = false;
    try {
        (void)vaqyron::miner::SerializeHeader(wrong_network);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    Require(rejected, "self-test did not reject stock TESTNET identity");

    wrong_network = job;
    wrong_network.network.pow.algorithm = "sha256";
    rejected = false;
    try {
        (void)vaqyron::miner::SerializeHeader(wrong_network);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    Require(rejected, "self-test did not reject an unsupported PoW algorithm");

    rejected = false;
    try {
        (void)vaqyron::miner::DecodeTestnetCompactTarget(0x1d80ffff);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    Require(rejected, "self-test did not reject a negative compact target");

    rejected = false;
    try {
        (void)vaqyron::miner::DecodeTestnetCompactTarget(0x23010000);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    Require(rejected, "self-test did not reject a compact target overflow");

    rejected = false;
    try {
        vaqyron::miner::ValidateNonceRange({0xffffffff, 2});
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    Require(rejected, "self-test did not reject an overflowing nonce range");

    rejected = false;
    try {
        vaqyron::miner::ValidateNonceRange({0, vaqyron::miner::MAX_FIXTURE_CANDIDATES + 1});
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    Require(rejected, "self-test did not reject an unbounded fixture range");
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc != 2 || std::string_view{argv[1]} != "--self-test") {
        std::cerr << "Usage: vaqyron-miner-offline.exe --self-test\n"
                     "This executable is offline-only; mining and RPC are not supported.\n";
        return 2;
    }

    try {
        using namespace vaqyron::miner;
        const auto job_one = JobFromHeader(HEADER_ONE);
        const auto job_two = JobFromHeader(HEADER_TWO);
        const auto results_one = EvaluateFixtureCandidates(job_one, {job_one.nonce, 1});
        const auto results_two = EvaluateFixtureCandidates(job_two, {job_two.nonce, 1});
        Require(results_one.front().digest == EXPECTED_DIGEST_ONE, "Core Yespower vector 1 mismatch");
        Require(results_two.front().digest == EXPECTED_DIGEST_TWO, "Core Yespower vector 2 mismatch");
        Require(results_one.front().header == HEADER_ONE, "native header serialization vector 1 mismatch");
        Require(results_two.front().header == HEADER_TWO, "native header serialization vector 2 mismatch");
        VerifyInvalidInputsFailClosed(job_one);

        const auto target_one = DecodeTestnetCompactTarget(job_one.compact_target);
        const auto target_two = DecodeTestnetCompactTarget(job_two.compact_target);
        std::cout << "Core Yespower KATs: 2/2 PASS\n";
        std::cout << "Offline candidate hashes: 2/2; network submissions: none\n";
        for (const auto& result : results_one) {
            std::cout << "fixture=core-kat-1"
                      << " header=" << Hex(result.header.data(), result.header.size())
                      << " target=" << BigEndianHex(target_one)
                      << " nonce=" << result.nonce
                      << " digest=" << Hex(result.digest.data(), result.digest.size())
                      << " meets_target=" << (result.meets_target ? "true" : "false") << '\n';
        }
        for (const auto& result : results_two) {
            std::cout << "fixture=core-kat-2"
                      << " header=" << Hex(result.header.data(), result.header.size())
                      << " target=" << BigEndianHex(target_two)
                      << " nonce=" << result.nonce
                      << " digest=" << Hex(result.digest.data(), result.digest.size())
                      << " meets_target=" << (result.meets_target ? "true" : "false") << '\n';
        }
        std::cout << "Invalid identity, malformed target, and overflowing nonce: rejected\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Offline miner self-test failed: " << error.what() << '\n';
        return 1;
    }
}
