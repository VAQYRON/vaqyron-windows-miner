#include "mining_worker_bridge.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>

namespace {

std::uint64_t assertions{0};
std::uint64_t groups{0};

bool MeetsTarget(
    const std::uint8_t* digest,
    const std::array<std::uint8_t, 32>& target)
{
    for (std::size_t index = target.size(); index > 0; --index) {
        if (digest[index - 1] < target[index - 1]) return true;
        if (digest[index - 1] > target[index - 1]) return false;
    }
    return true;
}

void Check(bool condition, const char* message)
{
    ++assertions;
    if (!condition) throw std::runtime_error{message};
}

std::vector<std::uint8_t> FromHex(std::string_view value)
{
    if (value.size() % 2 != 0) throw std::invalid_argument{"odd hexadecimal input"};
    std::vector<std::uint8_t> result;
    result.reserve(value.size() / 2);
    for (std::size_t index = 0; index < value.size(); index += 2) {
        const auto digit = [](char input) -> std::uint8_t {
            if (input >= '0' && input <= '9') return input - '0';
            if (input >= 'a' && input <= 'f') return input - 'a' + 10;
            if (input >= 'A' && input <= 'F') return input - 'A' + 10;
            throw std::invalid_argument{"invalid hexadecimal input"};
        };
        result.push_back(static_cast<std::uint8_t>(
            (digit(value[index]) << 4) | digit(value[index + 1])));
    }
    return result;
}

void BeginGroup(const char* name)
{
    ++groups;
    std::cout << "[group] " << name << '\n';
}

VaqyronMinerScanResultV1 NewResult()
{
    VaqyronMinerScanResultV1 value{};
    value.struct_size = sizeof(value);
    value.abi_version = VAQYRON_MINER_BRIDGE_ABI_VERSION;
    return value;
}

VaqyronMinerCandidateV1 NewCandidate()
{
    VaqyronMinerCandidateV1 value{};
    value.struct_size = sizeof(value);
    value.abi_version = VAQYRON_MINER_BRIDGE_ABI_VERSION;
    return value;
}

VaqyronMinerJobV1 NewJob(
    std::uint64_t nonce_begin,
    std::uint64_t nonce_end,
    std::uint32_t compact_target = 0x207fffff)
{
    VaqyronMinerJobV1 job{};
    job.struct_size = sizeof(job);
    job.abi_version = VAQYRON_MINER_BRIDGE_ABI_VERSION;
    constexpr char chain[] = "vaqyron-testnet";
    constexpr char genesis[] =
        "e4bccdb17adaa76a26e23f67f21062674d30f4476493dfb5f8cf297dc523ef97";
    std::copy(std::begin(chain), std::end(chain), job.chain_type);
    std::copy(std::begin(genesis), std::end(genesis), job.genesis_hash);
    job.header_template[0] = 4;
    for (std::size_t index = 0; index < 32; ++index) {
        job.header_template[4 + index] = static_cast<std::uint8_t>(index + 1);
        job.expected_parent[index] = static_cast<std::uint8_t>(index + 1);
        job.header_template[36 + index] = static_cast<std::uint8_t>(0x55);
    }
    job.header_template[68] = 101;
    job.header_template[72] = static_cast<std::uint8_t>(compact_target);
    job.header_template[73] = static_cast<std::uint8_t>(compact_target >> 8);
    job.header_template[74] = static_cast<std::uint8_t>(compact_target >> 16);
    job.header_template[75] = static_cast<std::uint8_t>(compact_target >> 24);
    const auto nonce = static_cast<std::uint32_t>(nonce_begin);
    job.header_template[76] = static_cast<std::uint8_t>(nonce);
    job.header_template[77] = static_cast<std::uint8_t>(nonce >> 8);
    job.header_template[78] = static_cast<std::uint8_t>(nonce >> 16);
    job.header_template[79] = static_cast<std::uint8_t>(nonce >> 24);
    job.generation = 1;
    job.nonce_begin = nonce_begin;
    job.nonce_end_exclusive = nonce_end;
    return job;
}

void CheckStatus(int32_t status, const char* message)
{
    Check(status == VAQYRON_MINER_BRIDGE_OK, message);
}

void TestAbiAndKnownAnswer()
{
    BeginGroup("ABI layout and Core Yespower known-answer vector");
    VaqyronMinerAbiInfoV1 info{};
    info.struct_size = sizeof(info);
    info.abi_version = VAQYRON_MINER_BRIDGE_ABI_VERSION;
    CheckStatus(vaqyron_miner_bridge_abi_info(&info), "ABI query failed");
    Check(info.abi_version == VAQYRON_MINER_BRIDGE_ABI_VERSION, "ABI version mismatch");
    Check(info.job_size == sizeof(VaqyronMinerJobV1), "job structure size mismatch");
    Check(info.result_size == sizeof(VaqyronMinerScanResultV1), "result structure size mismatch");
    Check(info.candidate_size == sizeof(VaqyronMinerCandidateV1), "candidate structure size mismatch");

    const auto header = FromHex(
        "040000001f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504"
        "0302010000112233445566778899aabbccddeeff00112233445566778899aabb"
        "ccddeeff01f15365ffff7f1c2a000000");
    const auto expected = FromHex(
        "a2358778eec38c3cea83dab72d3bc6187c07451d56971c33d8ef833b2c6e3c5a");
    std::array<std::uint8_t, 32> digest{};
    Check(header.size() == 80, "known-answer header length mismatch");
    CheckStatus(vaqyron_miner_bridge_recompute_digest(
                    header.data(), static_cast<std::uint32_t>(header.size()),
                    digest.data(), digest.size()),
                "known-answer recomputation failed");
    Check(std::equal(digest.begin(), digest.end(), expected.begin()),
          "Core Yespower known-answer vector mismatch");
}

void TestInvalidInputs()
{
    BeginGroup("ABI invalid pointers, lengths, versions, and job validation");
    Check(vaqyron_miner_bridge_abi_info(nullptr) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "null ABI info pointer was accepted");
    Check(vaqyron_miner_bridge_runtime_create(nullptr) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "null runtime output pointer was accepted");
    Check(vaqyron_miner_bridge_submit_job(nullptr, nullptr) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "null submit inputs were accepted");
    Check(vaqyron_miner_bridge_scan(nullptr, nullptr) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "null scan inputs were accepted");
    Check(vaqyron_miner_bridge_cancel(nullptr) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "null cancel handle was accepted");
    Check(vaqyron_miner_bridge_update_generation(nullptr, 1) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "null generation handle was accepted");
    Check(vaqyron_miner_bridge_get_candidate(nullptr, nullptr) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "null candidate inputs were accepted");
    Check(vaqyron_miner_bridge_recompute_digest(nullptr, 80, nullptr, 32) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "null digest buffers were accepted");
    const std::array<std::uint8_t, 79> short_header{};
    std::array<std::uint8_t, 1> short_digest{};
    Check(vaqyron_miner_bridge_recompute_digest(
              short_header.data(), short_header.size(),
              short_digest.data(), short_digest.size()) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "invalid digest lengths were accepted");
    Check(vaqyron_miner_bridge_runtime_destroy(nullptr) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "null destroy handle was accepted");

    VaqyronMinerAbiInfoV1 bad_info{};
    bad_info.struct_size = sizeof(bad_info) - 1;
    bad_info.abi_version = VAQYRON_MINER_BRIDGE_ABI_VERSION;
    Check(vaqyron_miner_bridge_abi_info(&bad_info) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "ABI structure size mismatch was accepted");
    bad_info.struct_size = sizeof(bad_info);
    bad_info.abi_version = VAQYRON_MINER_BRIDGE_ABI_VERSION + 1;
    Check(vaqyron_miner_bridge_abi_info(&bad_info) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "ABI version mismatch was accepted");

    void* runtime = nullptr;
    CheckStatus(vaqyron_miner_bridge_runtime_create(&runtime), "runtime create failed");
    auto invalid_identity = NewJob(0, 1);
    invalid_identity.chain_type[0] = 'x';
    Check(vaqyron_miner_bridge_submit_job(runtime, &invalid_identity) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "invalid TESTNET identity was accepted");
    auto invalid_size = NewJob(0, 1);
    invalid_size.struct_size -= 1;
    Check(vaqyron_miner_bridge_submit_job(runtime, &invalid_size) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "job structure size mismatch was accepted");
    auto bad_parent = NewJob(0, 1);
    bad_parent.expected_parent[0] ^= 0xff;
    Check(vaqyron_miner_bridge_submit_job(runtime, &bad_parent) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "wrong expected parent was accepted");
    auto oversized = NewJob(0, 4097);
    Check(vaqyron_miner_bridge_submit_job(runtime, &oversized) ==
              VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT,
          "4097-attempt batch was accepted");
    CheckStatus(vaqyron_miner_bridge_runtime_destroy(runtime), "runtime destroy failed");
}

void TestCandidateAndNonceBoundary()
{
    BeginGroup("candidate evidence and nonce boundary at 2^32");
    void* runtime = nullptr;
    CheckStatus(vaqyron_miner_bridge_runtime_create(&runtime), "runtime create failed");
    auto job = NewJob(0, 4096);
    CheckStatus(vaqyron_miner_bridge_submit_job(runtime, &job), "job submit failed");
    auto result = NewResult();
    CheckStatus(vaqyron_miner_bridge_scan(runtime, &result), "bounded scan failed");
    Check(result.attempts > 0 && result.attempts <= 4096, "scan attempt bound failed");
    Check(result.status == VAQYRON_MINER_SCAN_FOUND ||
              result.status == VAQYRON_MINER_SCAN_RANGE_EXHAUSTED,
          "scan returned an unexpected status");
    if (result.status == VAQYRON_MINER_SCAN_FOUND) {
        auto candidate = NewCandidate();
        CheckStatus(vaqyron_miner_bridge_get_candidate(runtime, &candidate),
                    "candidate retrieval failed");
        Check(candidate.generation == job.generation, "candidate generation mismatch");
        Check(candidate.nonce < 4096, "candidate nonce is outside the assigned range");
        Check(std::equal(candidate.header, candidate.header + 76, job.header_template),
              "candidate header fields changed");
        Check(candidate.header[76] == static_cast<std::uint8_t>(candidate.nonce) &&
                  candidate.header[77] == static_cast<std::uint8_t>(candidate.nonce >> 8) &&
                  candidate.header[78] == static_cast<std::uint8_t>(candidate.nonce >> 16) &&
                  candidate.header[79] == static_cast<std::uint8_t>(candidate.nonce >> 24),
              "candidate nonce serialization is invalid");
        std::array<std::uint8_t, 32> recomputed{};
        CheckStatus(vaqyron_miner_bridge_recompute_digest(
                        candidate.header, 80, recomputed.data(), recomputed.size()),
                    "candidate digest recomputation failed");
        Check(std::equal(recomputed.begin(), recomputed.end(), candidate.digest),
              "candidate digest evidence mismatch");
        std::array<std::uint8_t, 32> expected_target{};
        expected_target[29] = 0xff;
        expected_target[30] = 0xff;
        expected_target[31] = 0x7f;
        Check(std::equal(expected_target.begin(), expected_target.end(),
                         candidate.target),
              "candidate target evidence mismatch");
        Check(MeetsTarget(recomputed.data(), expected_target),
              "native candidate does not satisfy its target");
    }
    CheckStatus(vaqyron_miner_bridge_runtime_destroy(runtime), "runtime destroy failed");

    runtime = nullptr;
    CheckStatus(vaqyron_miner_bridge_runtime_create(&runtime), "boundary runtime create failed");
    auto boundary = NewJob(UINT32_MAX, std::uint64_t{1} << 32);
    CheckStatus(vaqyron_miner_bridge_submit_job(runtime, &boundary), "boundary job submit failed");
    result = NewResult();
    CheckStatus(vaqyron_miner_bridge_scan(runtime, &result), "boundary scan failed");
    Check(result.attempts == 1, "2^32-exclusive interval did not scan exactly one nonce");
    Check(result.next_nonce == (std::uint64_t{1} << 32),
          "nonce interval end did not preserve 2^32");
    if (result.status == VAQYRON_MINER_SCAN_FOUND) {
        auto candidate = NewCandidate();
        CheckStatus(vaqyron_miner_bridge_get_candidate(runtime, &candidate),
                    "boundary candidate retrieval failed");
        Check(candidate.nonce == UINT32_MAX, "UINT32_MAX candidate nonce changed");
    }
    CheckStatus(vaqyron_miner_bridge_runtime_destroy(runtime), "boundary runtime destroy failed");
}

void TestMaximumAcceptedBoundAndStaleGeneration()
{
    BeginGroup("maximum accepted batch and stale-generation detection");
    void* runtime = nullptr;
    CheckStatus(vaqyron_miner_bridge_runtime_create(&runtime), "runtime create failed");
    auto bounded = NewJob(0, 64, 0x01010000);
    CheckStatus(vaqyron_miner_bridge_submit_job(runtime, &bounded), "bounded job submit failed");
    auto result = NewResult();
    CheckStatus(vaqyron_miner_bridge_scan(runtime, &result), "bounded scan failed");
    Check(result.status == VAQYRON_MINER_SCAN_RANGE_EXHAUSTED,
          "tiny target unexpectedly produced a candidate");
    Check(result.attempts == 64, "worker did not scan the assigned range exactly");
    Check(vaqyron_miner_bridge_scan(runtime, &result) ==
              VAQYRON_MINER_BRIDGE_INVALID_STATE,
          "completed nonce interval was scanned more than once");
    CheckStatus(vaqyron_miner_bridge_runtime_destroy(runtime), "runtime destroy failed");

    runtime = nullptr;
    CheckStatus(vaqyron_miner_bridge_runtime_create(&runtime), "stale runtime create failed");
    auto stale = NewJob(77, 78);
    CheckStatus(vaqyron_miner_bridge_submit_job(runtime, &stale), "stale job submit failed");
    CheckStatus(vaqyron_miner_bridge_update_generation(runtime, 2),
                "generation update failed");
    result = NewResult();
    CheckStatus(vaqyron_miner_bridge_scan(runtime, &result), "stale scan call failed");
    Check(result.status == VAQYRON_MINER_SCAN_STALE_GENERATION,
          "stale generation was not detected before scanning");
    Check(result.attempts == 0, "stale job performed hashing");
    Check(result.next_nonce == 77, "pre-start stale progress did not preserve the range start");
    CheckStatus(vaqyron_miner_bridge_runtime_destroy(runtime), "stale runtime destroy failed");
}

void TestCancellationAndLifecycle()
{
    BeginGroup("cancellation, one-worker ownership, and repeated lifecycle");
    void* runtime = nullptr;
    CheckStatus(vaqyron_miner_bridge_runtime_create(&runtime), "runtime create failed");
    void* overlapping = nullptr;
    Check(vaqyron_miner_bridge_runtime_create(&overlapping) ==
              VAQYRON_MINER_BRIDGE_INVALID_STATE,
          "overlapping worker lifetime was accepted");

    auto before = NewJob(123, 124);
    CheckStatus(vaqyron_miner_bridge_submit_job(runtime, &before), "cancel job submit failed");
    CheckStatus(vaqyron_miner_bridge_cancel(runtime), "pre-scan cancellation failed");
    auto result = NewResult();
    CheckStatus(vaqyron_miner_bridge_scan(runtime, &result), "cancel scan call failed");
    Check(result.status == VAQYRON_MINER_SCAN_CANCELLED,
          "pre-scan cancellation was not observed");
    Check(result.attempts == 0 && result.next_nonce == 123,
          "pre-scan cancellation reported invalid progress");
    CheckStatus(vaqyron_miner_bridge_runtime_destroy(runtime), "cancel runtime destroy failed");

    runtime = nullptr;
    CheckStatus(vaqyron_miner_bridge_runtime_create(&runtime), "during-cancel runtime create failed");
    auto during = NewJob(0, 4096, 0x01010000);
    CheckStatus(vaqyron_miner_bridge_submit_job(runtime, &during), "during-cancel job submit failed");
    int32_t scan_status = VAQYRON_MINER_BRIDGE_INTERNAL_FAILURE;
    result = NewResult();
    std::thread scanner([&] {
        scan_status = vaqyron_miner_bridge_scan(runtime, &result);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds{25});
    CheckStatus(vaqyron_miner_bridge_cancel(runtime), "during-scan cancel failed");
    scanner.join();
    Check(scan_status == VAQYRON_MINER_BRIDGE_OK, "cancelled scan crossed ABI with an error");
    Check(result.status == VAQYRON_MINER_SCAN_CANCELLED,
          "during-scan cancellation was not observed");
    CheckStatus(vaqyron_miner_bridge_runtime_destroy(runtime), "during-cancel destroy failed");

    runtime = nullptr;
    CheckStatus(vaqyron_miner_bridge_runtime_create(&runtime), "stale-during runtime create failed");
    auto stale_during = NewJob(0, 4096, 0x01010000);
    CheckStatus(vaqyron_miner_bridge_submit_job(runtime, &stale_during),
                "stale-during job submit failed");
    scan_status = VAQYRON_MINER_BRIDGE_INTERNAL_FAILURE;
    result = NewResult();
    std::thread stale_scanner([&] {
        scan_status = vaqyron_miner_bridge_scan(runtime, &result);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds{25});
    CheckStatus(vaqyron_miner_bridge_update_generation(runtime, 2),
                "during-scan generation update failed");
    stale_scanner.join();
    Check(scan_status == VAQYRON_MINER_BRIDGE_OK,
          "stale scan crossed ABI with an error");
    Check(result.status == VAQYRON_MINER_SCAN_STALE_GENERATION,
          "generation change during scan was not observed");
    CheckStatus(vaqyron_miner_bridge_runtime_destroy(runtime),
                "stale-during runtime destroy failed");

    for (int iteration = 0; iteration < 3; ++iteration) {
        runtime = nullptr;
        CheckStatus(vaqyron_miner_bridge_runtime_create(&runtime), "repeated create failed");
        CheckStatus(vaqyron_miner_bridge_runtime_destroy(runtime), "repeated destroy failed");
    }
}

void TestConcurrentDestroyAndStaleHandles()
{
    BeginGroup("concurrent destroy leases, stale handles, and double destroy");
    void* runtime = nullptr;
    CheckStatus(vaqyron_miner_bridge_runtime_create(&runtime), "runtime create failed");
    auto job = NewJob(100, 4196, 0x01010000);
    CheckStatus(vaqyron_miner_bridge_submit_job(runtime, &job), "job submit failed");

    auto result = NewResult();
    std::atomic_bool scan_entered{false};
    int32_t scan_status = VAQYRON_MINER_BRIDGE_INTERNAL_FAILURE;
    std::thread scanner([&] {
        scan_entered.store(true, std::memory_order_release);
        scan_status = vaqyron_miner_bridge_scan(runtime, &result);
    });
    while (!scan_entered.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds{25});

    std::atomic_bool destroy_returned{false};
    int32_t destroy_status = VAQYRON_MINER_BRIDGE_INTERNAL_FAILURE;
    std::thread destroyer([&] {
        destroy_status = vaqyron_miner_bridge_runtime_destroy(runtime);
        destroy_returned.store(true, std::memory_order_release);
    });
    std::atomic<int32_t> racing_status{VAQYRON_MINER_BRIDGE_OK};
    std::thread racing_operations([&] {
        while (!destroy_returned.load(std::memory_order_acquire)) {
            const auto cancel_status = vaqyron_miner_bridge_cancel(runtime);
            if (cancel_status != VAQYRON_MINER_BRIDGE_OK &&
                cancel_status != VAQYRON_MINER_BRIDGE_INVALID_STATE) {
                racing_status.store(cancel_status, std::memory_order_release);
                return;
            }
            const auto generation_status =
                vaqyron_miner_bridge_update_generation(runtime, 2);
            if (generation_status != VAQYRON_MINER_BRIDGE_OK &&
                generation_status != VAQYRON_MINER_BRIDGE_INVALID_STATE) {
                racing_status.store(generation_status, std::memory_order_release);
                return;
            }
            std::this_thread::yield();
        }
    });
    racing_operations.join();
    destroyer.join();
    scanner.join();

    Check(destroy_status == VAQYRON_MINER_BRIDGE_OK,
          "concurrent runtime destroy failed");
    Check(scan_status == VAQYRON_MINER_BRIDGE_OK,
          "accepted scan did not finish during concurrent destroy");
    Check(result.status == VAQYRON_MINER_SCAN_CANCELLED ||
              result.status == VAQYRON_MINER_SCAN_STALE_GENERATION,
          "destroy did not stop the active scan");
    Check(racing_status.load(std::memory_order_acquire) ==
              VAQYRON_MINER_BRIDGE_OK,
          "cancel or generation update failed during concurrent destroy");
    Check(vaqyron_miner_bridge_submit_job(runtime, &job) ==
              VAQYRON_MINER_BRIDGE_INVALID_STATE,
          "job submission accepted a destroyed handle");
    Check(vaqyron_miner_bridge_cancel(runtime) == VAQYRON_MINER_BRIDGE_INVALID_STATE,
          "cancel accepted a destroyed handle");
    Check(vaqyron_miner_bridge_update_generation(runtime, 3) ==
              VAQYRON_MINER_BRIDGE_INVALID_STATE,
          "generation update accepted a destroyed handle");
    Check(vaqyron_miner_bridge_scan(runtime, &result) ==
              VAQYRON_MINER_BRIDGE_INVALID_STATE,
          "scan accepted a destroyed handle");
    auto candidate = NewCandidate();
    Check(vaqyron_miner_bridge_get_candidate(runtime, &candidate) ==
              VAQYRON_MINER_BRIDGE_INVALID_STATE,
          "candidate retrieval accepted a destroyed handle");
    Check(vaqyron_miner_bridge_runtime_destroy(runtime) ==
              VAQYRON_MINER_BRIDGE_INVALID_STATE,
          "double destroy was accepted");

    void* next_runtime = nullptr;
    CheckStatus(vaqyron_miner_bridge_runtime_create(&next_runtime),
                "runtime create after destroy failed");
    Check(next_runtime != runtime, "opaque runtime handle was reused");
    Check(vaqyron_miner_bridge_runtime_destroy(next_runtime) ==
              VAQYRON_MINER_BRIDGE_OK,
          "runtime created after destroy could not be destroyed");
}

} // namespace

int main()
{
    try {
        TestAbiAndKnownAnswer();
        TestInvalidInputs();
        TestCandidateAndNonceBoundary();
        TestMaximumAcceptedBoundAndStaleGeneration();
        TestCancellationAndLifecycle();
        TestConcurrentDestroyAndStaleHandles();
        std::cout << "PASS groups=" << groups << " assertions=" << assertions << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL after " << assertions << " assertions: " << error.what() << '\n';
        return 1;
    }
}
