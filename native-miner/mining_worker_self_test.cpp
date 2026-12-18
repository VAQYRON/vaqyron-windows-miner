#include "mining_worker.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace vaqyron::miner;

constexpr BlockHeaderBytes HEADER_ONE{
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

constexpr BlockHeaderBytes HEADER_TWO{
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

constexpr PowDigestBytes EXPECTED_DIGEST_ONE{
    0xa2, 0x35, 0x87, 0x78, 0xee, 0xc3, 0x8c, 0x3c,
    0xea, 0x83, 0xda, 0xb7, 0x2d, 0x3b, 0xc6, 0x18,
    0x7c, 0x07, 0x45, 0x1d, 0x56, 0x97, 0x1c, 0x33,
    0xd8, 0xef, 0x83, 0x3b, 0x2c, 0x6e, 0x3c, 0x5a,
};

constexpr PowDigestBytes EXPECTED_DIGEST_TWO{
    0x30, 0x73, 0x6e, 0x42, 0xea, 0xc6, 0x9d, 0x2a,
    0x67, 0xa5, 0x4d, 0x20, 0xec, 0x62, 0xf9, 0x33,
    0xa6, 0x0b, 0x4a, 0x10, 0xac, 0xb5, 0x18, 0x43,
    0x9a, 0x04, 0xbd, 0x2e, 0x66, 0xb1, 0xd6, 0xa6,
};

std::size_t g_assertions{0};
std::size_t g_test_cases{0};

void Check(bool condition, const char* message)
{
    ++g_assertions;
    if (!condition) throw std::runtime_error{message};
}

template <typename Exception, typename Action>
void ExpectThrows(Action&& action, const char* message)
{
    ++g_assertions;
    try {
        std::forward<Action>(action)();
    } catch (const Exception&) {
        return;
    } catch (...) {
        throw std::runtime_error{message};
    }
    throw std::runtime_error{message};
}

template <typename Action>
void RunTest(const char* name, Action&& action)
{
    ++g_test_cases;
    std::forward<Action>(action)();
    std::cout << "PASS " << name << '\n';
}

std::uint32_t ReadLittleEndian32(const std::uint8_t* bytes)
{
    return std::uint32_t{bytes[0]} |
        (std::uint32_t{bytes[1]} << 8) |
        (std::uint32_t{bytes[2]} << 16) |
        (std::uint32_t{bytes[3]} << 24);
}

MiningJob JobFromHeader(const BlockHeaderBytes& header)
{
    MiningJob job{};
    job.network = TESTNET_IDENTITY;
    job.version = static_cast<std::int32_t>(ReadLittleEndian32(header.data()));
    std::copy_n(header.begin() + 4, 32, job.previous_block_hash.begin());
    std::copy_n(header.begin() + 36, 32, job.merkle_root.begin());
    job.timestamp = ReadLittleEndian32(header.data() + 68);
    job.compact_target = ReadLittleEndian32(header.data() + 72);
    job.nonce = ReadLittleEndian32(header.data() + 76);
    return job;
}

ValidatedMiningJobSnapshot MakeSnapshot(
    const MiningJob& job,
    std::uint64_t generation,
    NonceInterval interval)
{
    return ValidatedMiningJobSnapshot::Create(
        job, generation, job.previous_block_hash, interval);
}

PowDigestBytes DigestFilled(std::uint8_t value)
{
    PowDigestBytes digest{};
    digest.fill(value);
    return digest;
}

class ControlledHasher {
public:
    void BlockNext()
    {
        std::lock_guard lock{mutex_};
        block_next_ = true;
        entered_ = false;
        released_ = false;
    }

    bool WaitUntilEntered()
    {
        std::unique_lock lock{mutex_};
        return condition_.wait_for(lock, std::chrono::seconds{5}, [this] { return entered_; });
    }

    void Release()
    {
        {
            std::lock_guard lock{mutex_};
            released_ = true;
        }
        condition_.notify_all();
    }

    PowDigestBytes Hash(const BlockHeaderBytes&)
    {
        std::unique_lock lock{mutex_};
        thread_ids_.push_back(std::this_thread::get_id());
        if (block_next_) {
            block_next_ = false;
            entered_ = true;
            condition_.notify_all();
            condition_.wait(lock, [this] { return released_; });
        }
        const bool throw_error = throw_next_;
        throw_next_ = false;
        lock.unlock();
        if (throw_error) throw std::runtime_error{"controlled Yespower failure"};
        return DigestFilled(0xff);
    }

    void ThrowNext()
    {
        std::lock_guard lock{mutex_};
        throw_next_ = true;
    }

    bool UsedSameThread() const
    {
        std::lock_guard lock{mutex_};
        return thread_ids_.size() >= 2 &&
            std::all_of(thread_ids_.begin(), thread_ids_.end(), [this](std::thread::id id) {
                return id == thread_ids_.front();
            });
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    bool block_next_{false};
    bool entered_{false};
    bool released_{false};
    bool throw_next_{false};
    std::vector<std::thread::id> thread_ids_;
};

int RunTests()
{
    RunTest("Core Yespower known-answer vectors", [] {
        Check(YespowerDigest(HEADER_ONE) == EXPECTED_DIGEST_ONE, "KAT 1 digest mismatch");
        Check(YespowerDigest(HEADER_TWO) == EXPECTED_DIGEST_TWO, "KAT 2 digest mismatch");
    });

    RunTest("header and nonce byte ordering", [] {
        const auto job = JobFromHeader(HEADER_ONE);
        const auto snapshot = MakeSnapshot(job, 1, {42, 43});
        Check(SerializeHeader(snapshot.job()) == HEADER_ONE, "KAT header serialization mismatch");

        std::atomic_bool cancellation{false};
        std::atomic<std::uint64_t> generation{1};
        BlockHeaderBytes observed{};
        const Hasher hasher = [&observed](const BlockHeaderBytes& header) {
            observed = header;
            return DigestFilled(0xff);
        };
        const auto zero_snapshot = MakeSnapshot(job, 2, {0, 1});
        generation.store(2, std::memory_order_release);
        const auto zero_result = ScanNonceInterval(
            zero_snapshot, {0, 1}, cancellation, generation, hasher);
        Check(zero_result.status == ScanStatus::RangeExhausted, "nonce-zero scan status mismatch");
        Check(
            observed[76] == 0 && observed[77] == 0 && observed[78] == 0 && observed[79] == 0,
            "nonce zero was not serialized little-endian");

        const auto maximum = std::numeric_limits<std::uint32_t>::max();
        const auto max_snapshot = MakeSnapshot(job, 3, {maximum, NONCE_SPACE_END});
        generation.store(3, std::memory_order_release);
        const auto max_result = ScanNonceInterval(
            max_snapshot, {maximum, NONCE_SPACE_END}, cancellation, generation, hasher);
        Check(max_result.status == ScanStatus::RangeExhausted, "maximum-nonce scan status mismatch");
        Check(max_result.next_nonce == NONCE_SPACE_END, "nonce interval end wrapped");
        Check(
            observed[76] == 0xff && observed[77] == 0xff &&
                observed[78] == 0xff && observed[79] == 0xff,
            "UINT32_MAX was not serialized little-endian");
    });

    RunTest("compact target validation", [] {
        (void)DecodeTestnetCompactTarget(0x1c7fffff);
        ExpectThrows<std::invalid_argument>(
            [] { (void)DecodeTestnetCompactTarget(0x1cffffff); },
            "negative compact target was accepted");
        ExpectThrows<std::invalid_argument>(
            [] { (void)DecodeTestnetCompactTarget(0x23000001); },
            "overflowing compact target was accepted");
        ExpectThrows<std::invalid_argument>(
            [] { (void)DecodeTestnetCompactTarget(0x01000000); },
            "zero compact target was accepted");
        ExpectThrows<std::invalid_argument>(
            [] { (void)DecodeTestnetCompactTarget(0x2100ffff); },
            "above-limit compact target was accepted");
    });

    RunTest("nonce interval boundaries and overflow rejection", [] {
        ValidateNonceInterval({0, 1});
        ValidateNonceInterval({
            std::numeric_limits<std::uint32_t>::max(),
            NONCE_SPACE_END,
        });
        ExpectThrows<std::invalid_argument>(
            [] { ValidateNonceInterval({4, 4}); },
            "empty nonce interval was accepted");
        ExpectThrows<std::invalid_argument>(
            [] { ValidateNonceInterval({0, NONCE_SPACE_END + 1}); },
            "overflowing nonce interval was accepted");
    });

    RunTest("4096-attempt limit and exhausted range", [] {
        const auto job = JobFromHeader(HEADER_ONE);
        const auto snapshot = MakeSnapshot(job, 10, {0, 4097});
        std::atomic_bool cancellation{false};
        std::atomic<std::uint64_t> generation{10};
        std::size_t calls{0};
        const Hasher hasher = [&calls](const BlockHeaderBytes&) {
            ++calls;
            return DigestFilled(0xff);
        };

        const auto result = ScanNonceInterval(
            snapshot, {0, MAX_SCAN_ATTEMPTS}, cancellation, generation, hasher);
        Check(result.status == ScanStatus::RangeExhausted, "bounded range did not exhaust");
        Check(result.attempts == MAX_SCAN_ATTEMPTS, "scan did not perform exactly 4096 attempts");
        Check(calls == MAX_SCAN_ATTEMPTS, "hasher call count exceeded or missed the bound");
        Check(result.next_nonce == MAX_SCAN_ATTEMPTS, "exhausted scan next nonce mismatch");
        ExpectThrows<std::invalid_argument>(
            [&] {
                (void)ScanNonceInterval(
                    snapshot, {0, MAX_SCAN_ATTEMPTS + 1}, cancellation, generation, hasher);
            },
            "4097-attempt scan was accepted");
    });

    RunTest("range allocator prevents duplicate and overlapping assignments", [] {
        const NonceInterval bounds{0, MAX_SCAN_ATTEMPTS * 2};
        const auto job = JobFromHeader(HEADER_ONE);
        const auto snapshot = MakeSnapshot(job, 9, bounds);
        NonceRangeAllocator allocator{snapshot};
        const auto first = allocator.ReserveNext();
        const auto second = allocator.ReserveNext();
        Check(first.has_value() && second.has_value(), "allocator failed to reserve two ranges");
        Check(first->begin == 0 && first->end_exclusive == MAX_SCAN_ATTEMPTS,
              "first allocation was not the expected half-open range");
        Check(second->begin == first->end_exclusive &&
                  second->end_exclusive == bounds.end_exclusive,
              "second allocation overlapped or skipped the first");
        Check(!allocator.ReserveNext().has_value(), "allocator returned a duplicate exhausted range");
        ValidateNonOverlappingNonceIntervals({*first, *second}, bounds);
        ExpectThrows<std::invalid_argument>(
            [&] { ValidateNonOverlappingNonceIntervals({{0, 3}, {2, 4}}, {0, 4}); },
            "overlapping ranges were accepted");
        ExpectThrows<std::invalid_argument>(
            [&] { ValidateNonOverlappingNonceIntervals({{0, 2}, {0, 2}}, {0, 4}); },
            "duplicate ranges were accepted");
    });

    RunTest("invalid TESTNET identity and wrong parent fail before hashing", [] {
        auto wrong_network = JobFromHeader(HEADER_ONE);
        wrong_network.network.chain_type = "vaqyron-mainnet";
        ExpectThrows<std::invalid_argument>(
            [&] {
                (void)ValidatedMiningJobSnapshot::Create(
                    wrong_network, 1, wrong_network.previous_block_hash, {0, 1});
            },
            "non-TESTNET identity was accepted");

        auto job = JobFromHeader(HEADER_ONE);
        auto wrong_parent = job.previous_block_hash;
        wrong_parent[0] ^= 0x01;
        ExpectThrows<std::invalid_argument>(
            [&] {
                (void)ValidatedMiningJobSnapshot::Create(job, 1, wrong_parent, {0, 1});
            },
            "wrong parent binding was accepted");

        auto invalid_target = job;
        invalid_target.compact_target = 0x2100ffff;
        ExpectThrows<std::invalid_argument>(
            [&] {
                (void)ValidatedMiningJobSnapshot::Create(
                    invalid_target, 1, invalid_target.previous_block_hash, {0, 1});
            },
            "invalid target was accepted into a mining snapshot");
    });

    RunTest("cancellation before and during scanning", [] {
        const auto job = JobFromHeader(HEADER_ONE);
        const auto snapshot = MakeSnapshot(job, 20, {0, 2});
        std::atomic_bool cancellation{true};
        std::atomic<std::uint64_t> generation{20};
        std::size_t calls{0};
        const Hasher hasher = [&calls, &cancellation](const BlockHeaderBytes&) {
            ++calls;
            cancellation.store(true, std::memory_order_release);
            return DigestFilled(0xff);
        };

        const auto before = ScanNonceInterval(
            snapshot, {0, 2}, cancellation, generation, hasher);
        Check(before.status == ScanStatus::Cancelled && before.attempts == 0,
              "pre-scan cancellation was not immediate");
        Check(calls == 0, "pre-scan cancellation still hashed");

        cancellation.store(false, std::memory_order_release);
        const auto during = ScanNonceInterval(
            snapshot, {0, 2}, cancellation, generation, hasher);
        Check(during.status == ScanStatus::Cancelled && during.attempts == 1,
              "in-flight cancellation was not observed after hashing");
        Check(calls == 1, "cancellation allowed another hash");
    });

    RunTest("stale generation before and during scanning", [] {
        const auto job = JobFromHeader(HEADER_ONE);
        const auto snapshot = MakeSnapshot(job, 30, {0, 2});
        std::atomic_bool cancellation{false};
        std::atomic<std::uint64_t> generation{31};
        std::size_t calls{0};
        const Hasher hasher = [&calls, &generation](const BlockHeaderBytes&) {
            ++calls;
            generation.store(31, std::memory_order_release);
            return DigestFilled(0xff);
        };

        const auto before = ScanNonceInterval(
            snapshot, {0, 2}, cancellation, generation, hasher);
        Check(before.status == ScanStatus::StaleGeneration && before.attempts == 0,
              "pre-scan stale generation was not rejected");
        Check(calls == 0, "stale generation before scan still hashed");

        generation.store(30, std::memory_order_release);
        const auto during = ScanNonceInterval(
            snapshot, {0, 2}, cancellation, generation, hasher);
        Check(during.status == ScanStatus::StaleGeneration && during.attempts == 1,
              "mid-scan generation change was not observed");
        Check(calls == 1, "generation change allowed another hash");
    });

    RunTest("candidate evidence verification and repeatability", [] {
        const auto job = JobFromHeader(HEADER_ONE);
        const auto snapshot = MakeSnapshot(job, 40, {0, 4});
        std::atomic_bool cancellation{false};
        std::atomic<std::uint64_t> generation{40};
        const Hasher hasher = [](const BlockHeaderBytes&) { return DigestFilled(0); };
        const auto first = ScanNonceInterval(snapshot, {0, 4}, cancellation, generation, hasher);
        const auto second = ScanNonceInterval(snapshot, {0, 4}, cancellation, generation, hasher);
        Check(first.status == ScanStatus::Found && first.candidate.has_value(),
              "synthetic candidate was not found");
        Check(second.status == first.status &&
                  second.candidate.has_value() == first.candidate.has_value(),
              "identical fixtures produced different results");
        Check(
            second.candidate->nonce == first.candidate->nonce &&
                second.candidate->header == first.candidate->header &&
                second.candidate->digest == first.candidate->digest &&
                second.candidate->target == first.candidate->target &&
                second.candidate->generation == first.candidate->generation,
            "identical fixtures produced different candidate evidence");
        Check(VerifyCandidateEvidence(snapshot, *first.candidate, hasher),
              "valid candidate evidence did not verify");

        auto altered = *first.candidate;
        altered.digest[0] ^= 0x01;
        Check(!VerifyCandidateEvidence(snapshot, altered, hasher),
              "altered candidate digest verified");
        altered = *first.candidate;
        altered.header[0] ^= 0x01;
        Check(!VerifyCandidateEvidence(snapshot, altered, hasher),
              "altered candidate header verified");
        altered = *first.candidate;
        ++altered.generation;
        Check(!VerifyCandidateEvidence(snapshot, altered, hasher),
              "wrong-generation candidate verified");
    });

    RunTest("worker lifecycle, thread reuse, error propagation, and cleanup", [] {
        const auto job = JobFromHeader(HEADER_ONE);
        const auto snapshot = MakeSnapshot(job, 50, {0, MAX_SCAN_ATTEMPTS * 4});
        NonceRangeAllocator allocator{snapshot};
        auto controlled = std::make_shared<ControlledHasher>();
        BoundedMiningWorker worker{
            [controlled](const BlockHeaderBytes& header) { return controlled->Hash(header); }};

        ExpectThrows<std::logic_error>(
            [] {
                BoundedMiningWorker second{[](const BlockHeaderBytes&) {
                    return DigestFilled(0xff);
                }};
            },
            "a second worker instance was allowed");

        controlled->BlockNext();
        Check(worker.Start(snapshot, allocator) == WorkerStartStatus::Started,
              "first worker start failed");
        const bool first_entered = controlled->WaitUntilEntered();
        if (!first_entered) {
            controlled->Release();
            worker.Cancel();
            (void)worker.Join();
            throw std::runtime_error{"controlled hasher did not enter"};
        }
        worker.Cancel();
        controlled->Release();
        const auto cancelled = worker.Join();
        Check(cancelled.status == ScanStatus::Cancelled && cancelled.attempts == 1,
              "worker cancellation result mismatch");
        Check(!worker.IsRunning(), "worker remained active after Join");

        NonceRangeAllocator duplicate_allocator{snapshot};
        ExpectThrows<std::invalid_argument>(
            [&] { (void)worker.Start(snapshot, duplicate_allocator); },
            "worker accepted an already assigned nonce range");

        controlled->BlockNext();
        Check(worker.Start(snapshot, allocator) == WorkerStartStatus::Started,
              "worker did not restart");
        const bool second_entered = controlled->WaitUntilEntered();
        if (!second_entered) {
            controlled->Release();
            worker.Cancel();
            (void)worker.Join();
            throw std::runtime_error{"controlled hasher did not re-enter"};
        }
        worker.UpdateGeneration(51);
        controlled->Release();
        const auto stale = worker.Join();
        Check(stale.status == ScanStatus::StaleGeneration && stale.attempts == 1,
              "worker did not stop on a stale generation");

        controlled->ThrowNext();
        Check(worker.Start(snapshot, allocator) == WorkerStartStatus::Started,
              "worker did not restart after stale work");
        ExpectThrows<std::runtime_error>(
            [&] { (void)worker.Join(); },
            "worker hash exception did not propagate through Join");

        Check(worker.Start(snapshot, allocator) == WorkerStartStatus::Started,
              "worker did not restart after a hash exception");
        const auto exhausted = worker.Join();
        Check(exhausted.status == ScanStatus::RangeExhausted &&
                  exhausted.attempts == MAX_SCAN_ATTEMPTS,
              "restarted worker did not exhaust the next bounded interval");
        Check(controlled->UsedSameThread(), "worker did not reuse its owned thread");

        Check(worker.Start(snapshot, allocator) == WorkerStartStatus::RangeExhausted,
              "worker did not report complete range exhaustion");
        Check(worker.Join().status == ScanStatus::RangeExhausted,
              "full-range exhaustion result was not typed");
        worker.Shutdown();
        Check(!worker.IsRunning(), "worker remained active after Shutdown");
    });

    return 0;
}

} // namespace

int main()
{
    try {
        RunTests();
        std::cout << "Worker offline tests: " << g_test_cases << " PASS / 0 FAIL\n"
                  << "Assertions: " << g_assertions << " PASS / 0 FAIL\n"
                  << "Network submissions: none\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Worker offline test failure after " << g_test_cases
                  << " cases and " << g_assertions << " assertions: "
                  << error.what() << '\n';
        return 1;
    }
}
