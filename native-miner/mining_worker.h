#ifndef VAQYRON_MINER_MINING_WORKER_H
#define VAQYRON_MINER_MINING_WORKER_H

#include "mining_engine.h"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

namespace vaqyron::miner {

inline constexpr std::uint64_t NONCE_SPACE_END{std::uint64_t{1} << 32};
inline constexpr std::uint64_t MAX_SCAN_ATTEMPTS{4096};

struct NonceInterval {
    std::uint64_t begin;
    std::uint64_t end_exclusive;
};

class ValidatedMiningJobSnapshot {
public:
    static ValidatedMiningJobSnapshot Create(
        const MiningJob& job,
        std::uint64_t generation,
        const Uint256LE& expected_parent,
        NonceInterval interval);

    const MiningJob& job() const noexcept { return job_; }
    const Uint256LE& target() const noexcept { return target_; }
    std::uint64_t generation() const noexcept { return generation_; }
    NonceInterval interval() const noexcept { return interval_; }
    bool Contains(std::uint32_t nonce) const noexcept;
    bool SameTemplate(const ValidatedMiningJobSnapshot& other) const noexcept;

private:
    ValidatedMiningJobSnapshot(
        MiningJob job,
        Uint256LE target,
        std::uint64_t generation,
        NonceInterval interval) noexcept;

    MiningJob job_;
    Uint256LE target_;
    std::uint64_t generation_;
    NonceInterval interval_;
};

void ValidateNonceInterval(const NonceInterval& interval);
void ValidateNonOverlappingNonceIntervals(
    const std::vector<NonceInterval>& intervals,
    const NonceInterval& bounds);

class NonceRangeAllocator {
public:
    explicit NonceRangeAllocator(const ValidatedMiningJobSnapshot& snapshot);

    NonceRangeAllocator(const NonceRangeAllocator&) = delete;
    NonceRangeAllocator& operator=(const NonceRangeAllocator&) = delete;

    std::optional<NonceInterval> ReserveNext();
    bool Matches(const ValidatedMiningJobSnapshot& snapshot) const noexcept;

private:
    const ValidatedMiningJobSnapshot snapshot_;
    mutable std::mutex mutex_;
    std::uint64_t next_;
};

enum class ScanStatus {
    Found,
    RangeExhausted,
    Cancelled,
    StaleGeneration,
};

enum class WorkerStartStatus {
    Started,
    RangeExhausted,
};

struct CandidateEvidence {
    std::uint64_t generation;
    std::uint32_t nonce;
    BlockHeaderBytes header;
    PowDigestBytes digest;
    Uint256LE target;
};

struct ScanResult {
    ScanStatus status;
    std::uint64_t attempts;
    std::uint64_t next_nonce;
    std::optional<CandidateEvidence> candidate;
};

using Hasher = std::function<PowDigestBytes(const BlockHeaderBytes&)>;

ScanResult ScanNonceInterval(
    const ValidatedMiningJobSnapshot& snapshot,
    const NonceInterval& interval,
    const std::atomic_bool& cancellation,
    const std::atomic<std::uint64_t>& active_generation,
    const Hasher& hasher);

bool VerifyCandidateEvidence(
    const ValidatedMiningJobSnapshot& snapshot,
    const CandidateEvidence& candidate,
    const Hasher& hasher);

class BoundedMiningWorker {
public:
    explicit BoundedMiningWorker(Hasher hasher = Hasher{&YespowerDigest});
    ~BoundedMiningWorker() noexcept;

    BoundedMiningWorker(const BoundedMiningWorker&) = delete;
    BoundedMiningWorker& operator=(const BoundedMiningWorker&) = delete;
    BoundedMiningWorker(BoundedMiningWorker&&) = delete;
    BoundedMiningWorker& operator=(BoundedMiningWorker&&) = delete;

    WorkerStartStatus Start(
        const ValidatedMiningJobSnapshot& snapshot,
        NonceRangeAllocator& allocator);
    void Cancel() noexcept;
    void UpdateGeneration(std::uint64_t generation) noexcept;
    bool IsRunning() const noexcept;
    ScanResult Join();
    void Shutdown() noexcept;

private:
    void ThreadMain() noexcept;

    Hasher hasher_;
    mutable std::mutex mutex_;
    std::mutex shutdown_mutex_;
    std::condition_variable condition_;
    std::thread thread_;
    std::atomic_bool cancellation_{false};
    std::atomic<std::uint64_t> active_generation_{0};
    std::atomic_bool running_{false};
    bool shutdown_{false};
    bool task_pending_{false};
    bool task_submitted_{false};
    bool task_complete_{false};
    std::optional<ValidatedMiningJobSnapshot> task_snapshot_;
    std::optional<NonceInterval> task_interval_;
    std::optional<ValidatedMiningJobSnapshot> current_snapshot_;
    std::uint64_t next_expected_nonce_{0};
    std::optional<ScanResult> result_;
    std::exception_ptr failure_;
};

} // namespace vaqyron::miner

#endif
