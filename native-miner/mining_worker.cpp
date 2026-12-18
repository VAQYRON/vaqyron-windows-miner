#include "mining_worker.h"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace vaqyron::miner {
namespace {

std::mutex g_worker_instance_mutex;
bool g_worker_instance_exists{false};

void Require(bool condition, const char* message)
{
    if (!condition) throw std::invalid_argument{message};
}

bool SameInterval(const NonceInterval& left, const NonceInterval& right) noexcept
{
    return left.begin == right.begin && left.end_exclusive == right.end_exclusive;
}

} // namespace

ValidatedMiningJobSnapshot::ValidatedMiningJobSnapshot(
    MiningJob job,
    Uint256LE target,
    std::uint64_t generation,
    NonceInterval interval) noexcept
    : job_{std::move(job)},
      target_{std::move(target)},
      generation_{generation},
      interval_{interval}
{
}

ValidatedMiningJobSnapshot ValidatedMiningJobSnapshot::Create(
    const MiningJob& job,
    std::uint64_t generation,
    const Uint256LE& expected_parent,
    NonceInterval interval)
{
    ValidateJob(job);
    Require(job.previous_block_hash == expected_parent, "job parent does not match expected parent");
    ValidateNonceInterval(interval);

    MiningJob canonical_job = job;
    canonical_job.network = TESTNET_IDENTITY;
    return ValidatedMiningJobSnapshot{
        std::move(canonical_job),
        DecodeTestnetCompactTarget(job.compact_target),
        generation,
        interval,
    };
}

bool ValidatedMiningJobSnapshot::Contains(std::uint32_t nonce) const noexcept
{
    const auto value = static_cast<std::uint64_t>(nonce);
    return value >= interval_.begin && value < interval_.end_exclusive;
}

bool ValidatedMiningJobSnapshot::SameTemplate(
    const ValidatedMiningJobSnapshot& other) const noexcept
{
    return generation_ == other.generation_ &&
        job_.version == other.job_.version &&
        job_.previous_block_hash == other.job_.previous_block_hash &&
        job_.merkle_root == other.job_.merkle_root &&
        job_.timestamp == other.job_.timestamp &&
        job_.compact_target == other.job_.compact_target &&
        target_ == other.target_ &&
        SameInterval(interval_, other.interval_);
}

void ValidateNonceInterval(const NonceInterval& interval)
{
    Require(interval.begin < interval.end_exclusive, "nonce interval must not be empty");
    Require(
        interval.end_exclusive <= NONCE_SPACE_END,
        "nonce interval exceeds the 32-bit nonce space");
}

void ValidateNonOverlappingNonceIntervals(
    const std::vector<NonceInterval>& intervals,
    const NonceInterval& bounds)
{
    ValidateNonceInterval(bounds);
    std::vector<NonceInterval> ordered = intervals;
    for (const auto& interval : ordered) {
        ValidateNonceInterval(interval);
        Require(
            interval.begin >= bounds.begin && interval.end_exclusive <= bounds.end_exclusive,
            "nonce interval is outside its assigned bounds");
    }

    std::sort(ordered.begin(), ordered.end(), [](const auto& left, const auto& right) {
        return left.begin < right.begin ||
            (left.begin == right.begin && left.end_exclusive < right.end_exclusive);
    });
    for (std::size_t index = 1; index < ordered.size(); ++index) {
        Require(
            ordered[index - 1].end_exclusive <= ordered[index].begin,
            "nonce intervals overlap or duplicate an assignment");
    }
}

NonceRangeAllocator::NonceRangeAllocator(const ValidatedMiningJobSnapshot& snapshot)
    : snapshot_{snapshot},
      next_{snapshot.interval().begin}
{
}

std::optional<NonceInterval> NonceRangeAllocator::ReserveNext()
{
    std::lock_guard lock{mutex_};
    if (next_ == snapshot_.interval().end_exclusive) return std::nullopt;

    const auto remaining = snapshot_.interval().end_exclusive - next_;
    const auto count = std::min(remaining, MAX_SCAN_ATTEMPTS);
    const NonceInterval reserved{next_, next_ + count};
    next_ = reserved.end_exclusive;
    return reserved;
}

bool NonceRangeAllocator::Matches(const ValidatedMiningJobSnapshot& snapshot) const noexcept
{
    return snapshot_.SameTemplate(snapshot);
}

ScanResult ScanNonceInterval(
    const ValidatedMiningJobSnapshot& snapshot,
    const NonceInterval& interval,
    const std::atomic_bool& cancellation,
    const std::atomic<std::uint64_t>& active_generation,
    const Hasher& hasher)
{
    ValidateNonceInterval(interval);
    Require(
        interval.begin >= snapshot.interval().begin &&
            interval.end_exclusive <= snapshot.interval().end_exclusive,
        "scan interval is outside the validated job range");
    Require(
        interval.end_exclusive - interval.begin <= MAX_SCAN_ATTEMPTS,
        "scan interval exceeds the 4096-attempt bound");
    Require(static_cast<bool>(hasher), "Yespower hasher is not configured");

    std::uint64_t attempts{0};
    for (std::uint64_t nonce = interval.begin; nonce < interval.end_exclusive; ++nonce) {
        if (cancellation.load(std::memory_order_acquire)) {
            return {ScanStatus::Cancelled, attempts, nonce, std::nullopt};
        }
        if (active_generation.load(std::memory_order_acquire) != snapshot.generation()) {
            return {ScanStatus::StaleGeneration, attempts, nonce, std::nullopt};
        }

        MiningJob candidate_job = snapshot.job();
        candidate_job.nonce = static_cast<std::uint32_t>(nonce);
        const auto header = SerializeHeader(candidate_job);
        const auto digest = hasher(header);
        ++attempts;

        if (cancellation.load(std::memory_order_acquire)) {
            return {ScanStatus::Cancelled, attempts, nonce + 1, std::nullopt};
        }
        if (active_generation.load(std::memory_order_acquire) != snapshot.generation()) {
            return {ScanStatus::StaleGeneration, attempts, nonce + 1, std::nullopt};
        }
        if (DigestMeetsTarget(digest, snapshot.target())) {
            CandidateEvidence evidence{
                snapshot.generation(),
                static_cast<std::uint32_t>(nonce),
                header,
                digest,
                snapshot.target(),
            };
            return {ScanStatus::Found, attempts, nonce + 1, std::move(evidence)};
        }
    }

    return {ScanStatus::RangeExhausted, attempts, interval.end_exclusive, std::nullopt};
}

bool VerifyCandidateEvidence(
    const ValidatedMiningJobSnapshot& snapshot,
    const CandidateEvidence& candidate,
    const Hasher& hasher)
{
    Require(static_cast<bool>(hasher), "Yespower hasher is not configured");
    if (candidate.generation != snapshot.generation() ||
        !snapshot.Contains(candidate.nonce) ||
        candidate.target != snapshot.target()) {
        return false;
    }

    MiningJob candidate_job = snapshot.job();
    candidate_job.nonce = candidate.nonce;
    const auto expected_header = SerializeHeader(candidate_job);
    if (candidate.header != expected_header) return false;

    const auto expected_digest = hasher(expected_header);
    return candidate.digest == expected_digest &&
        DigestMeetsTarget(expected_digest, snapshot.target());
}

BoundedMiningWorker::BoundedMiningWorker(Hasher hasher)
    : hasher_{std::move(hasher)}
{
    Require(static_cast<bool>(hasher_), "Yespower hasher is not configured");
    {
        std::lock_guard lock{g_worker_instance_mutex};
        if (g_worker_instance_exists) {
            throw std::logic_error{"only one bounded mining worker may exist at a time"};
        }
        g_worker_instance_exists = true;
    }

    try {
        thread_ = std::thread{&BoundedMiningWorker::ThreadMain, this};
    } catch (...) {
        std::lock_guard lock{g_worker_instance_mutex};
        g_worker_instance_exists = false;
        throw;
    }
}

BoundedMiningWorker::~BoundedMiningWorker() noexcept
{
    Shutdown();
    std::lock_guard lock{g_worker_instance_mutex};
    g_worker_instance_exists = false;
}

WorkerStartStatus BoundedMiningWorker::Start(
    const ValidatedMiningJobSnapshot& snapshot,
    NonceRangeAllocator& allocator)
{
    std::lock_guard lock{mutex_};
    if (shutdown_) throw std::logic_error{"worker has been shut down"};
    if (task_submitted_) throw std::logic_error{"join the prior scan before starting another"};
    if (!allocator.Matches(snapshot)) {
        throw std::invalid_argument{"nonce allocator does not match the validated job snapshot"};
    }

    result_.reset();
    failure_ = nullptr;
    task_complete_ = false;

    if (current_snapshot_) {
        if (snapshot.generation() < current_snapshot_->generation()) {
            throw std::invalid_argument{"worker cannot restart a stale template generation"};
        }
        if (snapshot.generation() == current_snapshot_->generation() &&
            !snapshot.SameTemplate(*current_snapshot_)) {
            throw std::invalid_argument{"template changed without a generation change"};
        }
    }

    const auto interval = allocator.ReserveNext();
    if (!interval) {
        result_ = ScanResult{
            ScanStatus::RangeExhausted,
            0,
            snapshot.interval().end_exclusive,
            std::nullopt,
        };
        task_submitted_ = true;
        task_complete_ = true;
        return WorkerStartStatus::RangeExhausted;
    }

    if (!current_snapshot_ ||
        snapshot.generation() > current_snapshot_->generation()) {
        current_snapshot_ = snapshot;
        next_expected_nonce_ = snapshot.interval().begin;
    }
    if (interval->begin != next_expected_nonce_) {
        throw std::invalid_argument{"nonce range was already assigned or is out of order"};
    }
    next_expected_nonce_ = interval->end_exclusive;

    task_snapshot_ = snapshot;
    task_interval_ = *interval;
    cancellation_.store(false, std::memory_order_release);
    active_generation_.store(snapshot.generation(), std::memory_order_release);
    task_pending_ = true;
    task_submitted_ = true;
    condition_.notify_one();
    return WorkerStartStatus::Started;
}

void BoundedMiningWorker::Cancel() noexcept
{
    cancellation_.store(true, std::memory_order_release);
}

void BoundedMiningWorker::UpdateGeneration(std::uint64_t generation) noexcept
{
    active_generation_.store(generation, std::memory_order_release);
}

bool BoundedMiningWorker::IsRunning() const noexcept
{
    return running_.load(std::memory_order_acquire);
}

ScanResult BoundedMiningWorker::Join()
{
    std::unique_lock lock{mutex_};
    if (!task_submitted_) throw std::logic_error{"no scan is available to join"};
    condition_.wait(lock, [this] { return task_complete_; });

    const auto failure = failure_;
    auto result = std::move(result_);
    failure_ = nullptr;
    result_.reset();
    task_snapshot_.reset();
    task_interval_.reset();
    task_submitted_ = false;
    task_complete_ = false;
    lock.unlock();

    if (failure) std::rethrow_exception(failure);
    if (!result) throw std::logic_error{"worker completed without a scan result"};
    return std::move(*result);
}

void BoundedMiningWorker::Shutdown() noexcept
{
    std::lock_guard shutdown_lock{shutdown_mutex_};
    {
        std::lock_guard lock{mutex_};
        if (!shutdown_) {
            cancellation_.store(true, std::memory_order_release);
            shutdown_ = true;
        }
    }
    condition_.notify_all();

    if (thread_.joinable()) {
        if (thread_.get_id() == std::this_thread::get_id()) std::terminate();
        thread_.join();
    }
}

void BoundedMiningWorker::ThreadMain() noexcept
{
    for (;;) {
        std::unique_lock lock{mutex_};
        condition_.wait(lock, [this] { return shutdown_ || task_pending_; });
        if (shutdown_ && !task_pending_) return;

        const auto snapshot = std::move(*task_snapshot_);
        const auto interval = *task_interval_;
        task_snapshot_.reset();
        task_interval_.reset();
        task_pending_ = false;
        running_.store(true, std::memory_order_release);
        lock.unlock();

        std::optional<ScanResult> result;
        std::exception_ptr failure;
        try {
            result = ScanNonceInterval(
                snapshot,
                interval,
                cancellation_,
                active_generation_,
                hasher_);
        } catch (...) {
            failure = std::current_exception();
        }

        lock.lock();
        result_ = std::move(result);
        failure_ = failure;
        running_.store(false, std::memory_order_release);
        task_complete_ = true;
        condition_.notify_all();
    }
}

} // namespace vaqyron::miner
