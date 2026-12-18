#include "mining_worker_runtime.h"

#include <serialize.h>
#include <streams.h>

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>
#include <vector>

namespace vaqyron::miner {
namespace {

void Require(bool condition, const char* message)
{
    if (!condition) throw std::invalid_argument{message};
}

MiningJob JobFromBlock(const CBlock& block)
{
    MiningJob job{};
    job.network = TESTNET_IDENTITY;
    job.version = block.nVersion;
    std::copy(block.hashPrevBlock.begin(), block.hashPrevBlock.end(),
              job.previous_block_hash.begin());
    std::copy(block.hashMerkleRoot.begin(), block.hashMerkleRoot.end(),
              job.merkle_root.begin());
    job.timestamp = block.nTime;
    job.compact_target = block.nBits;
    job.nonce = block.nNonce;
    return job;
}

BlockHeaderBytes CoreSerializedHeader(const CBlock& block)
{
    std::vector<std::uint8_t> serialized;
    VectorWriter writer{serialized, 0};
    writer << block.GetBlockHeader();
    Require(serialized.size() == BlockHeaderBytes{}.size(),
            "Core serialized header is not 80 bytes");

    BlockHeaderBytes header{};
    std::copy(serialized.begin(), serialized.end(), header.begin());
    return header;
}

} // namespace

NonceInterval InclusiveNonceRangeToHalfOpen(
    std::uint32_t begin,
    std::uint32_t end_inclusive)
{
    Require(begin <= end_inclusive, "inclusive nonce range is reversed");
    return {
        static_cast<std::uint64_t>(begin),
        static_cast<std::uint64_t>(end_inclusive) + 1,
    };
}

MiningWorkerRuntime::MiningWorkerRuntime(Hasher hasher)
    : hasher_{std::move(hasher)},
      worker_{hasher_}
{
    Require(static_cast<bool>(hasher_), "Yespower hasher is not configured");
}

MiningWorkerRuntime::~MiningWorkerRuntime() noexcept
{
    Shutdown();
}

void MiningWorkerRuntime::BeginJob(
    const OfflineBlockAssemblyInput& input,
    const WalletPayoutEvidence& payout,
    std::string_view expected_wallet_name,
    std::string_view expected_parent_hash,
    std::uint64_t generation,
    NonceInterval interval)
{
    if (task_active_) throw std::logic_error{"join the active scan before replacing its job"};
    ValidateNonceInterval(interval);
    const auto expected_parent =
        uint256::FromHex(std::string{expected_parent_hash});
    Require(expected_parent.has_value() && !expected_parent->IsNull(),
            "expected parent hash is malformed or null");

    auto assembled = AssembleWalletOwnedBlock(
        input, payout, expected_wallet_name);
    auto job = JobFromBlock(assembled.block);
    Uint256LE expected_parent_bytes{};
    std::copy(
        expected_parent->begin(),
        expected_parent->end(),
        expected_parent_bytes.begin());
    const auto snapshot = ValidatedMiningJobSnapshot::Create(
        job, generation, expected_parent_bytes, interval);

    assembled_ = std::move(assembled);
    snapshot_ = snapshot;
    allocator_ = std::make_unique<NonceRangeAllocator>(*snapshot_);
    cancel_requested_.store(false, std::memory_order_release);
    active_generation_.store(generation, std::memory_order_release);
}

void MiningWorkerRuntime::BeginValidatedJob(
    const MiningJob& job,
    const Uint256LE& expected_parent,
    std::uint64_t generation,
    NonceInterval interval)
{
    if (task_active_) throw std::logic_error{"join the active scan before replacing its job"};
    ValidateNonceInterval(interval);
    Require(
        static_cast<std::uint64_t>(job.nonce) == interval.begin,
        "job header nonce does not match the assigned range");
    const auto snapshot = ValidatedMiningJobSnapshot::Create(
        job, generation, expected_parent, interval);

    assembled_.reset();
    snapshot_ = snapshot;
    allocator_ = std::make_unique<NonceRangeAllocator>(*snapshot_);
    cancel_requested_.store(false, std::memory_order_release);
    active_generation_.store(generation, std::memory_order_release);
}

RuntimeStartStatus MiningWorkerRuntime::StartNextBatch()
{
    if (!snapshot_ || !allocator_) {
        throw std::logic_error{"a validated mining job is required before scanning"};
    }
    if (task_active_) throw std::logic_error{"join the active scan before starting another"};
    if (cancel_requested_.load(std::memory_order_acquire)) {
        return RuntimeStartStatus::Cancelled;
    }
    if (active_generation_.load(std::memory_order_acquire) != snapshot_->generation()) {
        return RuntimeStartStatus::StaleGeneration;
    }

    const auto status = worker_.Start(*snapshot_, *allocator_);
    if (status == WorkerStartStatus::RangeExhausted) {
        return RuntimeStartStatus::RangeExhausted;
    }

    task_active_ = true;
    if (cancel_requested_.load(std::memory_order_acquire)) {
        worker_.Cancel();
    }
    const auto generation = active_generation_.load(std::memory_order_acquire);
    if (generation != snapshot_->generation()) {
        worker_.UpdateGeneration(generation);
    }
    return RuntimeStartStatus::Started;
}

void MiningWorkerRuntime::Cancel() noexcept
{
    cancel_requested_.store(true, std::memory_order_release);
    worker_.Cancel();
}

void MiningWorkerRuntime::UpdateGeneration(std::uint64_t generation) noexcept
{
    active_generation_.store(generation, std::memory_order_release);
    worker_.UpdateGeneration(generation);
}

RuntimeScanResult MiningWorkerRuntime::Join()
{
    if (!task_active_) throw std::logic_error{"no runtime scan is active"};

    ScanResult scan{};
    try {
        scan = worker_.Join();
    } catch (...) {
        task_active_ = false;
        throw;
    }
    task_active_ = false;

    std::optional<CBlock> candidate_block;
    if (scan.status == ScanStatus::Found) {
        if (!scan.candidate || !snapshot_) {
            throw std::logic_error{"found result is missing validated candidate state"};
        }
        if (!VerifyCandidateEvidence(*snapshot_, *scan.candidate, hasher_)) {
            throw std::runtime_error{"candidate evidence failed independent verification"};
        }

        if (assembled_) {
            CBlock block = assembled_->block;
            block.nNonce = scan.candidate->nonce;
            const auto candidate_job = JobFromBlock(block);
            const auto& original_job = snapshot_->job();
            if (candidate_job.version != original_job.version ||
                candidate_job.previous_block_hash != original_job.previous_block_hash ||
                candidate_job.merkle_root != original_job.merkle_root ||
                candidate_job.timestamp != original_job.timestamp ||
                candidate_job.compact_target != original_job.compact_target) {
                throw std::runtime_error{"candidate block changed validated template fields"};
            }
            if (SerializeHeader(candidate_job) != scan.candidate->header ||
                CoreSerializedHeader(block) != scan.candidate->header) {
                throw std::runtime_error{"candidate header and assembled block disagree"};
            }
            candidate_block = std::move(block);
        }
    } else if (scan.candidate) {
        throw std::logic_error{"non-found result unexpectedly contains candidate evidence"};
    }

    return {std::move(scan), std::move(candidate_block)};
}

void MiningWorkerRuntime::Shutdown() noexcept
{
    worker_.Shutdown();
    task_active_ = false;
    allocator_.reset();
    snapshot_.reset();
    assembled_.reset();
}

} // namespace vaqyron::miner
