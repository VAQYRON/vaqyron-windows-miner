#ifndef VAQYRON_MINER_MINING_WORKER_RUNTIME_H
#define VAQYRON_MINER_MINING_WORKER_RUNTIME_H

#include "block_assembler.h"
#include "mining_worker.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>

namespace vaqyron::miner {

enum class RuntimeStartStatus {
    Started,
    RangeExhausted,
    Cancelled,
    StaleGeneration,
};

struct RuntimeScanResult {
    ScanResult scan;
    std::optional<CBlock> candidate_block;
};

NonceInterval InclusiveNonceRangeToHalfOpen(
    std::uint32_t begin,
    std::uint32_t end_inclusive);

class MiningWorkerRuntime {
public:
    explicit MiningWorkerRuntime(Hasher hasher = Hasher{&YespowerDigest});
    ~MiningWorkerRuntime() noexcept;

    MiningWorkerRuntime(const MiningWorkerRuntime&) = delete;
    MiningWorkerRuntime& operator=(const MiningWorkerRuntime&) = delete;
    MiningWorkerRuntime(MiningWorkerRuntime&&) = delete;
    MiningWorkerRuntime& operator=(MiningWorkerRuntime&&) = delete;

    void BeginJob(
        const OfflineBlockAssemblyInput& input,
        const WalletPayoutEvidence& payout,
        std::string_view expected_wallet_name,
        std::string_view expected_parent_hash,
        std::uint64_t generation,
        NonceInterval interval);
    void BeginValidatedJob(
        const MiningJob& job,
        const Uint256LE& expected_parent,
        std::uint64_t generation,
        NonceInterval interval);
    RuntimeStartStatus StartNextBatch();
    void Cancel() noexcept;
    void UpdateGeneration(std::uint64_t generation) noexcept;
    RuntimeScanResult Join();
    void Shutdown() noexcept;

private:
    Hasher hasher_;
    BoundedMiningWorker worker_;
    std::optional<OfflineBlockAssemblyResult> assembled_;
    std::optional<ValidatedMiningJobSnapshot> snapshot_;
    std::unique_ptr<NonceRangeAllocator> allocator_;
    std::atomic_bool cancel_requested_{false};
    std::atomic<std::uint64_t> active_generation_{0};
    bool task_active_{false};
};

} // namespace vaqyron::miner

#endif
