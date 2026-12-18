#include "mining_worker_bridge.h"

#include "mining_worker_runtime.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>

namespace {

using namespace vaqyron::miner;

struct RuntimeHandle {
    MiningWorkerRuntime runtime;
    std::mutex lifecycle_mutex;
    std::condition_variable lifecycle_changed;
    std::size_t active_operations{0};
    bool closing{false};
    std::atomic_bool scan_in_progress{false};
    std::optional<ScanResult> last_scan;
    std::optional<CandidateEvidence> candidate;
    bool job_submitted{false};
    bool scan_completed{false};
    NonceInterval interval{0, 0};
    std::uint64_t generation{0};
    std::uint64_t next_nonce{0};
};

std::mutex g_runtime_registry_mutex;
std::unordered_map<std::uintptr_t, std::shared_ptr<RuntimeHandle>> g_runtime_handles;
std::uintptr_t g_next_runtime_token{1};

class RuntimeLease {
public:
    explicit RuntimeLease(std::shared_ptr<RuntimeHandle> handle) noexcept
        : handle_{std::move(handle)}
    {
    }

    RuntimeLease(const RuntimeLease&) = delete;
    RuntimeLease& operator=(const RuntimeLease&) = delete;

    ~RuntimeLease() noexcept
    {
        if (!handle_) return;
        std::lock_guard lock{handle_->lifecycle_mutex};
        --handle_->active_operations;
        handle_->lifecycle_changed.notify_all();
    }

    RuntimeHandle& operator*() const noexcept { return *handle_; }
    RuntimeHandle* operator->() const noexcept { return handle_.get(); }

private:
    std::shared_ptr<RuntimeHandle> handle_;
};

RuntimeLease AcquireRuntime(void* runtime)
{
    if (runtime == nullptr) throw std::invalid_argument{"runtime handle is null"};
    const auto token = reinterpret_cast<std::uintptr_t>(runtime);
    std::lock_guard registry_lock{g_runtime_registry_mutex};
    const auto found = g_runtime_handles.find(token);
    if (found == g_runtime_handles.end()) {
        throw std::logic_error{"runtime handle is stale or invalid"};
    }
    auto handle = found->second;
    {
        std::lock_guard lifecycle_lock{handle->lifecycle_mutex};
        if (handle->closing) {
            throw std::logic_error{"runtime is closing"};
        }
        ++handle->active_operations;
    }
    return RuntimeLease{std::move(handle)};
}

void* CreateRuntime()
{
    auto handle = std::make_shared<RuntimeHandle>();
    std::lock_guard lock{g_runtime_registry_mutex};
    if (g_next_runtime_token == 0) {
        throw std::runtime_error{"runtime handle identifiers are exhausted"};
    }
    const auto token = g_next_runtime_token;
    if (token == std::numeric_limits<std::uintptr_t>::max()) {
        g_next_runtime_token = 0;
    } else {
        ++g_next_runtime_token;
    }
    const auto inserted = g_runtime_handles.emplace(token, std::move(handle));
    if (!inserted.second) {
        throw std::logic_error{"runtime handle identifier was reused"};
    }
    return reinterpret_cast<void*>(token);
}

void DestroyRuntime(void* runtime)
{
    if (runtime == nullptr) throw std::invalid_argument{"runtime handle is null"};
    const auto token = reinterpret_cast<std::uintptr_t>(runtime);
    std::shared_ptr<RuntimeHandle> handle;
    {
        std::lock_guard registry_lock{g_runtime_registry_mutex};
        const auto found = g_runtime_handles.find(token);
        if (found == g_runtime_handles.end()) {
            throw std::logic_error{"runtime handle is stale or invalid"};
        }
        handle = found->second;
        {
            std::lock_guard lifecycle_lock{handle->lifecycle_mutex};
            if (handle->closing) {
                throw std::logic_error{"runtime is already closing"};
            }
            handle->closing = true;
        }
        g_runtime_handles.erase(found);
    }

    handle->runtime.Cancel();
    std::unique_lock lock{handle->lifecycle_mutex};
    handle->lifecycle_changed.wait(lock, [&] {
        return handle->active_operations == 0;
    });
}

struct ScanGuard {
    RuntimeHandle& handle;
    ~ScanGuard() noexcept
    {
        handle.scan_in_progress.store(false, std::memory_order_release);
    }
};

bool ValidString(const char* value, std::size_t capacity, std::string_view expected)
{
    const auto* terminator = std::find(value, value + capacity, '\0');
    return terminator != value + capacity &&
        static_cast<std::size_t>(terminator - value) == expected.size() &&
        std::equal(expected.begin(), expected.end(), value);
}

std::uint32_t ReadLe32(const std::uint8_t* bytes)
{
    return static_cast<std::uint32_t>(bytes[0]) |
        (static_cast<std::uint32_t>(bytes[1]) << 8) |
        (static_cast<std::uint32_t>(bytes[2]) << 16) |
        (static_cast<std::uint32_t>(bytes[3]) << 24);
}

std::int32_t ReadLeSigned32(const std::uint8_t* bytes)
{
    const auto value = ReadLe32(bytes);
    if (value <= static_cast<std::uint32_t>(INT32_MAX)) {
        return static_cast<std::int32_t>(value);
    }
    return -1 - static_cast<std::int32_t>(UINT32_MAX - value);
}

void RequireStruct(
    std::uint32_t struct_size,
    std::uint32_t abi_version,
    std::size_t expected_size)
{
    if (struct_size != expected_size ||
        abi_version != VAQYRON_MINER_BRIDGE_ABI_VERSION) {
        throw std::invalid_argument{"ABI structure size or version mismatch"};
    }
}

int32_t ErrorCode() noexcept
{
    try {
        throw;
    } catch (const std::invalid_argument&) {
        return VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT;
    } catch (const std::logic_error&) {
        return VAQYRON_MINER_BRIDGE_INVALID_STATE;
    } catch (const std::exception&) {
        return VAQYRON_MINER_BRIDGE_RUNTIME_FAILURE;
    } catch (...) {
        return VAQYRON_MINER_BRIDGE_INTERNAL_FAILURE;
    }
}

std::uint32_t AbiStatus(ScanStatus status)
{
    switch (status) {
    case ScanStatus::Found:
        return VAQYRON_MINER_SCAN_FOUND;
    case ScanStatus::RangeExhausted:
        return VAQYRON_MINER_SCAN_RANGE_EXHAUSTED;
    case ScanStatus::Cancelled:
        return VAQYRON_MINER_SCAN_CANCELLED;
    case ScanStatus::StaleGeneration:
        return VAQYRON_MINER_SCAN_STALE_GENERATION;
    }
    throw std::logic_error{"worker returned an unknown status"};
}

MiningJob JobFromAbi(const VaqyronMinerJobV1& input)
{
    RequireStruct(input.struct_size, input.abi_version, sizeof(input));
    if (!ValidString(input.chain_type, sizeof(input.chain_type), CHAIN_TYPE) ||
        !ValidString(input.genesis_hash, sizeof(input.genesis_hash), GENESIS_HASH)) {
        throw std::invalid_argument{"job identity does not match VAQYRON TESTNET"};
    }

    MiningJob job{};
    job.network = TESTNET_IDENTITY;
    job.version = ReadLeSigned32(input.header_template);
    std::copy_n(input.header_template + 4, 32, job.previous_block_hash.begin());
    std::copy_n(input.header_template + 36, 32, job.merkle_root.begin());
    job.timestamp = ReadLe32(input.header_template + 68);
    job.compact_target = ReadLe32(input.header_template + 72);
    job.nonce = ReadLe32(input.header_template + 76);
    return job;
}

} // namespace

extern "C" {

int32_t VAQYRON_MINER_BRIDGE_CALL vaqyron_miner_bridge_abi_info(
    VaqyronMinerAbiInfoV1* info)
{
    if (info == nullptr) return VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT;
    try {
        RequireStruct(info->struct_size, info->abi_version, sizeof(*info));
        info->job_size = sizeof(VaqyronMinerJobV1);
        info->result_size = sizeof(VaqyronMinerScanResultV1);
        info->candidate_size = sizeof(VaqyronMinerCandidateV1);
        info->reserved = 0;
        return VAQYRON_MINER_BRIDGE_OK;
    } catch (...) {
        return ErrorCode();
    }
}

int32_t VAQYRON_MINER_BRIDGE_CALL vaqyron_miner_bridge_runtime_create(void** runtime)
{
    if (runtime == nullptr) return VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT;
    *runtime = nullptr;
    try {
        *runtime = CreateRuntime();
        return VAQYRON_MINER_BRIDGE_OK;
    } catch (...) {
        return ErrorCode();
    }
}

int32_t VAQYRON_MINER_BRIDGE_CALL vaqyron_miner_bridge_submit_job(
    void* runtime,
    const VaqyronMinerJobV1* job)
{
    if (runtime == nullptr || job == nullptr) {
        return VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT;
    }
    try {
        auto lease = AcquireRuntime(runtime);
        auto& handle = *lease;
        std::lock_guard lock{handle.lifecycle_mutex};
        if (handle.scan_in_progress.load(std::memory_order_acquire)) {
            throw std::logic_error{"cannot replace a job during an active scan"};
        }
        const auto validated_job = JobFromAbi(*job);
        NonceInterval interval{job->nonce_begin, job->nonce_end_exclusive};
        if (interval.begin >= interval.end_exclusive ||
            interval.end_exclusive > NONCE_SPACE_END ||
            interval.end_exclusive - interval.begin > MAX_SCAN_ATTEMPTS ||
            static_cast<std::uint64_t>(validated_job.nonce) != interval.begin) {
            throw std::invalid_argument{"nonce interval is invalid or exceeds the batch bound"};
        }
        handle.runtime.BeginValidatedJob(
            validated_job, [&] {
                Uint256LE parent{};
                std::copy_n(job->expected_parent, parent.size(), parent.begin());
                return parent;
            }(), job->generation, interval);
        handle.last_scan.reset();
        handle.candidate.reset();
        handle.job_submitted = true;
        handle.scan_completed = false;
        handle.interval = interval;
        handle.generation = job->generation;
        handle.next_nonce = interval.begin;
        return VAQYRON_MINER_BRIDGE_OK;
    } catch (...) {
        return ErrorCode();
    }
}

int32_t VAQYRON_MINER_BRIDGE_CALL vaqyron_miner_bridge_scan(
    void* runtime,
    VaqyronMinerScanResultV1* result)
{
    if (runtime == nullptr || result == nullptr) {
        return VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT;
    }
    try {
        RequireStruct(result->struct_size, result->abi_version, sizeof(*result));
        auto lease = AcquireRuntime(runtime);
        auto& handle = *lease;
        {
            std::lock_guard lock{handle.lifecycle_mutex};
            if (!handle.job_submitted) {
                throw std::logic_error{"no validated job has been submitted"};
            }
            if (handle.scan_completed) {
                throw std::logic_error{"the submitted nonce interval has already been scanned"};
            }
            if (handle.scan_in_progress.exchange(true, std::memory_order_acq_rel)) {
                throw std::logic_error{"a scan is already active"};
            }
        }
        const ScanGuard scan_guard{handle};
        const auto start = handle.runtime.StartNextBatch();
        ScanResult scan;
        if (start == RuntimeStartStatus::Started) {
            scan = handle.runtime.Join().scan;
        } else {
            if (start == RuntimeStartStatus::RangeExhausted) {
                throw std::logic_error{"submitted nonce interval was already consumed"};
            }
            const auto status = start == RuntimeStartStatus::Cancelled
                ? ScanStatus::Cancelled
                : ScanStatus::StaleGeneration;
            scan = ScanResult{status, 0, handle.next_nonce, std::nullopt};
        }
        if (scan.attempts > handle.interval.end_exclusive - handle.interval.begin ||
            scan.next_nonce != handle.interval.begin + scan.attempts ||
            scan.next_nonce > handle.interval.end_exclusive) {
            throw std::logic_error{"worker returned inconsistent scan progress"};
        }
        if (scan.status == ScanStatus::Found) {
            if (!scan.candidate ||
                scan.candidate->generation != handle.generation ||
                scan.candidate->nonce < handle.interval.begin ||
                static_cast<std::uint64_t>(scan.candidate->nonce) >=
                    handle.interval.end_exclusive ||
                static_cast<std::uint64_t>(scan.candidate->nonce) + 1 != scan.next_nonce) {
                throw std::logic_error{"worker returned inconsistent candidate evidence"};
            }
        } else if (scan.candidate) {
            throw std::logic_error{"non-found scan unexpectedly returned candidate evidence"};
        }
        if (scan.status == ScanStatus::RangeExhausted &&
            scan.attempts != handle.interval.end_exclusive - handle.interval.begin) {
            throw std::logic_error{"worker exhausted the range with inconsistent attempts"};
        }
        {
            std::lock_guard lock{handle.lifecycle_mutex};
            handle.last_scan = scan;
            handle.candidate = scan.candidate;
            handle.next_nonce = scan.next_nonce;
            handle.scan_completed = true;
        }
        result->status = AbiStatus(scan.status);
        result->reserved = 0;
        result->attempts = scan.attempts;
        result->next_nonce = scan.next_nonce;
        return VAQYRON_MINER_BRIDGE_OK;
    } catch (...) {
        return ErrorCode();
    }
}

int32_t VAQYRON_MINER_BRIDGE_CALL vaqyron_miner_bridge_cancel(void* runtime)
{
    if (runtime == nullptr) return VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT;
    try {
        auto lease = AcquireRuntime(runtime);
        lease->runtime.Cancel();
        return VAQYRON_MINER_BRIDGE_OK;
    } catch (...) {
        return ErrorCode();
    }
}

int32_t VAQYRON_MINER_BRIDGE_CALL vaqyron_miner_bridge_update_generation(
    void* runtime,
    uint64_t generation)
{
    if (runtime == nullptr) return VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT;
    try {
        auto lease = AcquireRuntime(runtime);
        lease->runtime.UpdateGeneration(generation);
        return VAQYRON_MINER_BRIDGE_OK;
    } catch (...) {
        return ErrorCode();
    }
}

int32_t VAQYRON_MINER_BRIDGE_CALL vaqyron_miner_bridge_get_candidate(
    void* runtime,
    VaqyronMinerCandidateV1* candidate)
{
    if (runtime == nullptr || candidate == nullptr) {
        return VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT;
    }
    try {
        RequireStruct(candidate->struct_size, candidate->abi_version, sizeof(*candidate));
        auto lease = AcquireRuntime(runtime);
        auto& handle = *lease;
        std::lock_guard lock{handle.lifecycle_mutex};
        if (handle.scan_in_progress.load(std::memory_order_acquire)) {
            throw std::logic_error{"candidate evidence is not ready during an active scan"};
        }
        if (!handle.candidate) {
            throw std::logic_error{"no candidate evidence is available"};
        }
        candidate->generation = handle.candidate->generation;
        candidate->nonce = handle.candidate->nonce;
        candidate->reserved = 0;
        std::copy(handle.candidate->header.begin(), handle.candidate->header.end(),
                  candidate->header);
        std::copy(handle.candidate->digest.begin(), handle.candidate->digest.end(),
                  candidate->digest);
        std::copy(handle.candidate->target.begin(), handle.candidate->target.end(),
                  candidate->target);
        return VAQYRON_MINER_BRIDGE_OK;
    } catch (...) {
        return ErrorCode();
    }
}

int32_t VAQYRON_MINER_BRIDGE_CALL vaqyron_miner_bridge_recompute_digest(
    const uint8_t* header,
    uint32_t header_length,
    uint8_t* digest,
    uint32_t digest_capacity)
{
    if (header == nullptr || digest == nullptr ||
        header_length != 80 || digest_capacity < 32) {
        return VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT;
    }
    try {
        BlockHeaderBytes header_bytes{};
        std::copy_n(header, header_bytes.size(), header_bytes.begin());
        const auto computed = YespowerDigest(header_bytes);
        std::copy(computed.begin(), computed.end(), digest);
        return VAQYRON_MINER_BRIDGE_OK;
    } catch (...) {
        return ErrorCode();
    }
}

int32_t VAQYRON_MINER_BRIDGE_CALL vaqyron_miner_bridge_runtime_destroy(void* runtime)
{
    if (runtime == nullptr) return VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT;
    try {
        DestroyRuntime(runtime);
        return VAQYRON_MINER_BRIDGE_OK;
    } catch (...) {
        return ErrorCode();
    }
}

} // extern "C"
