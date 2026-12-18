#include <windows.h>
#include <bcrypt.h>
#include <psapi.h>
#include <randomx.h>
#include <yespower.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

extern "C" int vaqyron_prototype_yespower_tls_reference(
    const std::uint8_t* src, std::size_t srclen,
    const yespower_params_t* params, yespower_binary_t* dst);

namespace prototype {

using Clock = std::chrono::steady_clock;
using HeaderBytes = std::array<std::uint8_t, 80>;
using Digest = std::array<std::uint8_t, 32>;

struct InputVector {
    std::string_view name;
    HeaderBytes bytes;
};

struct ProcessMemory {
    std::uint64_t working_set_bytes;
    std::uint64_t private_bytes;
};

struct CsvRecord {
    std::string_view record_type;
    std::string_view algorithm;
    std::string_view status;
    std::string_view measurement;
    std::string_view vector;
    std::string threads;
    std::string samples;
    std::string elapsed_ns;
    std::string ops_per_second;
    std::string p50_ns;
    std::string p95_ns;
    std::string working_set_delta_bytes;
    std::string private_bytes_delta_bytes;
    std::string_view details;
};

std::string CsvEscape(std::string_view value)
{
    std::string escaped;
    escaped.reserve(value.size() + 2);
    escaped.push_back('"');
    for (char ch : value) {
        if (ch == '"') escaped.push_back('"');
        escaped.push_back(ch);
    }
    escaped.push_back('"');
    return escaped;
}

void PrintRecord(const CsvRecord& record)
{
    const std::array<std::string_view, 14> fields{
        record.record_type, record.algorithm, record.status, record.measurement,
        record.vector, record.threads, record.samples, record.elapsed_ns,
        record.ops_per_second, record.p50_ns, record.p95_ns,
        record.working_set_delta_bytes, record.private_bytes_delta_bytes,
        record.details,
    };
    for (std::size_t i{0}; i < fields.size(); ++i) {
        if (i != 0) std::cout << ',';
        std::cout << CsvEscape(fields[i]);
    }
    std::cout << '\n';
}

void PrintHeader()
{
    std::cout << "record_type,algorithm,status,measurement,vector,threads,samples,"
                 "elapsed_ns,ops_per_second,p50_ns,p95_ns,working_set_delta_bytes,"
                 "private_bytes_delta_bytes,details\n";
}

void WriteLE32(HeaderBytes& bytes, std::size_t offset, std::uint32_t value)
{
    for (unsigned int i{0}; i < 4; ++i) {
        bytes[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

InputVector MakeVector(std::string_view name, std::uint8_t merkle_byte,
                       std::uint32_t time, std::uint32_t nonce)
{
    HeaderBytes bytes{};
    WriteLE32(bytes, 0, 1);
    std::fill(bytes.begin() + 4, bytes.begin() + 36, std::uint8_t{0});
    std::fill(bytes.begin() + 36, bytes.begin() + 68, merkle_byte);
    WriteLE32(bytes, 68, time);
    WriteLE32(bytes, 72, 0x1d00ffff);
    WriteLE32(bytes, 76, nonce);
    return {name, bytes};
}

std::vector<InputVector> MakeVectors()
{
    return {
        MakeVector("header-zero", 0x11, 1700000000, 0),
        MakeVector("header-nonce-one", 0x11, 1700000000, 1),
        MakeVector("header-nonce-two", 0x11, 1700000000, 2),
        MakeVector("header-nonce-max", 0x11, 1700000000, UINT32_MAX),
        MakeVector("header-merkle-22", 0x22, 1700000000, 0),
        MakeVector("header-time-plus-one", 0x11, 1700000001, 0),
    };
}

class Sha256dBackend {
public:
    Sha256dBackend()
    {
        const NTSTATUS status{BCryptOpenAlgorithmProvider(
            &m_algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0)};
        if (status < 0) ThrowCng("BCryptOpenAlgorithmProvider", status);
    }

    ~Sha256dBackend()
    {
        if (m_algorithm != nullptr) BCryptCloseAlgorithmProvider(m_algorithm, 0);
    }

    Sha256dBackend(const Sha256dBackend&) = delete;
    Sha256dBackend& operator=(const Sha256dBackend&) = delete;

    Digest Hash(const HeaderBytes& input) const
    {
        const Digest first{Sha256(input.data(), static_cast<ULONG>(input.size()))};
        return Sha256(first.data(), static_cast<ULONG>(first.size()));
    }

private:
    static void ThrowCng(const char* operation, NTSTATUS status)
    {
        throw std::runtime_error{std::string{operation} + " failed with NTSTATUS " +
                                 std::to_string(static_cast<long>(status))};
    }

    Digest Sha256(const std::uint8_t* data, ULONG size) const
    {
        BCRYPT_HASH_HANDLE hash{nullptr};
        NTSTATUS status{BCryptCreateHash(m_algorithm, &hash, nullptr, 0, nullptr, 0, 0)};
        if (status < 0) ThrowCng("BCryptCreateHash", status);

        Digest digest{};
        status = BCryptHashData(hash, const_cast<PUCHAR>(data), size, 0);
        if (status >= 0) {
            status = BCryptFinishHash(hash, digest.data(),
                                      static_cast<ULONG>(digest.size()), 0);
        }
        BCryptDestroyHash(hash);
        if (status < 0) ThrowCng("BCryptHashData/BCryptFinishHash", status);
        return digest;
    }

    BCRYPT_ALG_HANDLE m_algorithm{nullptr};
};

ProcessMemory ReadProcessMemory()
{
    PROCESS_MEMORY_COUNTERS_EX counters{};
    counters.cb = sizeof(counters);
    if (!GetProcessMemoryInfo(GetCurrentProcess(),
                              reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters),
                              sizeof(counters))) {
        throw std::runtime_error{"GetProcessMemoryInfo failed"};
    }
    return {
        static_cast<std::uint64_t>(counters.WorkingSetSize),
        static_cast<std::uint64_t>(counters.PrivateUsage),
    };
}

std::uint64_t Delta(std::uint64_t before, std::uint64_t after)
{
    return after >= before ? after - before : 0;
}

std::string Number(std::uint64_t value)
{
    return std::to_string(value);
}

std::string Rate(std::uint64_t operations, std::uint64_t elapsed_ns)
{
    if (elapsed_ns == 0) return {};
    const long double rate{static_cast<long double>(operations) * 1'000'000'000.0L /
                           static_cast<long double>(elapsed_ns)};
    return std::to_string(static_cast<double>(rate));
}

std::string Hex(const Digest& digest)
{
    constexpr char digits[]{"0123456789abcdef"};
    std::string output;
    output.reserve(digest.size() * 2);
    for (std::uint8_t byte : digest) {
        output.push_back(digits[byte >> 4]);
        output.push_back(digits[byte & 0x0f]);
    }
    return output;
}

bool AtMostTargetOne(const Digest& digest)
{
    // Digest bytes are interpreted as the little-endian uint256 used by this
    // benchmark's threshold comparison.
    for (std::size_t i{digest.size()}; i > 1; --i) {
        if (digest[i - 1] != 0) return false;
    }
    return digest[0] <= 1;
}

bool MeetsBenchmarkTarget(const Digest& digest)
{
    // Fixed compact-target-shaped threshold for benchmark cost only. This is
    // not consensus target decoding or a production PoW validator.
    constexpr std::array<std::uint8_t, 32> target{
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };
    for (std::size_t i{digest.size()}; i > 0; --i) {
        if (digest[i - 1] != target[i - 1]) {
            return digest[i - 1] < target[i - 1];
        }
    }
    return true;
}

std::uint32_t ParseSeconds(int argc, char** argv)
{
    if (argc == 1) return 2;
    if (argc != 3 || std::string_view{argv[1]} != "--seconds") {
        throw std::runtime_error{"usage: vaqyron-pow-prototype [--seconds 1..60]"};
    }
    std::uint32_t seconds{0};
    const std::string_view value{argv[2]};
    const auto [end, error]{std::from_chars(value.data(), value.data() + value.size(), seconds)};
    if (error != std::errc{} || end != value.data() + value.size() ||
        seconds < 1 || seconds > 60) {
        throw std::runtime_error{"--seconds must be an integer from 1 through 60"};
    }
    return seconds;
}

class RandomXBackend {
public:
    RandomXBackend()
        : m_cache{randomx_alloc_cache(RANDOMX_FLAG_JIT), randomx_release_cache}
    {
        if (!m_cache) throw std::runtime_error{"RandomX cache allocation failed"};
        randomx_init_cache(m_cache.get(), kRandomXKey, sizeof(kRandomXKey) - 1);

        m_interpreter_vm.reset(
            randomx_create_vm(RANDOMX_FLAG_DEFAULT, m_cache.get(), nullptr));
        if (!m_interpreter_vm) {
            throw std::runtime_error{"RandomX non-JIT light VM initialization failed"};
        }

        m_jit_flags = randomx_flags{
            RANDOMX_FLAG_JIT | (randomx_get_flags() & RANDOMX_FLAG_HARD_AES)};
        m_jit_light_vm.reset(randomx_create_vm(m_jit_flags, m_cache.get(), nullptr));
        if (!m_jit_light_vm) {
            throw std::runtime_error{"RandomX JIT light VM initialization failed"};
        }

        m_dataset.reset(randomx_alloc_dataset(RANDOMX_FLAG_DEFAULT));
        if (!m_dataset) {
            throw std::runtime_error{
                "RandomX full dataset allocation failed (requires about 2080 MiB)"};
        }
        randomx_init_dataset(
            m_dataset.get(), m_cache.get(), 0, randomx_dataset_item_count());

        m_jit_full_vm.reset(randomx_create_vm(
            m_jit_flags | RANDOMX_FLAG_FULL_MEM, nullptr, m_dataset.get()));
        if (!m_jit_full_vm) {
            throw std::runtime_error{"RandomX JIT full-memory VM initialization failed"};
        }
    }

    Digest HashInterpreter(const HeaderBytes& input) const
    {
        return Hash(m_interpreter_vm.get(), input);
    }

    Digest HashJitLight(const HeaderBytes& input) const
    {
        return Hash(m_jit_light_vm.get(), input);
    }

    Digest HashJitFull(const HeaderBytes& input) const
    {
        return Hash(m_jit_full_vm.get(), input);
    }

    auto MakeFullJitHasher() const
    {
        std::unique_ptr<randomx_vm, decltype(&randomx_destroy_vm)> vm{
            randomx_create_vm(m_jit_flags | RANDOMX_FLAG_FULL_MEM,
                              nullptr, m_dataset.get()),
            randomx_destroy_vm};
        if (!vm) {
            throw std::runtime_error{"RandomX worker JIT VM initialization failed"};
        }
        return [vm = std::move(vm)](const HeaderBytes& input) {
            return Hash(vm.get(), input);
        };
    }

private:
    static constexpr char kRandomXKey[]{"test key 000"};

    static Digest Hash(randomx_vm* vm, const HeaderBytes& input)
    {
        Digest digest{};
        randomx_calculate_hash(vm, input.data(), input.size(), digest.data());
        return digest;
    }

    std::unique_ptr<randomx_cache, decltype(&randomx_release_cache)> m_cache{
        nullptr, randomx_release_cache};
    randomx_flags m_jit_flags{RANDOMX_FLAG_JIT};
    std::unique_ptr<randomx_dataset, decltype(&randomx_release_dataset)> m_dataset{
        nullptr, randomx_release_dataset};
    std::unique_ptr<randomx_vm, decltype(&randomx_destroy_vm)> m_interpreter_vm{
        nullptr, randomx_destroy_vm};
    std::unique_ptr<randomx_vm, decltype(&randomx_destroy_vm)> m_jit_light_vm{
        nullptr, randomx_destroy_vm};
    std::unique_ptr<randomx_vm, decltype(&randomx_destroy_vm)> m_jit_full_vm{
        nullptr, randomx_destroy_vm};
};

yespower_params_t YespowerPrototypeParams()
{
    return {YESPOWER_1_0, 1024, 32, nullptr, 0};
}

Digest HashYespowerOptimized(const HeaderBytes& input)
{
    const yespower_params_t params{YespowerPrototypeParams()};
    yespower_binary_t output{};
    if (yespower_tls(input.data(), input.size(), &params, &output) != 0) {
        throw std::runtime_error{"yespower optimized initialization/hash failed"};
    }
    Digest digest{};
    std::copy(std::begin(output.uc), std::end(output.uc), digest.begin());
    return digest;
}

Digest HashYespowerReference(const HeaderBytes& input)
{
    const yespower_params_t params{YespowerPrototypeParams()};
    yespower_binary_t output{};
    if (vaqyron_prototype_yespower_tls_reference(
            input.data(), input.size(), &params, &output) != 0) {
        throw std::runtime_error{"yespower reference initialization/hash failed"};
    }
    Digest digest{};
    std::copy(std::begin(output.uc), std::end(output.uc), digest.begin());
    return digest;
}

template <typename HashFunction>
void BenchmarkLatency(std::string_view algorithm, std::string_view vector_name,
                      const HeaderBytes& input, std::uint32_t samples,
                      HashFunction hash)
{
    std::vector<std::uint64_t> latency_ns;
    latency_ns.reserve(samples);
    std::uint64_t accepted_count{0};
    const auto total_start{Clock::now()};
    for (std::uint32_t i{0}; i < samples; ++i) {
        const auto start{Clock::now()};
        const Digest digest{hash(input)};
        const bool accepted{MeetsBenchmarkTarget(digest)};
        const auto end{Clock::now()};
        if (accepted) ++accepted_count;
        latency_ns.push_back(
            static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count()));
        if (digest.size() != 32) throw std::runtime_error{"unexpected digest size"};
    }
    const auto total_end{Clock::now()};
    std::sort(latency_ns.begin(), latency_ns.end());
    const std::size_t p50_index{(latency_ns.size() - 1) * 50 / 100};
    const std::size_t p95_index{(latency_ns.size() - 1) * 95 / 100};
    const auto elapsed{std::chrono::duration_cast<std::chrono::nanoseconds>(
        total_end - total_start).count()};
    PrintRecord({
        "measurement", algorithm, "AVAILABLE", "steady_state_verification_latency",
        vector_name, "1", Number(samples), Number(static_cast<std::uint64_t>(elapsed)),
        Rate(samples, static_cast<std::uint64_t>(elapsed)),
        Number(latency_ns[p50_index]), Number(latency_ns[p95_index]),
        {}, {}, "one digest plus fixed benchmark target comparison per sample; accepted=" +
            Number(accepted_count),
    });
}

template <typename HashFactory>
void BenchmarkThroughput(std::string_view algorithm, const InputVector& vector,
                         std::uint32_t thread_count, std::uint32_t seconds,
                         HashFactory make_hash)
{
    std::atomic<std::uint32_t> ready{0};
    std::atomic<bool> start{false};
    std::atomic<std::uint64_t> operations{0};
    std::atomic<std::uint64_t> accepted_operations{0};
    std::mutex error_mutex;
    std::exception_ptr worker_error;
    std::vector<std::thread> workers;
    workers.reserve(thread_count);

    const ProcessMemory before{ReadProcessMemory()};
    for (std::uint32_t thread_id{0}; thread_id < thread_count; ++thread_id) {
        workers.emplace_back([&, thread_id] {
            bool ready_signaled{false};
            try {
                auto hash{make_hash()};
                HeaderBytes input{vector.bytes};
                std::uint32_t nonce{thread_id};
                ready.fetch_add(1, std::memory_order_release);
                ready_signaled = true;
                while (!start.load(std::memory_order_acquire)) std::this_thread::yield();

                std::uint64_t count{0};
                std::uint64_t accepted_count{0};
                const auto deadline{Clock::now() + std::chrono::seconds{seconds}};
                while (Clock::now() < deadline) {
                    WriteLE32(input, 76, nonce++);
                    const Digest digest{hash(input)};
                    if (MeetsBenchmarkTarget(digest)) ++accepted_count;
                    ++count;
                }
                operations.fetch_add(count, std::memory_order_relaxed);
                accepted_operations.fetch_add(accepted_count, std::memory_order_relaxed);
            } catch (...) {
                if (!ready_signaled) {
                    ready.fetch_add(1, std::memory_order_release);
                }
                std::lock_guard<std::mutex> lock{error_mutex};
                if (!worker_error) worker_error = std::current_exception();
            }
        });
    }
    while (ready.load(std::memory_order_acquire) != thread_count) {
        std::this_thread::yield();
    }
    const auto begin{Clock::now()};
    start.store(true, std::memory_order_release);
    for (auto& worker : workers) worker.join();
    const auto end{Clock::now()};
    const ProcessMemory after{ReadProcessMemory()};
    if (worker_error) std::rethrow_exception(worker_error);
    const auto elapsed{std::chrono::duration_cast<std::chrono::nanoseconds>(end - begin).count()};
    const std::uint64_t count{operations.load(std::memory_order_relaxed)};

    PrintRecord({
        "measurement", algorithm, "AVAILABLE", "throughput",
        vector.name, Number(thread_count), Number(count),
        Number(static_cast<std::uint64_t>(elapsed)),
        Rate(count, static_cast<std::uint64_t>(elapsed)), {}, {},
        Number(Delta(before.working_set_bytes, after.working_set_bytes)),
        Number(Delta(before.private_bytes, after.private_bytes)),
        "process-wide memory delta; initialization excluded; accepted=" +
            Number(accepted_operations.load(std::memory_order_relaxed)),
    });
}

template <typename HashFunction>
void BenchmarkInvalidWork(std::string_view algorithm, std::string_view vector_name,
                          const HeaderBytes& input, std::uint32_t samples,
                          HashFunction hash)
{
    std::uint64_t rejected{0};
    const Digest warmup{hash(input)};
    if (AtMostTargetOne(warmup)) {
        throw std::runtime_error{"benchmark warmup input unexpectedly meets target 1"};
    }
    const auto begin{Clock::now()};
    for (std::uint32_t i{0}; i < samples; ++i) {
        HeaderBytes candidate{input};
        WriteLE32(candidate, 76, i);
        const Digest digest{hash(candidate)};
        if (AtMostTargetOne(digest)) {
            throw std::runtime_error{"benchmark input unexpectedly meets target 1"};
        }
        ++rejected;
    }
    const auto end{Clock::now()};
    const auto elapsed{std::chrono::duration_cast<std::chrono::nanoseconds>(end - begin).count()};
    PrintRecord({
        "measurement", algorithm, "AVAILABLE", "invalid_pow_verification",
        vector_name, "1", Number(rejected), Number(static_cast<std::uint64_t>(elapsed)),
        Rate(rejected, static_cast<std::uint64_t>(elapsed)), {}, {}, {}, {},
        "benchmark-only uint256 target=1 comparison; no production validation",
    });
}

void PrintUnavailable(std::string_view algorithm)
{
    PrintRecord({
        "backend", algorithm, "NOT_AVAILABLE", {}, {}, {}, {}, {}, {}, {}, {}, {}, {},
        "dependency not approved or present; no candidate hashing performed",
    });
}

int Run(int argc, char** argv)
{
    const std::uint32_t seconds{ParseSeconds(argc, argv)};
    const auto vectors{MakeVectors()};
    const ProcessMemory before_init{ReadProcessMemory()};
    const auto init_start{Clock::now()};
    Sha256dBackend sha256d;
    const auto init_end{Clock::now()};
    const ProcessMemory after_init{ReadProcessMemory()};
    const auto init_ns{std::chrono::duration_cast<std::chrono::nanoseconds>(
        init_end - init_start).count()};

    PrintHeader();
    PrintRecord({
        "environment", "SHA-256d", "AVAILABLE", "host", {}, {}, {}, {}, {}, {}, {}, {}, {},
        "Windows x64; compiler=MSVC " + Number(_MSC_FULL_VER) +
            "; build=" VAQYRON_BUILD_CONFIG
            "; RandomX commit=" VAQYRON_RANDOMX_COMMIT
            "; yespower commit=" VAQYRON_YESPOWER_COMMIT
            "; logical_processors=" + Number(std::thread::hardware_concurrency()),
    });
    PrintRecord({
        "measurement", "SHA-256d", "AVAILABLE", "initialization",
        {}, "1", "1", Number(static_cast<std::uint64_t>(init_ns)), {}, {}, {},
        Number(Delta(before_init.working_set_bytes, after_init.working_set_bytes)),
        Number(Delta(before_init.private_bytes, after_init.private_bytes)),
        "CNG algorithm-provider initialization",
    });

    for (const auto& vector : vectors) {
        const Digest first{sha256d.Hash(vector.bytes)};
        const Digest second{sha256d.Hash(vector.bytes)};
        if (first != second) throw std::runtime_error{"SHA-256d repeatability check failed"};
        PrintRecord({
            "vector", "SHA-256d", "AVAILABLE", "determinism",
            vector.name, "1", "2", {}, {}, {}, {}, {}, {},
            "repeat outputs match; digest=" + Hex(first),
        });
        BenchmarkLatency("SHA-256d", vector.name, vector.bytes, 100,
                         [&](const HeaderBytes& input) { return sha256d.Hash(input); });
    }

    for (const std::uint32_t threads : {1U, 2U, 4U, 8U}) {
        BenchmarkThroughput("SHA-256d", vectors.front(), threads, seconds,
                            [&] {
                                return [&](const HeaderBytes& input) {
                                    return sha256d.Hash(input);
                                };
                            });
    }

    BenchmarkInvalidWork("SHA-256d", vectors.front().name, vectors.front().bytes, 1000,
                         [&](const HeaderBytes& input) { return sha256d.Hash(input); });

    const ProcessMemory randomx_before{ReadProcessMemory()};
    const auto randomx_start{Clock::now()};
    std::unique_ptr<RandomXBackend> randomx;
    std::string randomx_failure;
    try {
        randomx = std::make_unique<RandomXBackend>();
    } catch (const std::exception& error) {
        randomx_failure = error.what();
    }
    const auto randomx_end{Clock::now()};
    const ProcessMemory randomx_after{ReadProcessMemory()};
    const auto& test_input{vectors.front().bytes};
    const auto randomx_init_ns{std::chrono::duration_cast<std::chrono::nanoseconds>(
        randomx_end - randomx_start).count()};
    if (!randomx) {
        PrintRecord({
            "backend", "RandomX", "NOT_AVAILABLE", "initialization", {}, {}, {}, {}, {}, {}, {},
            Number(Delta(randomx_before.working_set_bytes, randomx_after.working_set_bytes)),
            Number(Delta(randomx_before.private_bytes, randomx_after.private_bytes)),
            "pinned=" VAQYRON_RANDOMX_COMMIT "; initialization failed: " + randomx_failure,
        });
    } else {
        const Digest randomx_interpreter{randomx->HashInterpreter(test_input)};
        const Digest randomx_light_jit{randomx->HashJitLight(test_input)};
        const Digest randomx_full_jit{randomx->HashJitFull(test_input)};
        if (randomx_interpreter != randomx_light_jit ||
            randomx_light_jit != randomx_full_jit) {
            throw std::runtime_error{
                "RandomX interpreter/JIT or light/full-memory output mismatch"};
        }
        PrintRecord({
            "backend", "RandomX", "AVAILABLE", "initialization", {}, "1", "1",
            Number(static_cast<std::uint64_t>(randomx_init_ns)), {}, {}, {},
            Number(Delta(randomx_before.working_set_bytes, randomx_after.working_set_bytes)),
            Number(Delta(randomx_before.private_bytes, randomx_after.private_bytes)),
            "pinned=" VAQYRON_RANDOMX_COMMIT
            "; cache=light (256 MiB); full_dataset=2080 MiB; JIT/light/full and interpreter hashes match"
            "; key=test key 000 (prototype-only); input=header-zero; digest=" +
                Hex(randomx_interpreter),
        });
        BenchmarkLatency("RandomX-full-JIT", vectors.front().name, test_input, 3,
                         [&](const HeaderBytes& input) { return randomx->HashJitFull(input); });
        for (const std::uint32_t threads : {1U, 2U, 4U, 8U}) {
            BenchmarkThroughput("RandomX-full-JIT", vectors.front(), threads, seconds,
                                [&] { return randomx->MakeFullJitHasher(); });
        }
    }

    const ProcessMemory yespower_before{ReadProcessMemory()};
    const auto yespower_start{Clock::now()};
    Digest yespower_opt{};
    Digest yespower_ref{};
    std::string yespower_failure;
    try {
        yespower_opt = HashYespowerOptimized(test_input);
        yespower_ref = HashYespowerReference(test_input);
    } catch (const std::exception& error) {
        yespower_failure = error.what();
    }
    const auto yespower_end{Clock::now()};
    const ProcessMemory yespower_after{ReadProcessMemory()};
    const auto yespower_init_ns{std::chrono::duration_cast<std::chrono::nanoseconds>(
        yespower_end - yespower_start).count()};
    if (!yespower_failure.empty()) {
        PrintRecord({
            "backend", "yespower-1.0", "NOT_AVAILABLE", "initialization", {}, {}, {}, {}, {}, {}, {},
            Number(Delta(yespower_before.working_set_bytes, yespower_after.working_set_bytes)),
            Number(Delta(yespower_before.private_bytes, yespower_after.private_bytes)),
            "pinned=" VAQYRON_YESPOWER_COMMIT "; initialization failed: " + yespower_failure,
        });
    } else {
        if (yespower_opt != yespower_ref) {
            throw std::runtime_error{"yespower optimized/reference output mismatch"};
        }
        PrintRecord({
            "backend", "yespower-1.0", "AVAILABLE", "initialization", {}, "1", "2",
            Number(static_cast<std::uint64_t>(yespower_init_ns)), {}, {}, {},
            Number(Delta(yespower_before.working_set_bytes, yespower_after.working_set_bytes)),
            Number(Delta(yespower_before.private_bytes, yespower_after.private_bytes)),
            "pinned=" VAQYRON_YESPOWER_COMMIT
            "; optimized/reference output match; N=1024,r=32,personalization=NULL "
            "(upstream test-vector profile; prototype-only, not production parameters); digest=" +
                Hex(yespower_opt),
        });
        BenchmarkLatency("yespower-1.0-opt", vectors.front().name, test_input, 3,
                         HashYespowerOptimized);
        for (const std::uint32_t threads : {1U, 2U, 4U, 8U}) {
            BenchmarkThroughput("yespower-1.0-opt", vectors.front(), threads, seconds,
                                [] {
                                    return [](const HeaderBytes& input) {
                                        return HashYespowerOptimized(input);
                                    };
                                });
        }
    }
    return 0;
}

} // namespace prototype

int main(int argc, char** argv)
{
    try {
        return prototype::Run(argc, argv);
    } catch (const std::exception& error) {
        std::cerr << "benchmark error: " << error.what() << '\n';
        return 1;
    }
}
