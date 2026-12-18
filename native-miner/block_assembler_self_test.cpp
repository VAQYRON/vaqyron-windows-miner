#include "block_assembler.h"
#include "mining_worker_runtime.h"

#include <consensus/merkle.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <iostream>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace vaqyron::miner;

std::size_t g_assertions{0};
std::size_t g_test_cases{0};

void Require(bool condition, const char* message)
{
    ++g_assertions;
    if (!condition) throw std::runtime_error{message};
}

OfflineTransactionFixture MakeTransactionFixture(bool with_witness = true)
{
    CMutableTransaction mutable_tx;
    mutable_tx.vin.emplace_back(
        COutPoint{Txid::FromUint256(uint256{1}), 0}, CScript{});
    if (with_witness) {
        mutable_tx.vin[0].scriptWitness.stack.emplace_back(
            std::vector<unsigned char>{0x01, 0x02});
    }
    mutable_tx.vout.emplace_back(1, CScript{} << OP_TRUE);
    const CTransaction transaction{std::move(mutable_tx)};

    std::vector<std::uint8_t> serialized;
    VectorWriter writer{serialized, 0};
    ParamsStream stream{writer, TX_WITH_WITNESS};
    stream << transaction;
    return {
        std::move(serialized),
        transaction.GetHash().ToString(),
        transaction.GetWitnessHash().ToString(),
    };
}

OfflineBlockAssemblyInput MakeInput(const OfflineTransactionFixture& fixture)
{
    const auto payout = std::vector<std::uint8_t>{
        0x00, 0x14,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    };
    OfflineBlockAssemblyInput input{
        TESTNET_IDENTITY,
        4,
        std::string{GENESIS_HASH},
        1'800'000'000,
        0x207fffff,
        7,
        102,
        1'200'000'000,
        payout,
        {{0xaa, 0xbb}},
        {"segwit"},
        {fixture},
        true,
        {},
    };

    CMutableTransaction placeholder;
    CBlock witness_block;
    witness_block.vtx.emplace_back(MakeTransactionRef(std::move(placeholder)));
    SpanReader transaction_stream{
        std::span<const std::uint8_t>{fixture.serialized}};
    const CTransaction parsed{deserialize, TX_WITH_WITNESS, transaction_stream};
    Require(transaction_stream.empty(), "fixture transaction did not deserialize fully");
    witness_block.vtx.emplace_back(MakeTransactionRef(parsed));
    const uint256 witness_root = BlockWitnessMerkleRoot(witness_block);
    const std::array<std::uint8_t, 32> reserved_value{};
    uint256 witness_commitment;
    CHash256().Write(witness_root).Write(reserved_value).Finalize(witness_commitment);
    input.default_witness_commitment = {
        0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed,
    };
    input.default_witness_commitment.insert(
        input.default_witness_commitment.end(),
        witness_commitment.begin(),
        witness_commitment.end());
    return input;
}

template <typename Function>
void RequireRejected(Function&& function, const char* message)
{
    bool rejected{false};
    try {
        function();
    } catch (const std::exception&) {
        rejected = true;
    }
    Require(rejected, message);
}

void RunAssemblySelfTest()
{
    const auto fixture = MakeTransactionFixture();
    const auto input = MakeInput(fixture);
    const auto assembled = AssembleOfflineBlock(input);
    Require(assembled.serialized_header.size() == 80,
            "serialized header has incorrect size");
    std::vector<std::uint8_t> expected_header;
    VectorWriter header_writer{expected_header, 0};
    header_writer << assembled.block.GetBlockHeader();
    Require(std::equal(
                assembled.serialized_header.begin(),
                assembled.serialized_header.end(),
                expected_header.begin(),
                expected_header.end()),
            "header bytes disagree with Core serialization");
    Require(assembled.block.vtx.size() == 2,
            "transaction ordering/count changed");
    Require(assembled.block.vtx[1]->GetHash().ToString() == fixture.txid,
            "assembled transaction order changed");
    Require(assembled.block.vtx[1]->GetWitnessHash().ToString() == fixture.wtxid,
            "assembled transaction witness hash changed");
    Require(assembled.block.vtx[0]->vin[0].scriptWitness.stack.size() == 1,
            "coinbase reserved witness value is missing");
    Require(assembled.block.vtx[0]->nLockTime == 101,
            "coinbase locktime is not height minus one");
    Require(assembled.block.vtx[0]->vout.size() == 2,
            "witness commitment output is missing");
    Require(
        std::equal(
            input.payout_script.begin(),
            input.payout_script.end(),
            assembled.block.vtx[0]->vout[0].scriptPubKey.begin(),
            assembled.block.vtx[0]->vout[0].scriptPubKey.end()),
        "fixed test payout script was not preserved");
    Require(
        assembled.block.vtx[0]->vin[0].scriptSig.size() >= 2 &&
            assembled.block.vtx[0]->vin[0].scriptSig[
                assembled.block.vtx[0]->vin[0].scriptSig.size() - 2] == 0xaa &&
            assembled.block.vtx[0]->vin[0].scriptSig.back() == 0xbb,
        "coinbase auxiliary data was not preserved");

    auto bad_txid = input;
    bad_txid.transactions[0].txid = std::string(64, '0');
    RequireRejected(
        [&] { (void)AssembleOfflineBlock(bad_txid); },
        "mismatched txid was accepted");

    auto bad_wtxid = input;
    bad_wtxid.transactions[0].wtxid = std::string(64, '0');
    RequireRejected(
        [&] { (void)AssembleOfflineBlock(bad_wtxid); },
        "mismatched wtxid was accepted");

    auto bad_commitment = input;
    bad_commitment.default_witness_commitment.back() ^= 1;
    RequireRejected(
        [&] { (void)AssembleOfflineBlock(bad_commitment); },
        "mismatched witness commitment was accepted");

    auto unsupported_rule = input;
    unsupported_rule.rules.emplace_back("!future-rule");
    RequireRejected(
        [&] { (void)AssembleOfflineBlock(unsupported_rule); },
        "unsupported template rule was accepted");

    auto trailing_data = input;
    trailing_data.transactions[0].serialized.emplace_back(0);
    RequireRejected(
        [&] { (void)AssembleOfflineBlock(trailing_data); },
        "transaction with trailing data was accepted");

    const auto non_witness_fixture = MakeTransactionFixture(false);
    auto mutated = MakeInput(non_witness_fixture);
    mutated.rules.clear();
    mutated.witness_required = false;
    mutated.default_witness_commitment.clear();
    mutated.transactions = {
        non_witness_fixture,
        non_witness_fixture,
        non_witness_fixture,
    };
    RequireRejected(
        [&] { (void)AssembleOfflineBlock(mutated); },
        "mutated transaction merkle tree was accepted");
}

std::vector<std::uint8_t> AlternatePayoutScript()
{
    std::vector<std::uint8_t> script{0x76, 0xa9, 0x14};
    script.insert(script.end(), 20, 0x22);
    script.emplace_back(0x88);
    script.emplace_back(0xac);
    return script;
}

OfflineBlockAssemblyInput MakeWalletInput(
    const OfflineTransactionFixture& fixture)
{
    auto input = MakeInput(fixture);
    input.payout_script = AlternatePayoutScript();
    return input;
}

WalletPayoutEvidence MakeWalletEvidence(
    const OfflineBlockAssemblyInput& input)
{
    return {
        std::string{CHAIN_TYPE},
        std::string{GENESIS_HASH},
        "offline-wallet",
        "VAQYRON-TESTNET-fixture-address",
        "VAQYRON-TESTNET-fixture-address",
        true,
        input.payout_script,
    };
}

void RunWalletPayoutSelfTest()
{
    const auto fixture = MakeTransactionFixture();
    auto input = MakeWalletInput(fixture);
    const auto payout = MakeWalletEvidence(input);
    const auto assembled = AssembleWalletOwnedBlock(
        input, payout, "offline-wallet");
    const auto& coinbase_output = assembled.block.vtx[0]->vout[0];
    Require(coinbase_output.nValue == input.coinbase_value,
            "wallet payout value changed during assembly");
    Require(
        std::equal(
            payout.script_pub_key.begin(),
            payout.script_pub_key.end(),
            coinbase_output.scriptPubKey.begin(),
            coinbase_output.scriptPubKey.end()),
        "wallet-owned payout script was not assembled");

    const auto fixed_assembly = AssembleOfflineBlock(MakeInput(fixture));
    const auto fixed_input = MakeInput(fixture);
    Require(
        std::equal(
            fixed_input.payout_script.begin(),
            fixed_input.payout_script.end(),
            fixed_assembly.block.vtx[0]->vout[0].scriptPubKey.begin(),
            fixed_assembly.block.vtx[0]->vout[0].scriptPubKey.end()),
        "existing fixed offline payout path changed");

    auto mismatched_script = input;
    mismatched_script.payout_script = fixed_input.payout_script;
    RequireRejected(
        [&] {
            (void)AssembleWalletOwnedBlock(
                mismatched_script, payout, "offline-wallet");
        },
        "mismatched template and wallet payout scripts were accepted");

    auto wrong_wallet = payout;
    wrong_wallet.wallet_name = "different-wallet";
    RequireRejected(
        [&] {
            (void)AssembleWalletOwnedBlock(
                input, wrong_wallet, "offline-wallet");
        },
        "payout evidence for another wallet was accepted");

    auto wrong_chain = payout;
    wrong_chain.chain_type = "main";
    RequireRejected(
        [&] {
            (void)AssembleWalletOwnedBlock(
                input, wrong_chain, "offline-wallet");
        },
        "payout evidence for another chain was accepted");

    auto wrong_genesis = payout;
    wrong_genesis.genesis_hash = std::string(64, '0');
    RequireRejected(
        [&] {
            (void)AssembleWalletOwnedBlock(
                input, wrong_genesis, "offline-wallet");
        },
        "payout evidence with another genesis was accepted");

    auto unowned = payout;
    unowned.is_mine = false;
    RequireRejected(
        [&] {
            (void)AssembleWalletOwnedBlock(
                input, unowned, "offline-wallet");
        },
        "unowned payout address was accepted");

    auto noncanonical = payout;
    noncanonical.canonical_address = "different-address";
    RequireRejected(
        [&] {
            (void)AssembleWalletOwnedBlock(
                input, noncanonical, "offline-wallet");
        },
        "noncanonical payout address was accepted");
}

PowDigestBytes ZeroDigest(const BlockHeaderBytes&)
{
    return {};
}

PowDigestBytes HighDigest(const BlockHeaderBytes&)
{
    PowDigestBytes digest{};
    digest.fill(0xff);
    return digest;
}

void RunRuntimeBoundarySelfTest()
{
    const auto maximum = std::numeric_limits<std::uint32_t>::max();
    const auto full_range = InclusiveNonceRangeToHalfOpen(0, maximum);
    Require(full_range.begin == 0 &&
                full_range.end_exclusive == (std::uint64_t{1} << 32),
            "inclusive UINT32_MAX conversion overflowed");
    const auto last_nonce = InclusiveNonceRangeToHalfOpen(maximum, maximum);
    Require(last_nonce.begin == maximum &&
                last_nonce.end_exclusive == (std::uint64_t{1} << 32),
            "single UINT32_MAX interval is incorrect");
    RequireRejected(
        [&] { (void)InclusiveNonceRangeToHalfOpen(2, 1); },
        "reversed inclusive nonce interval was accepted");

    const auto fixture = MakeTransactionFixture();
    const auto input = MakeWalletInput(fixture);
    const auto payout = MakeWalletEvidence(input);

    {
        MiningWorkerRuntime found_worker{Hasher{&ZeroDigest}};
        found_worker.BeginJob(
            input,
            payout,
            "offline-wallet",
            input.previous_block_hash,
            41,
            {0, 3});
        Require(
            found_worker.StartNextBatch() == RuntimeStartStatus::Started,
            "valid runtime job did not start");
        const auto found = found_worker.Join();
        Require(found.scan.status == ScanStatus::Found && found.scan.attempts == 1,
                "synthetic candidate was not found on the first nonce");
        Require(found.scan.candidate.has_value() && found.candidate_block.has_value(),
                "found runtime result lacks candidate evidence or block");
        Require(found.candidate_block->nNonce == found.scan.candidate->nonce,
                "candidate nonce was not applied to the assembled block");
        std::vector<std::uint8_t> serialized_header;
        VectorWriter header_writer{serialized_header, 0};
        header_writer << found.candidate_block->GetBlockHeader();
        Require(
            std::equal(
                serialized_header.begin(),
                serialized_header.end(),
                found.scan.candidate->header.begin(),
                found.scan.candidate->header.end()),
            "candidate block header disagrees with verified evidence");
    }

    {
        MiningWorkerRuntime last_nonce_worker{Hasher{&ZeroDigest}};
        last_nonce_worker.BeginJob(
            input,
            payout,
            "offline-wallet",
            input.previous_block_hash,
            42,
            last_nonce);
        Require(
            last_nonce_worker.StartNextBatch() == RuntimeStartStatus::Started,
            "UINT32_MAX runtime interval did not start");
        const auto last_nonce_result = last_nonce_worker.Join();
        Require(
            last_nonce_result.scan.status == ScanStatus::Found &&
                last_nonce_result.scan.candidate->nonce == maximum,
            "runtime did not hash UINT32_MAX exactly");
    }

    {
        MiningWorkerRuntime exhausted_worker{Hasher{&HighDigest}};
        exhausted_worker.BeginJob(
            input,
            payout,
            "offline-wallet",
            input.previous_block_hash,
            43,
            {0, 1});
        Require(
            exhausted_worker.StartNextBatch() == RuntimeStartStatus::Started,
            "one-nonce runtime interval did not start");
        const auto exhausted = exhausted_worker.Join();
        Require(
            exhausted.scan.status == ScanStatus::RangeExhausted &&
                exhausted.scan.attempts == 1,
            "bounded runtime interval did not report exhaustion");
    }

    {
        MiningWorkerRuntime cancelled_worker{Hasher{&ZeroDigest}};
        cancelled_worker.BeginJob(
            input,
            payout,
            "offline-wallet",
            input.previous_block_hash,
            44,
            {0, 2});
        cancelled_worker.Cancel();
        Require(
            cancelled_worker.StartNextBatch() == RuntimeStartStatus::Cancelled,
            "pre-cancelled runtime job started hashing");
    }

    {
        MiningWorkerRuntime stale_worker{Hasher{&ZeroDigest}};
        stale_worker.BeginJob(
            input,
            payout,
            "offline-wallet",
            input.previous_block_hash,
            45,
            {0, 2});
        stale_worker.UpdateGeneration(46);
        Require(
            stale_worker.StartNextBatch() == RuntimeStartStatus::StaleGeneration,
            "stale runtime job started hashing");
    }

    auto wrong_parent = input;
    wrong_parent.previous_block_hash = std::string(64, '1');
    MiningWorkerRuntime parent_worker{Hasher{&ZeroDigest}};
    RequireRejected(
        [&] {
            parent_worker.BeginJob(
                wrong_parent,
                payout,
                "offline-wallet",
                input.previous_block_hash,
                47,
                {0, 1});
        },
        "runtime accepted a parent hash different from the validated snapshot");
}

void RunControlledStopSelfTest(bool stale_generation)
{
    std::mutex mutex;
    std::condition_variable condition;
    bool entered{false};
    bool release{false};
    std::atomic_uint32_t hash_calls{0};
    const Hasher blocking_hasher = [&](const BlockHeaderBytes&) {
        std::unique_lock lock{mutex};
        ++hash_calls;
        entered = true;
        condition.notify_all();
        condition.wait(lock, [&] { return release; });
        return PowDigestBytes{};
    };

    const auto fixture = MakeTransactionFixture();
    const auto input = MakeWalletInput(fixture);
    const auto payout = MakeWalletEvidence(input);
    MiningWorkerRuntime runtime{blocking_hasher};
    runtime.BeginJob(
        input,
        payout,
        "offline-wallet",
        input.previous_block_hash,
        51,
        {0, 4});
    Require(
        runtime.StartNextBatch() == RuntimeStartStatus::Started,
        "controlled runtime scan did not start");

    bool hash_entered{false};
    {
        std::unique_lock lock{mutex};
        hash_entered = condition.wait_for(
            lock, std::chrono::seconds{2}, [&] { return entered; });
    }
    if (!hash_entered) {
        {
            std::lock_guard lock{mutex};
            release = true;
        }
        condition.notify_all();
        (void)runtime.Join();
        throw std::runtime_error{"controlled hasher did not start"};
    }

    if (stale_generation) {
        runtime.UpdateGeneration(52);
    } else {
        runtime.Cancel();
    }
    {
        std::lock_guard lock{mutex};
        release = true;
    }
    condition.notify_all();

    const auto result = runtime.Join();
    Require(
        result.scan.status ==
            (stale_generation ? ScanStatus::StaleGeneration : ScanStatus::Cancelled),
        "controlled scan did not stop for cancellation or stale generation");
    Require(result.scan.attempts == 1,
            "controlled stop did not finish at the current hash boundary");
    Require(hash_calls.load() == 1,
            "controlled stop performed unexpected additional hashes");
}

void RunRuntimeLifecycleSelfTest()
{
    RunControlledStopSelfTest(false);
    RunControlledStopSelfTest(true);

    const auto fixture = MakeTransactionFixture();
    const auto input = MakeWalletInput(fixture);
    const auto payout = MakeWalletEvidence(input);
    for (std::uint64_t generation = 60; generation < 63; ++generation) {
        MiningWorkerRuntime runtime{Hasher{&ZeroDigest}};
        runtime.BeginJob(
            input,
            payout,
            "offline-wallet",
            input.previous_block_hash,
            generation,
            {generation - 60, generation - 59});
        Require(
            runtime.StartNextBatch() == RuntimeStartStatus::Started,
            "repeated runtime worker start failed");
        Require(
            runtime.Join().scan.status == ScanStatus::Found,
            "repeated runtime worker join failed");
    }
}

template <typename Function>
void RunCase(const char* name, Function&& function)
{
    function();
    ++g_test_cases;
    std::cout << name << ": PASS\n";
}

void RunSelfTest()
{
    RunCase("block assembly", RunAssemblySelfTest);
    RunCase("wallet payout evidence", RunWalletPayoutSelfTest);
    RunCase("runtime boundaries and candidate verification", RunRuntimeBoundarySelfTest);
    RunCase("runtime cancellation, stale generation, and lifecycle", RunRuntimeLifecycleSelfTest);
}

} // namespace

int main()
{
    try {
        RunSelfTest();
        std::cout << "Core-backed offline block assembly self-test: PASS\n";
        std::cout << "Test groups: " << g_test_cases << '\n';
        std::cout << "Assertions: " << g_assertions << '\n';
        std::cout << "Network access, mining, and block submission: none\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Core-backed offline block assembly self-test failed: "
                  << error.what() << '\n';
        return 1;
    }
}
