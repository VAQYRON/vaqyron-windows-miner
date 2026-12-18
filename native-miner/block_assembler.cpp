#include "block_assembler.h"

#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <set>
#include <stdexcept>
#include <utility>

namespace vaqyron::miner {
namespace {

constexpr std::size_t MAX_TRANSACTION_BYTES{8 * 1024 * 1024};
constexpr std::size_t MAX_BLOCK_TRANSACTIONS{100'000};
constexpr std::size_t MAX_COINBASE_AUX_BYTES{100};
constexpr std::int64_t MAX_COINBASE_VALUE{24'000'000LL * 100'000'000LL};
constexpr std::array<std::uint8_t, 22> TEST_PAYOUT_SCRIPT{
    0x00, 0x14,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
};
constexpr std::array<std::uint8_t, 6> WITNESS_COMMITMENT_PREFIX{
    0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed,
};

void Require(bool condition, const char* message)
{
    if (!condition) throw std::invalid_argument{message};
}

void ValidateOfflineNetwork(const NetworkIdentity& network)
{
    Require(network.chain_type == CHAIN_TYPE, "unsupported chain type");
    Require(network.genesis_hash == GENESIS_HASH, "wrong VAQYRON TESTNET genesis");
    Require(network.pow.algorithm == TESTNET_POW.algorithm, "unsupported PoW algorithm");
    Require(network.pow.version == TESTNET_POW.version, "unsupported PoW version");
    Require(network.pow.n == TESTNET_POW.n && network.pow.r == TESTNET_POW.r,
            "unsupported PoW parameters");
    Require(network.pow.personalization == TESTNET_POW.personalization,
            "unsupported PoW personalization");
}

std::vector<CTransactionRef> DeserializeTransactions(
    const std::vector<OfflineTransactionFixture>& fixtures)
{
    Require(fixtures.size() <= MAX_BLOCK_TRANSACTIONS - 1,
            "too many block transactions");

    std::vector<CTransactionRef> transactions;
    transactions.reserve(fixtures.size());
    std::size_t total_serialized_size{0};
    for (const auto& fixture : fixtures) {
        Require(!fixture.serialized.empty() &&
                    fixture.serialized.size() <= MAX_TRANSACTION_BYTES,
                "transaction serialization size is invalid");
        Require(fixture.serialized.size() <=
                    MAX_BLOCK_WEIGHT - total_serialized_size,
                "template transactions exceed the block weight limit");
        total_serialized_size += fixture.serialized.size();
        Require(fixture.txid.size() == uint256::size() * 2 &&
                    fixture.wtxid.size() == uint256::size() * 2,
                "transaction identifier length is invalid");

        SpanReader stream{std::span<const std::uint8_t>{fixture.serialized}};
        auto transaction = MakeTransactionRef(
            CTransaction{deserialize, TX_WITH_WITNESS, stream});
        Require(stream.empty(), "transaction serialization has trailing data");
        Require(!transaction->vin.empty() && !transaction->vout.empty() &&
                    !transaction->IsCoinBase(),
                "template transaction has empty inputs/outputs or is a coinbase");

        const auto expected_txid = Txid::FromHex(fixture.txid);
        const auto expected_wtxid = Wtxid::FromHex(fixture.wtxid);
        Require(expected_txid.has_value() && expected_wtxid.has_value(),
                "transaction identifier is malformed");
        Require(transaction->GetHash() == *expected_txid,
                "transaction txid does not match serialized data");
        Require(transaction->GetWitnessHash() == *expected_wtxid,
                "transaction wtxid does not match serialized data");
        transactions.emplace_back(std::move(transaction));
    }
    return transactions;
}

uint256 ComputeWitnessCommitment(const CBlock& block)
{
    bool mutated{false};
    const uint256 witness_root = BlockWitnessMerkleRoot(block, &mutated);
    Require(!mutated, "witness merkle tree is mutated");

    const std::array<std::uint8_t, 32> reserved_value{};
    uint256 commitment;
    CHash256().Write(witness_root).Write(reserved_value).Finalize(commitment);
    return commitment;
}

void ValidateWitnessCommitment(
    const CBlock& block,
    const std::vector<std::uint8_t>& script)
{
    Require(script.size() >= 38, "witness commitment script is too short");
    Require(std::equal(
                WITNESS_COMMITMENT_PREFIX.begin(),
                WITNESS_COMMITMENT_PREFIX.end(),
                script.begin()),
            "witness commitment script prefix is invalid");

    const uint256 expected = ComputeWitnessCommitment(block);
    Require(std::equal(expected.begin(), expected.end(), script.begin() + 6),
            "witness commitment does not match block transactions");
}

void ValidateStandardPayoutScript(const std::vector<std::uint8_t>& script)
{
    const bool p2pkh =
        script.size() == 25 &&
        script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14 &&
        script[23] == 0x88 && script[24] == 0xac;
    const bool p2sh =
        script.size() == 23 &&
        script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87;
    const bool witness =
        script.size() >= 4 &&
        script[1] == script.size() - 2 &&
        ((script[0] == 0x00 &&
          (script.size() == 22 || script.size() == 34)) ||
         (script[0] >= 0x51 && script[0] <= 0x60 &&
          script.size() >= 4 && script.size() <= 42));
    Require(p2pkh || p2sh || witness,
            "wallet payout script is not a supported standard output script");
}

void ValidateWalletPayoutEvidence(
    const WalletPayoutEvidence& payout,
    std::string_view expected_wallet_name)
{
    Require(payout.chain_type == CHAIN_TYPE,
            "wallet payout evidence is for a different chain");
    Require(payout.genesis_hash == GENESIS_HASH,
            "wallet payout evidence has the wrong TESTNET genesis");
    Require(!expected_wallet_name.empty() &&
                payout.wallet_name == expected_wallet_name,
            "wallet payout evidence is for a different wallet");
    Require(!payout.requested_address.empty() &&
                payout.canonical_address == payout.requested_address,
            "wallet payout address is not canonical");
    Require(payout.is_mine, "wallet does not own the payout address");
    ValidateStandardPayoutScript(payout.script_pub_key);
}

std::array<std::uint8_t, 80> SerializeHeader(const CBlockHeader& header)
{
    std::vector<std::uint8_t> bytes;
    VectorWriter writer{bytes, 0};
    writer << header;
    Require(bytes.size() == 80, "Core serialized header is not 80 bytes");

    std::array<std::uint8_t, 80> result{};
    std::copy(bytes.begin(), bytes.end(), result.begin());
    return result;
}

} // namespace

namespace {

OfflineBlockAssemblyResult AssembleBlock(
    const OfflineBlockAssemblyInput& input,
    bool allow_wallet_payout_script)
{
    ValidateOfflineNetwork(input.network);
    Require(input.height > 0, "block height must be positive");
    Require(input.timestamp > 0, "block timestamp must be positive");
    Require(input.compact_target != 0, "compact target must be nonzero");
    Require(input.coinbase_value > 0 &&
                input.coinbase_value <= MAX_COINBASE_VALUE,
            "coinbase value is outside the supported range");
    if (allow_wallet_payout_script) {
        ValidateStandardPayoutScript(input.payout_script);
    } else {
        Require(std::equal(
                    input.payout_script.begin(),
                    input.payout_script.end(),
                    TEST_PAYOUT_SCRIPT.begin(),
                    TEST_PAYOUT_SCRIPT.end()),
                "payout script is not the fixed offline test script");
    }

    const auto previous_hash = uint256::FromHex(input.previous_block_hash);
    Require(previous_hash.has_value() && !previous_hash->IsNull(),
            "previous block hash is malformed or null");

    std::set<std::string> rules;
    for (const auto& rule : input.rules) {
        Require((rule == "csv" || rule == "segwit") && rules.insert(rule).second,
                "template contains an unsupported or duplicate rule");
    }
    const bool segwit_rule = rules.contains("segwit");
    Require(segwit_rule == input.witness_required,
            "witness requirement disagrees with template rules");
    Require(input.witness_required == !input.default_witness_commitment.empty(),
            "witness commitment presence disagrees with requirement");

    std::size_t aux_size{0};
    for (const auto& aux : input.coinbase_aux) {
        Require(aux.size() <= MAX_COINBASE_AUX_BYTES - aux_size,
                "coinbase auxiliary data is too large");
        aux_size += aux.size();
    }

    const auto transactions = DeserializeTransactions(input.transactions);

    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].nSequence = CTxIn::MAX_SEQUENCE_NONFINAL;
    coinbase.vin[0].scriptSig = CScript() << input.height << OP_0;
    for (const auto& aux : input.coinbase_aux) {
        coinbase.vin[0].scriptSig.insert(
            coinbase.vin[0].scriptSig.end(), aux.begin(), aux.end());
    }
    Require(coinbase.vin[0].scriptSig.size() <= 100,
            "coinbase scriptSig exceeds consensus size limit");
    coinbase.vout.emplace_back(
        input.coinbase_value,
        CScript{input.payout_script.begin(), input.payout_script.end()});
    coinbase.nLockTime = static_cast<std::uint32_t>(input.height - 1);

    CBlock block;
    block.nVersion = input.version;
    block.hashPrevBlock = *previous_hash;
    block.nTime = input.timestamp;
    block.nBits = input.compact_target;
    block.nNonce = input.nonce;
    block.vtx.reserve(transactions.size() + 1);
    block.vtx.emplace_back(MakeTransactionRef(coinbase));
    block.vtx.insert(block.vtx.end(), transactions.begin(), transactions.end());

    if (input.witness_required) {
        ValidateWitnessCommitment(block, input.default_witness_commitment);
        coinbase.vout.emplace_back(
            0,
            CScript{
                input.default_witness_commitment.begin(),
                input.default_witness_commitment.end()});
        coinbase.vin[0].scriptWitness.stack.emplace_back(32, 0);
    } else {
        for (const auto& transaction : transactions) {
            Require(!transaction->HasWitness(),
                    "witness transaction supplied without segwit support");
        }
    }
    block.vtx[0] = MakeTransactionRef(std::move(coinbase));

    bool mutated{false};
    block.hashMerkleRoot = BlockMerkleRoot(block, &mutated);
    Require(!mutated, "transaction merkle tree is mutated");
    Require(GetBlockWeight(block) <= MAX_BLOCK_WEIGHT,
            "assembled block exceeds the Core block weight limit");

    return {block, SerializeHeader(block.GetBlockHeader())};
}

} // namespace

OfflineBlockAssemblyResult AssembleOfflineBlock(
    const OfflineBlockAssemblyInput& input)
{
    return AssembleBlock(input, false);
}

OfflineBlockAssemblyResult AssembleWalletOwnedBlock(
    const OfflineBlockAssemblyInput& input,
    const WalletPayoutEvidence& payout,
    std::string_view expected_wallet_name)
{
    ValidateWalletPayoutEvidence(payout, expected_wallet_name);
    Require(input.payout_script.empty() ||
                input.payout_script == payout.script_pub_key,
            "template payout script disagrees with wallet evidence");

    OfflineBlockAssemblyInput wallet_input = input;
    wallet_input.payout_script = payout.script_pub_key;
    return AssembleBlock(wallet_input, true);
}

} // namespace vaqyron::miner
