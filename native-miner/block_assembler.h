#ifndef VAQYRON_MINER_BLOCK_ASSEMBLER_H
#define VAQYRON_MINER_BLOCK_ASSEMBLER_H

#include "mining_engine.h"

#include <primitives/block.h>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace vaqyron::miner {

struct OfflineTransactionFixture {
    std::vector<std::uint8_t> serialized;
    std::string txid;
    std::string wtxid;
};

struct OfflineBlockAssemblyInput {
    NetworkIdentity network;
    std::int32_t version;
    std::string previous_block_hash;
    std::uint32_t timestamp;
    std::uint32_t compact_target;
    std::uint32_t nonce;
    std::int32_t height;
    std::int64_t coinbase_value;
    std::vector<std::uint8_t> payout_script;
    std::vector<std::vector<std::uint8_t>> coinbase_aux;
    std::vector<std::string> rules;
    std::vector<OfflineTransactionFixture> transactions;
    bool witness_required;
    std::vector<std::uint8_t> default_witness_commitment;
};

struct OfflineBlockAssemblyResult {
    CBlock block;
    std::array<std::uint8_t, 80> serialized_header;
};

struct WalletPayoutEvidence {
    std::string chain_type;
    std::string genesis_hash;
    std::string wallet_name;
    std::string requested_address;
    std::string canonical_address;
    bool is_mine;
    std::vector<std::uint8_t> script_pub_key;
};

OfflineBlockAssemblyResult AssembleOfflineBlock(
    const OfflineBlockAssemblyInput& input);

OfflineBlockAssemblyResult AssembleWalletOwnedBlock(
    const OfflineBlockAssemblyInput& input,
    const WalletPayoutEvidence& payout,
    std::string_view expected_wallet_name);

} // namespace vaqyron::miner

#endif
