#ifndef VAQYRON_MINER_YESPOWER_ADAPTER_H
#define VAQYRON_MINER_YESPOWER_ADAPTER_H

#include <array>
#include <cstdint>

namespace vaqyron::miner {

using BlockHeaderBytes = std::array<std::uint8_t, 80>;
using PowDigestBytes = std::array<std::uint8_t, 32>;

PowDigestBytes YespowerDigest(const BlockHeaderBytes& header);

} // namespace vaqyron::miner

#endif
