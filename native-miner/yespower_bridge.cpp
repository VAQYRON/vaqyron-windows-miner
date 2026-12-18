#include "yespower_bridge.h"

#include "yespower_adapter.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>

extern "C" VAQYRON_YESPOWER_BRIDGE_API int vaqyron_yespower_hash_one(
    const std::uint8_t* header_80,
    std::size_t header_length,
    std::uint8_t* digest_32,
    std::size_t digest_capacity)
{
    if (header_80 == nullptr || digest_32 == nullptr ||
        header_length != 80 || digest_capacity != 32) {
        return 1;
    }

    try {
        vaqyron::miner::BlockHeaderBytes header{};
        vaqyron::miner::PowDigestBytes digest{};
        for (std::size_t index = 0; index < header.size(); ++index) {
            header[index] = header_80[index];
        }
        digest = vaqyron::miner::YespowerDigest(header);
        for (std::size_t index = 0; index < digest.size(); ++index) {
            digest_32[index] = digest[index];
        }
        return 0;
    } catch (...) {
        return 2;
    }
}
