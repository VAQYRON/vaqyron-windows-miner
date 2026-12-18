#include "yespower_adapter.h"

#include <yespower.h>

#include <algorithm>
#include <stdexcept>

namespace vaqyron::miner {
namespace {

constexpr std::uint8_t PERSONALIZATION[] = "VAQYRON:pow:yespower:v1";
static_assert(sizeof(PERSONALIZATION) - 1 == 23);

} // namespace

PowDigestBytes YespowerDigest(const BlockHeaderBytes& header)
{
    const yespower_params_t parameters{
        YESPOWER_1_0,
        2048,
        16,
        PERSONALIZATION,
        sizeof(PERSONALIZATION) - 1,
    };
    yespower_binary_t digest{};
    if (yespower_tls(header.data(), header.size(), &parameters, &digest) != 0) {
        throw std::runtime_error{"VAQYRON TESTNET Yespower computation failed"};
    }

    PowDigestBytes result{};
    std::copy(std::begin(digest.uc), std::end(digest.uc), result.begin());
    return result;
}

} // namespace vaqyron::miner
