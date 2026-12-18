#ifndef VAQYRON_YESPOWER_BRIDGE_H
#define VAQYRON_YESPOWER_BRIDGE_H

#include <cstddef>
#include <cstdint>

#if defined(_WIN32)
#define VAQYRON_YESPOWER_BRIDGE_API __declspec(dllexport)
#else
#define VAQYRON_YESPOWER_BRIDGE_API
#endif

extern "C" VAQYRON_YESPOWER_BRIDGE_API int vaqyron_yespower_hash_one(
    const std::uint8_t* header_80,
    std::size_t header_length,
    std::uint8_t* digest_32,
    std::size_t digest_capacity);

#endif
