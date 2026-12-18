#include <yespower.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>

extern "C" int vaqyron_prototype_yespower_tls_reference(
    const std::uint8_t* src, std::size_t srclen,
    const yespower_params_t* params, yespower_binary_t* dst);

namespace {

struct Profile {
    std::uint32_t N;
    std::uint32_t r;
};

void WriteLE32(std::array<std::uint8_t, 80>& bytes,
               std::size_t offset, std::uint32_t value)
{
    for (unsigned int i{0}; i < 4; ++i) {
        bytes[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

std::array<std::uint8_t, 80> MakeHeaderZero()
{
    std::array<std::uint8_t, 80> bytes{};
    WriteLE32(bytes, 0, 1);
    std::fill(bytes.begin() + 36, bytes.begin() + 68, std::uint8_t{0x11});
    WriteLE32(bytes, 68, 1700000000U);
    WriteLE32(bytes, 72, 0x1d00ffffU);
    WriteLE32(bytes, 76, 0);
    return bytes;
}

bool ParseProfile(std::string_view name, Profile& profile)
{
    if (name == "L") {
        profile = {1024, 8};
        return true;
    }
    if (name == "B") {
        profile = {2048, 16};
        return true;
    }
    if (name == "H") {
        profile = {4096, 32};
        return true;
    }
    return false;
}

bool IsSampleType(std::string_view sample_type)
{
    return sample_type == "cold" || sample_type == "warm" ||
           sample_type == "stage_b" || sample_type == "parity";
}

bool ParseRequest(std::string_view line, std::string_view& implementation,
                 std::string_view& sample_type, std::string_view& sample_index)
{
    constexpr std::string_view prefix{"HASH\t"};
    if (line.substr(0, prefix.size()) != prefix) return false;
    line.remove_prefix(prefix.size());

    const auto first_tab{line.find('\t')};
    if (first_tab == std::string_view::npos) return false;
    implementation = line.substr(0, first_tab);
    line.remove_prefix(first_tab + 1);

    const auto second_tab{line.find('\t')};
    if (second_tab == std::string_view::npos) return false;
    sample_type = line.substr(0, second_tab);
    sample_index = line.substr(second_tab + 1);

    if (implementation != "optimized" && implementation != "reference") return false;
    if (!IsSampleType(sample_type) || sample_index.empty()) return false;
    if (sample_type == "stage_b" && implementation != "optimized") return false;

    unsigned int index{0};
    const auto parsed{std::from_chars(sample_index.data(),
                                       sample_index.data() + sample_index.size(),
                                       index)};
    return parsed.ec == std::errc{} &&
           parsed.ptr == sample_index.data() + sample_index.size() &&
           index > 0;
}

bool IsValidDigest(std::string_view digest)
{
    return digest.size() == 64 &&
           std::all_of(digest.begin(), digest.end(), [](char ch) {
               return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
           });
}

void PrintResult(std::string_view profile, std::string_view implementation,
                 std::string_view sample_type, std::string_view sample_index,
                 bool success, std::int64_t latency_ns, std::string_view digest,
                 std::string_view error)
{
    std::cout << "{\"profile\":\"" << profile
              << "\",\"implementation\":\"" << implementation
              << "\",\"sample_type\":\"" << sample_type
              << "\",\"sample_index\":" << sample_index
              << ",\"hash_latency_ns\":";
    if (success) std::cout << latency_ns;
    else std::cout << "null";
    std::cout << ",\"digest\":\"" << digest
              << "\",\"success\":" << (success ? "true" : "false")
              << ",\"error\":\"" << error << "\"}\n" << std::flush;
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc != 2) {
        std::cerr << "usage: yespower-profile-worker <L|B|H>\n";
        return 2;
    }

    Profile profile{};
    const std::string_view profile_name{argv[1]};
    if (!ParseProfile(profile_name, profile)) {
        std::cerr << "unknown profile\n";
        return 2;
    }

    const auto input{MakeHeaderZero()};
    const yespower_params_t params{
        YESPOWER_1_0, profile.N, profile.r, nullptr, 0};
    std::cout << "{\"ready\":true,\"profile\":\"" << profile_name
              << "\"}\n" << std::flush;

    std::string line;
    while (std::getline(std::cin, line)) {
        if (line == "QUIT") return 0;

        std::string_view implementation;
        std::string_view sample_type;
        std::string_view sample_index;
        if (!ParseRequest(line, implementation, sample_type, sample_index)) {
            PrintResult(profile_name, {}, {}, "0", false, 0, {},
                        "invalid_request");
            return 2;
        }

        yespower_binary_t output{};
        const auto start{std::chrono::steady_clock::now()};
        const int result = implementation == "optimized"
            ? yespower_tls(input.data(), input.size(), &params, &output)
            : vaqyron_prototype_yespower_tls_reference(
                  input.data(), input.size(), &params, &output);
        const auto finish{std::chrono::steady_clock::now()};
        const auto latency_ns{std::chrono::duration_cast<std::chrono::nanoseconds>(
            finish - start).count()};

        std::array<char, 65> digest{};
        if (result == 0) {
            static constexpr char digits[]{"0123456789abcdef"};
            for (std::size_t i{0}; i < sizeof(output.uc); ++i) {
                digest[i * 2] = digits[output.uc[i] >> 4];
                digest[i * 2 + 1] = digits[output.uc[i] & 0x0f];
            }
        }

        const std::string_view digest_text{digest.data(), 64};
        const bool success{result == 0 && IsValidDigest(digest_text)};
        PrintResult(profile_name, implementation, sample_type, sample_index,
                    success, latency_ns, success ? digest_text : std::string_view{},
                    success ? std::string_view{} : std::string_view{"hash_failed"});
        if (!success) return 1;
    }

    return 0;
}
