// VAQYRON-Setup.exe - Native Windows x64 One-Click Public TESTNET Installer (GUI-09J)
//
// Security & architectural invariants:
// - ZERO PowerShell execution dependency: all verification, authorization, transaction,
//   operator/prerequisite/MSI checks, and msiexec.exe invocation are implemented natively in C++.
//   Works cleanly when effective Windows PowerShell ExecutionPolicy is Restricted.
// - Never bypasses Windows ExecutionPolicy, SmartScreen, Mark-of-the-Web, or application control.
// - MAINNET DISABLED: accepts only authenticated VAQYRON TESTNET bundles (network == "testnet").
// - Independently pinned release verification key fingerprint:
//     4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded
// - Single-read in-memory Windows CNG (BCrypt SHA-256 + ECDSA-P256-SHA256) verification with
//   anti-reparse, anti-hardlink (nNumberOfLinks == 1), and full schema v3/v4 authorization validation.
// - Zero verification-to-execution TOCTOU: when elevated, verified in-memory bytes are written as
//   READONLY files into a freshly created Administrator/SYSTEM-only protected directory
//   (SDDL: D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)) verified by DACL, Owner SID, and retained HANDLE.
// - Protected internally generated elevated MSI log paths; zero caller-controlled output paths.
// - Production build compiles with ZERO test overrides.
// - Upgrade packages ALWAYS require explicit encrypted wallet backup confirmation (including --elevated-exec).

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>
#include <commctrl.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <sddl.h>
#include <aclapi.h>
#include <msi.h>
#include <lm.h>
#include <winhttp.h>
#include <wintrust.h>
#include <softpub.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "msi.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "wintrust.lib")

namespace {

// Canonical release constants ported verbatim from Install-VaqyronTestnet.ps1
constexpr const char* kExpectedNetwork = "testnet";
constexpr const char* kExpectedArch = "windows-x64";
constexpr const char* kExpectedOperationalPurpose = "vaqyron-public-miner-release";
constexpr const char* kDurableReleasePurpose = "vaqyron-public-testnet-durable-release";
constexpr const char* kPinnedReleaseKeySha256 =
    "4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded";
constexpr const char* kExpectedInstallId = "hybrid-53d0b231c785fd63e4086c69b8be8b50";
constexpr const char* kExpectedCanonicalTarget = "C:\\ProgramData\\VAQYRON\\testnet\\state";
constexpr int64_t kMaxOperationalAuthLifetimeSeconds = 86400;
constexpr const wchar_t* kMsiUpgradeCode = L"{4C7F26E1-1766-4B71-AE5B-6DE776C1AFB7}";

// Protected DACL: Inheritance disabled (P), Full Control ONLY for SYSTEM (SY) and Administrators (BA).
constexpr const wchar_t* kProtectedAdminOnlySddl = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

// Official Microsoft HTTPS prerequisite download URLs (HTTPS-only, Authenticode verified before execution)
constexpr const wchar_t* kDotNet8DesktopUrl = L"https://aka.ms/dotnet/8.0/windowsdesktop-runtime-win-x64.exe";
constexpr const wchar_t* kWebView2BootstrapUrl = L"https://go.microsoft.com/fwlink/p/?LinkId=2124703";
constexpr const wchar_t* kExpectedMicrosoftPublisher = L"Microsoft Corporation";
constexpr int kAppIconResourceId = 101;

constexpr const wchar_t* kAppTitle =
    L"VAQYRON Public TESTNET Miner Beta - Native Installer (MAINNET DISABLED)";

enum ExitCode : int {
    EXIT_OK = 0,
    EXIT_MISSING_BUNDLE = 10,
    EXIT_AMBIGUOUS_BUNDLE = 11,
    EXIT_TAMPERED_PACKAGE = 12,
    EXIT_MAINNET_BLOCKED = 13,
    EXIT_UNSAFE_PATH = 14,
    EXIT_PREREQ_OR_OPERATOR_FAILED = 20,
    EXIT_PREREQ_INSTALL_FAILED = 21,
    EXIT_WRONG_PACKAGE = 22,
    EXIT_BACKUP_REQUIRED = 23,
    EXIT_AUTH_VALIDATION_FAILED = 31,
    EXIT_INSTALLER_FAILED = 40,
    EXIT_INTERNAL_ERROR = 50,
    EXIT_UAC_CANCELLED = 1223,
    EXIT_REBOOT_REQUIRED = 3010
};

enum class PackageOp {
    Unknown,
    Provision,
    Upgrade
};

struct LauncherOptions {
    bool unattended = false;
    bool verify_only = false;
    bool backup_confirmed = false;
    bool install_prereqs = false;
    bool elevated_exec = false;
    bool rejected_unknown_or_unsafe_arg = false;
    std::wstring rejected_arg_detail;
    std::wstring bundle_arg;
    std::wstring expected_op_arg;
    std::wstring expected_sums_sha256;
#ifdef VAQYRON_TEST_HARNESS_BUILD
    bool dry_run_no_install = false;
    bool simulate_uac_cancel = false;
    bool simulate_missing_prereqs = false;
    std::wstring test_installed_state;
    std::wstring test_msiexec_override;
    std::wstring test_verify_sig_path;
#endif
};

struct ProtectedDirHandle {
    HANDLE handle = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info{};
    std::wstring path;

    ~ProtectedDirHandle() { Close(); }
    void Close() {
        if (handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
        }
    }
    bool MatchesCurrentPath(std::wstring& err) const {
        if (handle == INVALID_HANDLE_VALUE || path.empty()) {
            err = L"Protected directory handle not initialized";
            return false;
        }
        HANDLE hCheck = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING,
                                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (hCheck == INVALID_HANDLE_VALUE) {
            err = L"Protected directory is no longer accessible";
            return false;
        }
        BY_HANDLE_FILE_INFORMATION cur{};
        bool ok = GetFileInformationByHandle(hCheck, &cur) &&
                  !(cur.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                  (cur.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                  cur.dwVolumeSerialNumber == info.dwVolumeSerialNumber &&
                  cur.nFileIndexHigh == info.nFileIndexHigh &&
                  cur.nFileIndexLow == info.nFileIndexLow;
        CloseHandle(hCheck);
        if (!ok) {
            err = L"Protected directory identity changed or became a reparse point";
        }
        return ok;
    }
};

struct AuthDoc {
    int64_t schema_version = 0;
    std::string purpose;
    std::string network;
    std::string architecture;
    std::string operation;
    std::string key_id;
    std::string installation_id;
    std::string canonical_target;
    std::string release_inventory_sha256;
    std::string transaction_id;
    int64_t issued_at = 0;
    bool expires_is_null = false;
    int64_t expires_at = 0;
};

struct VerifiedBundle {
    std::wstring original_download_path;
    std::wstring extract_temp_dir;
    ProtectedDirHandle extract_dir_guard;
    std::wstring exec_dir;
    ProtectedDirHandle exec_dir_guard;
    bool exec_dir_is_temp = false;
    PackageOp op = PackageOp::Unknown;
    std::wstring msi_name;
    std::string sums_sha256;
    std::string inv_sha256;
    std::string manifest_sha256;
    AuthDoc auth_doc;
    AuthDoc rollback_doc;
    std::string tx_id;
    size_t verified_file_count = 0;
    std::map<std::wstring, std::vector<uint8_t>> verified_files;  // Exact authenticated bytes (11 files)
};

// ---------------------------- String & Path Helpers ----------------------------

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), len);
    return out;
}

std::wstring ToLowerW(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
    return s;
}

std::string ToLowerA(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string TrimA(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

std::wstring JoinPath(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    if (a.back() == L'\\' || a.back() == L'/') return a + b;
    return a + L"\\" + b;
}

std::wstring GetExePath() {
    wchar_t buf[32768];
    DWORD n = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    return (n > 0 && n < std::size(buf)) ? std::wstring(buf, n) : std::wstring();
}

std::wstring GetParentDir(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"." : path.substr(0, pos);
}

std::wstring GetFileNameOnly(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? path : path.substr(pos + 1);
}

bool PathExists(const std::wstring& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool IsDirectory(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool IsReparsePoint(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

std::string BytesToLowerHex(const uint8_t* data, size_t len) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

std::string GenerateRandomHexA(size_t num_bytes) {
    std::vector<uint8_t> buf(num_bytes);
    if (BCryptGenRandom(nullptr, buf.data(), static_cast<ULONG>(buf.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return {};
    }
    return BytesToLowerHex(buf.data(), buf.size());
}

std::wstring GenerateRandomHexW(size_t num_bytes) {
    std::string h = GenerateRandomHexA(num_bytes);
    if (h.empty()) {
        uint64_t t = GetTickCount64() ^ (static_cast<uint64_t>(GetCurrentProcessId()) << 32);
        std::vector<uint8_t> fb(num_bytes);
        for (size_t i = 0; i < num_bytes; ++i) fb[i] = static_cast<uint8_t>((t >> ((i % 8) * 8)) ^ (i * 31));
        h = BytesToLowerHex(fb.data(), fb.size());
    }
    return Utf8ToWide(h);
}

bool Sha256Bytes(const uint8_t* data, size_t len, uint8_t digest[32]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (len == 0 || BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0) {
                if (BCryptFinishHash(hHash, digest, 32, 0) == 0) {
                    ok = true;
                }
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

std::string Sha256Hex(const std::vector<uint8_t>& data) {
    uint8_t digest[32]{};
    if (!Sha256Bytes(data.data(), data.size(), digest)) return {};
    return BytesToLowerHex(digest, 32);
}

// ---------------------------- Strict Flat JSON Parser (for Signed Auth Docs) ----------------------------

struct JsonVal {
    enum class Type { Null, String, Int } type = Type::Null;
    std::string s;
    int64_t i = 0;
};

bool ParseFlatJsonObject(const std::string& src, std::map<std::string, JsonVal>& out, std::wstring& err) {
    out.clear();
    size_t pos = 0;
    auto skip_ws = [&]() {
        while (pos < src.size() && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r' || src[pos] == '\n')) ++pos;
    };
    auto parse_string = [&](std::string& dst) -> bool {
        if (pos >= src.size() || src[pos] != '"') return false;
        ++pos;
        dst.clear();
        while (pos < src.size()) {
            char c = src[pos++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos >= src.size()) return false;
                char esc = src[pos++];
                switch (esc) {
                    case '"': dst.push_back('"'); break;
                    case '\\': dst.push_back('\\'); break;
                    case '/': dst.push_back('/'); break;
                    case 'b': dst.push_back('\b'); break;
                    case 'f': dst.push_back('\f'); break;
                    case 'n': dst.push_back('\n'); break;
                    case 'r': dst.push_back('\r'); break;
                    case 't': dst.push_back('\t'); break;
                    default: return false;
                }
            } else if (static_cast<unsigned char>(c) < 0x20) {
                return false;
            } else {
                dst.push_back(c);
            }
        }
        return false;
    };

    skip_ws();
    if (pos >= src.size() || src[pos] != '{') {
        err = L"Authorization JSON must start with '{'";
        return false;
    }
    ++pos;
    skip_ws();
    if (pos < src.size() && src[pos] == '}') {
        ++pos;
        skip_ws();
        return pos == src.size();
    }

    for (;;) {
        skip_ws();
        std::string key;
        if (!parse_string(key)) {
            err = L"Invalid key in authorization JSON";
            return false;
        }
        skip_ws();
        if (pos >= src.size() || src[pos] != ':') {
            err = L"Expected ':' in authorization JSON";
            return false;
        }
        ++pos;
        skip_ws();
        if (pos >= src.size()) {
            err = L"Unexpected end of authorization JSON";
            return false;
        }

        JsonVal v;
        if (src[pos] == '"') {
            v.type = JsonVal::Type::String;
            if (!parse_string(v.s)) {
                err = L"Invalid string value in authorization JSON";
                return false;
            }
        } else if (src.compare(pos, 4, "null") == 0) {
            v.type = JsonVal::Type::Null;
            pos += 4;
        } else if (src[pos] == '-' || (src[pos] >= '0' && src[pos] <= '9')) {
            size_t start = pos;
            if (src[pos] == '-') ++pos;
            while (pos < src.size() && src[pos] >= '0' && src[pos] <= '9') ++pos;
            if (pos == start || (src[start] == '-' && pos == start + 1)) {
                err = L"Invalid integer in authorization JSON";
                return false;
            }
            try {
                v.type = JsonVal::Type::Int;
                v.i = std::stoll(src.substr(start, pos - start));
            } catch (...) {
                err = L"Integer overflow in authorization JSON";
                return false;
            }
        } else {
            err = L"Unsupported value type in authorization JSON";
            return false;
        }

        if (!out.emplace(key, std::move(v)).second) {
            err = L"Duplicate key rejected in authorization JSON: " + Utf8ToWide(key);
            return false;
        }

        skip_ws();
        if (pos < src.size() && src[pos] == ',') {
            ++pos;
            continue;
        }
        if (pos < src.size() && src[pos] == '}') {
            ++pos;
            skip_ws();
            if (pos != src.size()) {
                err = L"Trailing data after authorization JSON";
                return false;
            }
            return true;
        }
        err = L"Malformed authorization JSON object";
        return false;
    }
}

bool ValidateAuthDocFromBytes(const std::vector<uint8_t>& json_bytes,
                              const std::string& expected_op,
                              const std::string& expected_inv_sha,
                              const std::string& expected_tx_id,
                              AuthDoc& doc_out,
                              std::wstring& err) {
    std::map<std::string, JsonVal> obj;
    std::string text(json_bytes.begin(), json_bytes.end());
    if (!ParseFlatJsonObject(text, obj, err)) return false;

    auto req_str = [&](const char* k, std::string& dst) -> bool {
        auto it = obj.find(k);
        if (it == obj.end() || it->second.type != JsonVal::Type::String) {
            err = Utf8ToWide(expected_op) + L" authorization missing string field: " + Utf8ToWide(k);
            return false;
        }
        dst = it->second.s;
        return true;
    };
    auto req_int = [&](const char* k, int64_t& dst) -> bool {
        auto it = obj.find(k);
        if (it == obj.end() || it->second.type != JsonVal::Type::Int) {
            err = Utf8ToWide(expected_op) + L" authorization missing integer field: " + Utf8ToWide(k);
            return false;
        }
        dst = it->second.i;
        return true;
    };

    if (!req_int("schema_version", doc_out.schema_version)) return false;
    if (!req_str("purpose", doc_out.purpose)) return false;
    if (!req_str("network", doc_out.network)) return false;
    if (!req_str("architecture", doc_out.architecture)) return false;
    if (!req_str("operation", doc_out.operation)) return false;
    if (!req_str("key_id", doc_out.key_id)) return false;
    if (!req_str("installation_id", doc_out.installation_id)) return false;
    if (!req_str("canonical_target", doc_out.canonical_target)) return false;
    if (!req_str("release_inventory_sha256", doc_out.release_inventory_sha256)) return false;
    if (!req_str("transaction_id", doc_out.transaction_id)) return false;
    if (!req_int("issued_at", doc_out.issued_at)) return false;

    auto exp_it = obj.find("expires_at");
    if (exp_it == obj.end()) {
        err = Utf8ToWide(expected_op) + L" authorization missing expires_at";
        return false;
    }
    if (exp_it->second.type == JsonVal::Type::Null) {
        doc_out.expires_is_null = true;
        doc_out.expires_at = 0;
    } else if (exp_it->second.type == JsonVal::Type::Int) {
        doc_out.expires_is_null = false;
        doc_out.expires_at = exp_it->second.i;
    } else {
        err = Utf8ToWide(expected_op) + L" authorization has invalid expires_at type";
        return false;
    }

    // Exact Install-VaqyronTestnet.ps1 schema v3 / v4 checks
    if (doc_out.schema_version == 4) {
        if (doc_out.purpose != kDurableReleasePurpose) {
            err = Utf8ToWide(expected_op) + L" durable purpose mismatch";
            return false;
        }
        if (expected_op != "provision" && expected_op != "upgrade" && expected_op != "rollback") {
            err = Utf8ToWide(expected_op) + L" is not permitted for durable public TESTNET release authorization";
            return false;
        }
    } else if (doc_out.schema_version == 3) {
        if (doc_out.purpose != kExpectedOperationalPurpose) {
            err = Utf8ToWide(expected_op) + L" operational purpose mismatch";
            return false;
        }
    } else {
        err = Utf8ToWide(expected_op) + L" schema_version must be 3 (operational) or 4 (durable public TESTNET release)";
        return false;
    }

    if (doc_out.network != kExpectedNetwork) {
        err = L"MAINNET DISABLED: " + Utf8ToWide(expected_op) + L" network must be testnet";
        return false;
    }
    if (doc_out.architecture != kExpectedArch) {
        err = Utf8ToWide(expected_op) + L" architecture must be windows-x64";
        return false;
    }
    if (doc_out.operation != expected_op) {
        err = L"Expected operation '" + Utf8ToWide(expected_op) + L"', got '" + Utf8ToWide(doc_out.operation) + L"'";
        return false;
    }
    if (doc_out.key_id != kPinnedReleaseKeySha256) {
        err = Utf8ToWide(expected_op) + L" release key_id mismatch";
        return false;
    }
    if (doc_out.installation_id != kExpectedInstallId) {
        err = Utf8ToWide(expected_op) + L" installation_id mismatch";
        return false;
    }
    if (doc_out.canonical_target != kExpectedCanonicalTarget) {
        err = Utf8ToWide(expected_op) + L" canonical_target mismatch";
        return false;
    }
    if (doc_out.release_inventory_sha256 != expected_inv_sha) {
        err = Utf8ToWide(expected_op) + L" release_inventory_sha256 mismatch";
        return false;
    }
    if (!expected_tx_id.empty() && doc_out.transaction_id != expected_tx_id) {
        err = Utf8ToWide(expected_op) + L" transaction_id mismatch";
        return false;
    }

    int64_t now = static_cast<int64_t>(std::time(nullptr));
    if (doc_out.schema_version == 4) {
        if (!doc_out.expires_is_null) {
            err = Utf8ToWide(expected_op) + L" durable authorization must have expires_at = null";
            return false;
        }
        if (doc_out.issued_at <= 0) {
            err = Utf8ToWide(expected_op) + L" durable authorization issued_at must be positive";
            return false;
        }
        if (doc_out.issued_at > now) {
            err = Utf8ToWide(expected_op) + L" authorization issued_at is in the future";
            return false;
        }
    } else {
        if (doc_out.expires_is_null) {
            err = Utf8ToWide(expected_op) + L" operational authorization must have integer expires_at";
            return false;
        }
        if (doc_out.expires_at <= doc_out.issued_at ||
            (doc_out.expires_at - doc_out.issued_at) > kMaxOperationalAuthLifetimeSeconds) {
            err = Utf8ToWide(expected_op) + L" authorization lifetime out of 24-hour bounds";
            return false;
        }
        if (doc_out.issued_at > now) {
            err = Utf8ToWide(expected_op) + L" authorization issued_at is in the future";
            return false;
        }
        if (doc_out.expires_at <= now) {
            err = Utf8ToWide(expected_op) + L" operational authorization expired";
            return false;
        }
    }
    return true;
}

// ---------------------------- Single-Read Anti-Hardlink / Anti-Reparse File IO ----------------------------

bool ReadRegularSingleLinkFile(const std::wstring& path, std::vector<uint8_t>& out,
                               size_t max_bytes, std::wstring& err) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = L"Unable to open file: " + GetFileNameOnly(path);
        return false;
    }

    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info)) {
        CloseHandle(h);
        err = L"Unable to query file identity: " + GetFileNameOnly(path);
        return false;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        CloseHandle(h);
        err = L"Reparse point / symlink rejected: " + GetFileNameOnly(path);
        return false;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        CloseHandle(h);
        err = L"Directory rejected where regular file expected: " + GetFileNameOnly(path);
        return false;
    }
    if (info.nNumberOfLinks != 1) {
        CloseHandle(h);
        err = L"Hardlink substitution rejected (nNumberOfLinks=" + std::to_wstring(info.nNumberOfLinks) +
              L"): " + GetFileNameOnly(path);
        return false;
    }

    uint64_t fsize = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    if (fsize > max_bytes) {
        CloseHandle(h);
        err = L"File exceeds maximum allowed size: " + GetFileNameOnly(path);
        return false;
    }

    out.resize(static_cast<size_t>(fsize));
    size_t total = 0;
    while (total < out.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(out.size() - total, 1 << 20));
        DWORD got = 0;
        if (!ReadFile(h, out.data() + total, chunk, &got, nullptr) || got == 0) {
            CloseHandle(h);
            out.clear();
            err = L"Failed reading file: " + GetFileNameOnly(path);
            return false;
        }
        total += got;
    }
    CloseHandle(h);
    return true;
}

bool IsProcessElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD sz = sizeof(elev);
    bool token_elevated = false;
    if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &sz)) {
        token_elevated = (elev.TokenIsElevated != 0);
    }
    CloseHandle(token);
    if (!token_elevated) return false;

    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID admin_sid = nullptr;
    BOOL is_admin = FALSE;
    if (AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &admin_sid)) {
        CheckTokenMembership(nullptr, admin_sid, &is_admin);
        FreeSid(admin_sid);
    }
    return is_admin == TRUE;
}

bool CreateProtectedAdminDirectory(const std::wstring& dir, bool allow_existing,
                                   ProtectedDirHandle& out_guard, std::wstring& err) {
    out_guard.Close();
    PSECURITY_DESCRIPTOR pSD = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            kProtectedAdminOnlySddl, SDDL_REVISION_1, &pSD, nullptr)) {
        err = L"Failed to construct protected Admin-only security descriptor";
        return false;
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa), pSD, FALSE};
    BOOL created = CreateDirectoryW(dir.c_str(), &sa);
    DWORD le = GetLastError();
    LocalFree(pSD);
    if (!created) {
        if (le != ERROR_ALREADY_EXISTS || !allow_existing) {
            err = (le == ERROR_ALREADY_EXISTS)
                      ? L"Unsafe pre-existing protected staging directory rejected: " + dir
                      : L"Failed to create protected directory (Win32 error " + std::to_wstring(le) + L")";
            return false;
        }
    }

    HANDLE hDir = CreateFileW(dir.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hDir == INVALID_HANDLE_VALUE) {
        err = L"Failed to open protected directory handle for identity verification";
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(hDir, &info) ||
        !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(hDir);
        err = L"Protected directory identity check failed (not a regular directory or reparse point)";
        return false;
    }

    PSID owner_sid = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd_check = nullptr;
    DWORD sec_rc = GetSecurityInfo(hDir, SE_FILE_OBJECT,
                                   OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                   &owner_sid, nullptr, &dacl, nullptr, &sd_check);
    if (sec_rc != ERROR_SUCCESS || !sd_check) {
        CloseHandle(hDir);
        err = L"Failed to inspect protected directory security descriptor";
        return false;
    }

    auto fail_sec = [&](const std::wstring& reason) -> bool {
        LocalFree(sd_check);
        CloseHandle(hDir);
        err = reason;
        return false;
    };

    if (!owner_sid || (!IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid) &&
                       !IsWellKnownSid(owner_sid, WinLocalSystemSid))) {
        return fail_sec(L"Protected directory is not owned by Administrators or SYSTEM");
    }

    SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
    DWORD rev = 0;
    if (!GetSecurityDescriptorControl(sd_check, &ctrl, &rev) || !(ctrl & SE_DACL_PRESENT) || !(ctrl & SE_DACL_PROTECTED)) {
        return fail_sec(L"Protected directory DACL is missing or allows inherited permissions");
    }
    if (!dacl) {
        return fail_sec(L"Protected directory has an unsafe NULL DACL");
    }

    ACL_SIZE_INFORMATION acl_info{};
    if (!GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation) || acl_info.AceCount == 0) {
        return fail_sec(L"Protected directory has an empty or unreadable DACL");
    }
    for (DWORD i = 0; i < acl_info.AceCount; ++i) {
        LPVOID ace_ptr = nullptr;
        if (!GetAce(dacl, i, &ace_ptr) || !ace_ptr) {
            return fail_sec(L"Failed to read ACE in protected directory DACL");
        }
        auto* hdr = static_cast<PACE_HEADER>(ace_ptr);
        if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            auto* allowed = static_cast<PACCESS_ALLOWED_ACE>(ace_ptr);
            PSID trustee = reinterpret_cast<PSID>(&allowed->SidStart);
            if (!IsWellKnownSid(trustee, WinBuiltinAdministratorsSid) &&
                !IsWellKnownSid(trustee, WinLocalSystemSid)) {
                return fail_sec(L"Unsafe non-Administrator ACE detected on protected directory");
            }
        } else {
            return fail_sec(L"Unexpected ACE type detected on protected directory");
        }
    }

    LocalFree(sd_check);
    out_guard.handle = hDir;
    out_guard.info = info;
    out_guard.path = dir;
    return true;
}

std::wstring GetSystemTempDir() {
    wchar_t win_dir[MAX_PATH];
    if (GetWindowsDirectoryW(win_dir, MAX_PATH) == 0) return {};
    return JoinPath(win_dir, L"Temp");
}

bool DeleteDirectoryRecursive(const std::wstring& dir) {
    if (dir.empty() || !IsDirectory(dir) || IsReparsePoint(dir)) return false;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(JoinPath(dir, L"*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            std::wstring full = JoinPath(dir, name);
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                DeleteDirectoryRecursive(full);
            } else {
                SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(full.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_NORMAL);
    return RemoveDirectoryW(dir.c_str()) != 0;
}

std::wstring CreateUnprivTempStageDir() {
    wchar_t temp_root[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, temp_root);
    if (n == 0 || n >= MAX_PATH) return {};
    std::wstring dir = JoinPath(temp_root, L"vaqyron-setup-stage-" + GenerateRandomHexW(12));
    if (!CreateDirectoryW(dir.c_str(), nullptr)) return {};
    return dir;
}

// Preserve Mark-of-the-Web (Zone.Identifier) faithfully - never silently strip downloaded-file markings.
void PropagateZoneIdentifier(const std::wstring& src_file, const std::wstring& dst_file) {
    std::wstring src_ads = src_file + L":Zone.Identifier";
    HANDLE hIn = CreateFileW(src_ads.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hIn == INVALID_HANDLE_VALUE) return;
    char buf[4096];
    DWORD got = 0;
    BOOL ok = ReadFile(hIn, buf, sizeof(buf), &got, nullptr);
    CloseHandle(hIn);
    if (!ok || got == 0) return;

    std::wstring dst_ads = dst_file + L":Zone.Identifier";
    HANDLE hOut = CreateFileW(dst_ads.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hOut, buf, got, &written, nullptr);
        CloseHandle(hOut);
    }
}

bool MaterializeVerifiedBundle(const std::map<std::wstring, std::vector<uint8_t>>& files,
                               const std::wstring& src_dir_for_motw,
                               const std::wstring& dest_dir, bool make_readonly, std::wstring& err) {
    for (const auto& [name, bytes] : files) {
        std::wstring dst = JoinPath(dest_dir, name);
        HANDLE h = CreateFileW(dst.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            err = L"Failed to create staged file: " + name;
            return false;
        }
        size_t total = 0;
        while (total < bytes.size()) {
            DWORD chunk = static_cast<DWORD>(std::min<size_t>(bytes.size() - total, 1 << 20));
            DWORD written = 0;
            if (!WriteFile(h, bytes.data() + total, chunk, &written, nullptr) || written != chunk) {
                CloseHandle(h);
                err = L"Failed to write staged file: " + name;
                return false;
            }
            total += written;
        }
        FlushFileBuffers(h);
        CloseHandle(h);
        if (!src_dir_for_motw.empty()) {
            PropagateZoneIdentifier(JoinPath(src_dir_for_motw, name), dst);
        }
        if (make_readonly) {
            SetFileAttributesW(dst.c_str(), FILE_ATTRIBUTE_READONLY);
        }
    }
    return true;
}

// ---------------------------- Native Win32 UI & Logger ----------------------------

class SetupLogger {
public:
    bool unattended = false;
    HWND hwnd = nullptr;
    HWND hEdit = nullptr;
    std::wstring transcript;

    void InitWindow() {
        if (unattended) return;
        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES};
        InitCommonControlsEx(&icc);

        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = [](HWND w, UINT msg, WPARAM wp, LPARAM lp) -> LRESULT {
            if (msg == WM_CLOSE) { DestroyWindow(w); return 0; }
            if (msg == WM_DESTROY) { PostQuitMessage(0); return 0; }
            return DefWindowProcW(w, msg, wp, lp);
        };
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(kAppIconResourceId));
        wc.hIconSm = wc.hIcon;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        wc.lpszClassName = L"VaqyronSetupWindowClass";
        RegisterClassExW(&wc);

        hwnd = CreateWindowExW(
            0, wc.lpszClassName, kAppTitle,
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            CW_USEDEFAULT, CW_USEDEFAULT, 720, 470,
            nullptr, nullptr, wc.hInstance, nullptr);
        if (!hwnd) return;
        if (wc.hIcon) {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(wc.hIcon));
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(wc.hIcon));
        }

        HFONT hFont = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                  OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                  FIXED_PITCH | FF_MODERN, L"Consolas");

        CreateWindowExW(
            0, L"STATIC",
            L"VAQYRON Windows x64 Public TESTNET Miner Beta  |  TESTNET ONLY - MAINNET DISABLED",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            14, 12, 680, 22, hwnd, nullptr, wc.hInstance, nullptr);

        hEdit = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            14, 42, 676, 376, hwnd, nullptr, wc.hInstance, nullptr);
        if (hEdit && hFont) {
            SendMessageW(hEdit, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);
        }

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        PumpMessages();
    }

    void PumpMessages() {
        if (!hwnd) return;
        MSG msg{};
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    void Log(const std::wstring& line) {
        transcript += line + L"\r\n";
        if (hEdit) {
            SetWindowTextW(hEdit, transcript.c_str());
            int len = GetWindowTextLengthW(hEdit);
            SendMessageW(hEdit, EM_SETSEL, len, len);
            SendMessageW(hEdit, EM_SCROLLCARET, 0, 0);
            PumpMessages();
        }
        if (unattended) {
            HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
            if (hOut != nullptr && hOut != INVALID_HANDLE_VALUE) {
                std::string u8 = WideToUtf8(line) + "\n";
                DWORD written = 0;
                WriteFile(hOut, u8.data(), static_cast<DWORD>(u8.size()), &written, nullptr);
            }
        }
    }

    void ShowError(const std::wstring& title, const std::wstring& detail) {
        Log(L"[ERROR] " + title + L": " + detail);
        if (!unattended) {
            MessageBoxW(hwnd, detail.c_str(), title.c_str(), MB_OK | MB_ICONERROR);
        }
    }

    void ShowSuccess(const std::wstring& title, const std::wstring& detail) {
        Log(L"[SUCCESS] " + title + L": " + detail);
        if (!unattended) {
            MessageBoxW(hwnd, detail.c_str(), title.c_str(), MB_OK | MB_ICONINFORMATION);
        }
    }

    bool ConfirmPrerequisiteInstall(bool missing_dotnet, bool missing_wv2) {
        std::wstring list;
        if (missing_dotnet) list += L"  - Microsoft .NET 8 Desktop Runtime (x64)\n";
        if (missing_wv2) list += L"  - Microsoft Edge WebView2 Evergreen Runtime (109+)\n";
        Log(L"[ACTION REQUIRED] User consent required to download and install missing Microsoft prerequisites.");
        if (unattended) return false;
        std::wstring msg =
            L"VAQYRON Public TESTNET Miner requires the following Microsoft runtime(s):\n\n" + list +
            L"\nVAQYRON Setup can automatically download them over HTTPS from official Microsoft servers, "
            L"verify Microsoft Corporation Authenticode signatures, and install them now.\n\n"
            L"Download and install these Microsoft prerequisites now?";
        int res = MessageBoxW(hwnd, msg.c_str(), L"Install Microsoft Prerequisites - VAQYRON TESTNET",
                              MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON1);
        return res == IDYES;
    }

    bool ConfirmUpgradeBackup() {
        Log(L"[ACTION REQUIRED] Encrypted wallet backup confirmation required before upgrade.");
        if (unattended) return false;
        const wchar_t* msg =
            L"VAQYRON TESTNET Upgrade - Encrypted Wallet Backup Required\n\n"
            L"Before upgrading your existing VAQYRON TESTNET installation, you MUST have a verified, "
            L"encrypted backup of your local TESTNET wallet.\n\n"
            L"Note: Live intentional-failure MSI rollback and production backup restoration have not yet "
            L"been acceptance-tested on physical hardware.\n\n"
            L"Have you already created and safely stored an encrypted backup of your TESTNET wallet?";
        int res = MessageBoxW(hwnd, msg, L"Encrypted Wallet Backup Required - VAQYRON TESTNET",
                              MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
        return res == IDYES;
    }

    void CloseWindow() {
        if (hwnd) {
            DestroyWindow(hwnd);
            hwnd = nullptr;
            hEdit = nullptr;
        }
    }
};

// ---------------------------- CNG Pinned Key & In-Memory Signature Verification ----------------------------

class PinnedVerifier {
public:
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;

    ~PinnedVerifier() { Reset(); }

    void Reset() {
        if (hKey) { BCryptDestroyKey(hKey); hKey = nullptr; }
        if (hAlg) { BCryptCloseAlgorithmProvider(hAlg, 0); hAlg = nullptr; }
    }

    bool LoadFromBytes(const std::vector<uint8_t>& raw_bytes, std::wstring& err) {
        Reset();
        if (raw_bytes.empty() || raw_bytes.size() > 4096) {
            err = L"Invalid public-key.b64 size";
            return false;
        }
        std::string b64 = TrimA(std::string(raw_bytes.begin(), raw_bytes.end()));
        if (b64.empty() || b64[0] == '{') {
            err = L"public-key.b64 must contain a raw base64 ECS1 P-256 public key blob";
            return false;
        }
        DWORD blob_len = 0;
        if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                                  CRYPT_STRING_BASE64, nullptr, &blob_len, nullptr, nullptr) ||
            blob_len != 72) {
            err = L"Invalid base64 or P-256 ECS1 public key length in public-key.b64 (expected 72 bytes)";
            return false;
        }
        std::vector<uint8_t> blob(blob_len);
        if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                                  CRYPT_STRING_BASE64, blob.data(), &blob_len, nullptr, nullptr) ||
            blob_len != 72) {
            err = L"Failed to decode public-key.b64";
            return false;
        }

        static const uint8_t kExpectedHeader[8] = {0x45, 0x43, 0x53, 0x31, 0x20, 0x00, 0x00, 0x00};
        if (std::memcmp(blob.data(), kExpectedHeader, 8) != 0) {
            err = L"Invalid P-256 ECS1 public key header in public-key.b64";
            return false;
        }

        std::string key_id = Sha256Hex(blob);
        if (key_id != kPinnedReleaseKeySha256) {
            err = L"Substituted or untrusted release public key rejected (got " + Utf8ToWide(key_id) +
                  L", expected pinned key " + Utf8ToWide(kPinnedReleaseKeySha256) + L")";
            return false;
        }

        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != 0) {
            err = L"Failed to open Windows CNG ECDSA_P256 provider";
            return false;
        }
        if (BCryptImportKeyPair(hAlg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &hKey,
                                blob.data(), static_cast<ULONG>(blob.size()), 0) != 0) {
            err = L"Failed to import pinned P-256 public key into Windows CNG";
            Reset();
            return false;
        }
        return true;
    }

    bool VerifyBytesSignature(const std::vector<uint8_t>& payload, const std::vector<uint8_t>& sig,
                              const std::wstring& label, std::wstring& err) const {
        if (!hKey) {
            err = L"Pinned verifier not initialized";
            return false;
        }
        if (payload.empty() || payload.size() > 65536) {
            err = L"Invalid payload size for signature verification: " + label;
            return false;
        }
        if (sig.size() != 64) {
            err = L"Invalid 64-byte P-256 signature length for: " + label;
            return false;
        }
        uint8_t digest[32]{};
        if (!Sha256Bytes(payload.data(), payload.size(), digest)) {
            err = L"SHA-256 computation failed for: " + label;
            return false;
        }
        NTSTATUS st = BCryptVerifySignature(hKey, nullptr, digest, 32,
                                            const_cast<PUCHAR>(sig.data()), static_cast<ULONG>(sig.size()), 0);
        if (st != 0) {
            err = L"ECDSA-P256-SHA256 signature verification FAILED for " + label;
            return false;
        }
        return true;
    }
};

// ---------------------------- Process Execution, Operator, Prereq & MSI Checks ----------------------------

std::wstring QuoteArg(const std::wstring& arg) {
    if (arg.empty()) return L"\"\"";
    bool need = (arg.find_first_of(L" \t\"") != std::wstring::npos);
    if (!need) return arg;
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
        } else if (c == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            out.push_back(c);
            backslashes = 0;
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

bool RunProcessCapture(const std::wstring& exe_path, const std::wstring& args,
                       const std::wstring& work_dir, DWORD& exit_code_out, std::string& output_out) {
    exit_code_out = 1;
    output_out.clear();

    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return false;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi{};
    std::wstring cmd = QuoteArg(exe_path) + L" " + args;
    std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back(L'\0');

    BOOL ok = CreateProcessW(
        exe_path.c_str(), cmd_buf.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr,
        work_dir.empty() ? nullptr : work_dir.c_str(), &si, &pi);

    CloseHandle(hWrite);
    if (!ok) {
        CloseHandle(hRead);
        return false;
    }

    char buf[4096];
    DWORD got = 0;
    while (ReadFile(hRead, buf, sizeof(buf), &got, nullptr) && got > 0) {
        output_out.append(buf, got);
    }
    CloseHandle(hRead);

    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exit_code_out);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

bool HasForbiddenSecretFiles(const std::wstring& dir, std::wstring& hit_name) {
    static const std::vector<std::wstring> kBadExt = {L".key", L".pfx", L".p12", L".pem", L".wallet", L".cookie"};
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(JoinPath(dir, L"*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool found = false;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring low = ToLowerW(name);
        if (low == L"wallet.dat" || low.find(L"private") != std::wstring::npos || low.find(L"secret") != std::wstring::npos) {
            hit_name = name;
            found = true;
            break;
        }
        for (const auto& ext : kBadExt) {
            if (low.size() >= ext.size() && low.compare(low.size() - ext.size(), ext.size(), ext) == 0) {
                hit_name = name;
                found = true;
                break;
            }
        }
        if (found) break;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return found;
}

bool ExtractZipSafelyWithTar(const std::wstring& zip_path, const std::wstring& dest_dir,
                             bool elevated, std::wstring& err) {
    std::vector<uint8_t> zip_bytes;
    if (!ReadRegularSingleLinkFile(zip_path, zip_bytes, 64 * 1024 * 1024, err)) {
        err = L"Unsafe or unreadable ZIP archive: " + err;
        return false;
    }

    std::wstring snap_dir;
    ProtectedDirHandle snap_guard;
    if (elevated) {
        snap_dir = JoinPath(GetSystemTempDir(), L"vaqyron-setup-zipsnap-" + GenerateRandomHexW(16));
        if (!CreateProtectedAdminDirectory(snap_dir, false, snap_guard, err)) {
            return false;
        }
    } else {
        snap_dir = CreateUnprivTempStageDir();
        if (snap_dir.empty()) {
            err = L"Failed to create temporary ZIP snapshot directory";
            return false;
        }
    }

    auto cleanup_snap = [&]() {
        snap_guard.Close();
        DeleteDirectoryRecursive(snap_dir);
    };

    std::wstring snap_zip = JoinPath(snap_dir, L"package.zip");
    HANDLE hSnap = CreateFileW(snap_zip.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hSnap == INVALID_HANDLE_VALUE) {
        cleanup_snap();
        err = L"Failed to create immutable ZIP snapshot";
        return false;
    }
    size_t total = 0;
    while (total < zip_bytes.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(zip_bytes.size() - total, 1 << 20));
        DWORD written = 0;
        if (!WriteFile(hSnap, zip_bytes.data() + total, chunk, &written, nullptr) || written != chunk) {
            CloseHandle(hSnap);
            cleanup_snap();
            err = L"Failed writing immutable ZIP snapshot";
            return false;
        }
        total += written;
    }
    FlushFileBuffers(hSnap);
    CloseHandle(hSnap);
    SetFileAttributesW(snap_zip.c_str(), FILE_ATTRIBUTE_READONLY);

    wchar_t sysdir[MAX_PATH];
    if (GetSystemDirectoryW(sysdir, MAX_PATH) == 0) {
        cleanup_snap();
        err = L"Unable to locate System32 directory";
        return false;
    }
    std::wstring tar_exe = JoinPath(sysdir, L"tar.exe");
    if (!PathExists(tar_exe)) {
        cleanup_snap();
        err = L"Windows built-in tar.exe not available to extract ZIP package";
        return false;
    }

    DWORD rc = 1;
    std::string list_out;
    if (!RunProcessCapture(tar_exe, L"-tf " + QuoteArg(snap_zip), dest_dir, rc, list_out) || rc != 0) {
        cleanup_snap();
        err = L"Failed to inspect ZIP archive: " + GetFileNameOnly(zip_path);
        return false;
    }
    std::istringstream iss(list_out);
    std::string line;
    size_t count = 0;
    while (std::getline(iss, line)) {
        line = TrimA(line);
        if (line.empty()) continue;
        if (line.find('/') != std::string::npos || line.find('\\') != std::string::npos ||
            line.find(':') != std::string::npos || line == "." || line == "..") {
            cleanup_snap();
            err = L"Unsafe archive entry path rejected in ZIP: " + Utf8ToWide(line);
            return false;
        }
        ++count;
    }
    if (count == 0) {
        cleanup_snap();
        err = L"ZIP archive is empty";
        return false;
    }

    std::string extract_out;
    if (!RunProcessCapture(tar_exe, L"-xf " + QuoteArg(snap_zip) + L" -C " + QuoteArg(dest_dir),
                           dest_dir, rc, extract_out) || rc != 0) {
        cleanup_snap();
        err = L"Failed to extract ZIP archive: " + GetFileNameOnly(zip_path);
        return false;
    }
    cleanup_snap();

    // Preserve Mark-of-the-Web (Zone.Identifier) faithfully on extracted artifacts
    PropagateZoneIdentifier(zip_path, JoinPath(dest_dir, L"Install-VaqyronTestnet.ps1"));
    return true;
}

// ---------------------------- Native WinHTTP HTTPS Download & Microsoft Authenticode Verification ----------------------------

bool DownloadHttpsToProtectedFile(const std::wstring& url, const std::wstring& dest_path,
                                  const std::wstring& label, std::wstring& err, SetupLogger& log) {
    if (ToLowerW(url).rfind(L"https://", 0) != 0) {
        err = L"Non-HTTPS prerequisite URL rejected: " + url;
        return false;
    }

    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{}, path[2048]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS) {
        err = L"Failed to parse official HTTPS URL for " + label;
        return false;
    }

    HINTERNET hSession = WinHttpOpen(L"VAQYRON-Setup/1.1.25", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        err = L"WinHTTP initialization failed for " + label;
        return false;
    }

    DWORD tls_flags = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls_flags, sizeof(tls_flags));
    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy, sizeof(redirect_policy));

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        err = L"Failed to connect over HTTPS to Microsoft server for " + label;
        return false;
    }

    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hReq) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        err = L"Failed to open HTTPS request for " + label;
        return false;
    }

    auto close_all = [&]() {
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
    };

    log.Log(L"[PREREQ] Downloading " + label + L" over HTTPS from Microsoft...");
    if (!WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(hReq, nullptr)) {
        DWORD le = GetLastError();
        close_all();
        err = L"HTTPS download failed for " + label + L" (WinHTTP error " + std::to_wstring(le) + L"). Check internet connectivity.";
        return false;
    }

    DWORD status = 0, status_sz = sizeof(status);
    if (!WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_sz, WINHTTP_NO_HEADER_INDEX) ||
        status != 200) {
        close_all();
        err = L"Microsoft server returned HTTP " + std::to_wstring(status) + L" for " + label;
        return false;
    }

    HANDLE hFile = CreateFileW(dest_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        close_all();
        err = L"Failed to create protected download file for " + label;
        return false;
    }

    constexpr uint64_t kMaxPrereqBytes = 256ULL * 1024ULL * 1024ULL;
    uint64_t total = 0;
    std::vector<uint8_t> buf(65536);
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail)) {
            CloseHandle(hFile);
            DeleteFileW(dest_path.c_str());
            close_all();
            err = L"Network stream interrupted while downloading " + label;
            return false;
        }
        if (avail == 0) break;
        DWORD to_read = static_cast<DWORD>(std::min<DWORD>(avail, static_cast<DWORD>(buf.size())));
        DWORD got = 0;
        if (!WinHttpReadData(hReq, buf.data(), to_read, &got)) {
            CloseHandle(hFile);
            DeleteFileW(dest_path.c_str());
            close_all();
            err = L"Failed reading HTTPS data for " + label;
            return false;
        }
        if (got == 0) break;
        total += got;
        if (total > kMaxPrereqBytes) {
            CloseHandle(hFile);
            DeleteFileW(dest_path.c_str());
            close_all();
            err = L"Downloaded prerequisite exceeds 256 MB safety bound: " + label;
            return false;
        }
        DWORD written = 0;
        if (!WriteFile(hFile, buf.data(), got, &written, nullptr) || written != got) {
            CloseHandle(hFile);
            DeleteFileW(dest_path.c_str());
            close_all();
            err = L"Failed writing downloaded prerequisite: " + label;
            return false;
        }
        log.PumpMessages();
    }

    FlushFileBuffers(hFile);
    CloseHandle(hFile);
    close_all();
    SetFileAttributesW(dest_path.c_str(), FILE_ATTRIBUTE_READONLY);

    if (total < 4096) {
        SetFileAttributesW(dest_path.c_str(), FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(dest_path.c_str());
        err = L"Downloaded prerequisite file is unexpectedly small: " + label;
        return false;
    }
    log.Log(L"[PREREQ] Downloaded " + label + L" (" + std::to_wstring(total / 1024) + L" KB)");
    return true;
}

// Verify Windows Authenticode signature trust chain (WinVerifyTrust) AND exact Microsoft Corporation publisher.
bool VerifyMicrosoftAuthenticodeSignature(const std::wstring& file_path, std::wstring& signer_out, std::wstring& err) {
    signer_out.clear();

    // 1. Verify full Authenticode trust chain & revocation via WinVerifyTrust
    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = file_path.c_str();

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wtd{};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &file_info;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_SAFER_FLAG;

    LONG trust_rc = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wtd);
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wtd);

    if (trust_rc != ERROR_SUCCESS) {
        err = L"Microsoft Authenticode signature verification FAILED (WinVerifyTrust=0x" +
              Utf8ToWide(BytesToLowerHex(reinterpret_cast<const uint8_t*>(&trust_rc), sizeof(trust_rc))) + L")";
        return false;
    }

    // 2. Inspect signer certificate subject name and require exact "Microsoft Corporation"
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    DWORD enc_type = 0, content_type = 0, fmt_type = 0;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, file_path.c_str(),
                          CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                          CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                          &enc_type, &content_type, &fmt_type, &hStore, &hMsg, nullptr) ||
        !hStore || !hMsg) {
        if (hStore) CertCloseStore(hStore, 0);
        if (hMsg) CryptMsgClose(hMsg);
        err = L"Unable to inspect Authenticode signer certificate";
        return false;
    }

    DWORD signer_sz = 0;
    bool pub_ok = false;
    if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signer_sz) && signer_sz > 0) {
        std::vector<uint8_t> sbuf(signer_sz);
        if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, sbuf.data(), &signer_sz)) {
            auto* si = reinterpret_cast<PCMSG_SIGNER_INFO>(sbuf.data());
            CERT_INFO ci{};
            ci.Issuer = si->Issuer;
            ci.SerialNumber = si->SerialNumber;
            PCCERT_CONTEXT cert = CertFindCertificateInStore(
                hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
            if (cert) {
                wchar_t org_buf[256]{};
                wchar_t cn_buf[256]{};
                wchar_t iss_buf[256]{};
                CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, const_cast<char*>(szOID_ORGANIZATION_NAME), org_buf, 256);
                CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, cn_buf, 256);
                CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, nullptr, iss_buf, 256);
                std::wstring org(org_buf), cn(cn_buf), iss(iss_buf);
                signer_out = org.empty() ? cn : (org + L" (CN=" + cn + L")");
                // Accept official Microsoft Corporation Organization (e.g. CN=Microsoft Corporation or CN=.NET, O=Microsoft Corporation)
                // issued by a Microsoft CA and already validated by WinVerifyTrust whole-chain check.
                if ((org == kExpectedMicrosoftPublisher || cn == kExpectedMicrosoftPublisher) &&
                    iss.find(L"Microsoft") != std::wstring::npos) {
                    pub_ok = true;
                }
                CertFreeCertificateContext(cert);
            }
        }
    }
    CertCloseStore(hStore, 0);
    CryptMsgClose(hMsg);

    if (!pub_ok) {
        err = L"Unexpected Authenticode publisher rejected (got '" + signer_out + L"', expected 'Microsoft Corporation')";
        return false;
    }
    return true;
}

void DetectPrerequisitesState(const LauncherOptions& opts, bool& dotnet8_ok, bool& webview_ok) {
#ifdef VAQYRON_TEST_HARNESS_BUILD
    if (opts.dry_run_no_install && opts.simulate_missing_prereqs) {
        dotnet8_ok = false;
        webview_ok = false;
        return;
    }
#else
    (void)opts;
#endif
    dotnet8_ok = false;
    std::wstring desktop_root = L"C:\\Program Files\\dotnet\\shared\\Microsoft.WindowsDesktop.App";
    if (IsDirectory(desktop_root)) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(JoinPath(desktop_root, L"8.0.*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    if (PathExists(JoinPath(JoinPath(desktop_root, fd.cFileName), L"System.Windows.Forms.dll"))) {
                        dotnet8_ok = true;
                        break;
                    }
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }

    webview_ok = false;
    const wchar_t* wv_keys[] = {
        L"SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        L"SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    };
    for (const wchar_t* k : wv_keys) {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, k, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            wchar_t pv[128]{};
            DWORD cb = sizeof(pv), type = 0;
            if (RegQueryValueExW(hk, L"pv", nullptr, &type, reinterpret_cast<LPBYTE>(pv), &cb) == ERROR_SUCCESS && type == REG_SZ) {
                if (_wtoi(pv) >= 109) webview_ok = true;
            }
            RegCloseKey(hk);
            if (webview_ok) break;
        }
    }
}

ExitCode InstallMissingPrerequisitesElevated(bool missing_dotnet, bool missing_wv2,
                                             std::wstring& err, SetupLogger& log) {
    std::wstring prereq_dir = JoinPath(GetSystemTempDir(), L"vaqyron-setup-prereqs-" + GenerateRandomHexW(16));
    ProtectedDirHandle prereq_guard;
    if (!CreateProtectedAdminDirectory(prereq_dir, false, prereq_guard, err)) {
        return EXIT_PREREQ_INSTALL_FAILED;
    }

    auto cleanup_prereqs = [&]() {
        std::wstring id_err;
        bool safe = prereq_guard.MatchesCurrentPath(id_err);
        prereq_guard.Close();
        if (safe) DeleteDirectoryRecursive(prereq_dir);
    };

    bool reboot_needed = false;

    auto download_verify_run = [&](const std::wstring& label, const std::wstring& url,
                                   const std::wstring& filename, const std::wstring& args) -> ExitCode {
        std::wstring dst = JoinPath(prereq_dir, filename);
        if (!DownloadHttpsToProtectedFile(url, dst, label, err, log)) {
            return EXIT_PREREQ_INSTALL_FAILED;
        }
        std::wstring signer;
        if (!VerifyMicrosoftAuthenticodeSignature(dst, signer, err)) {
            return EXIT_PREREQ_INSTALL_FAILED;
        }
        log.Log(L"[PREREQ] Verified Microsoft Authenticode signature (" + signer + L") for " + label);
        if (!prereq_guard.MatchesCurrentPath(err)) {
            return EXIT_PREREQ_INSTALL_FAILED;
        }
        log.Log(L"[PREREQ] Installing " + label + L" (this may take 1-2 minutes)...");
        DWORD rc = 1;
        std::string out;
        if (!RunProcessCapture(dst, args, prereq_dir, rc, out)) {
            err = L"Failed to launch Microsoft installer for " + label;
            return EXIT_PREREQ_INSTALL_FAILED;
        }
        if (rc == 3010 || rc == 1641) {
            reboot_needed = true;
            log.Log(L"[PREREQ] " + label + L" installed successfully (system reboot required, code=" + std::to_wstring(rc) + L").");
            return EXIT_OK;
        }
        if (rc != 0) {
            err = label + L" installer exited with code " + std::to_wstring(rc) + L".";
            return EXIT_PREREQ_INSTALL_FAILED;
        }
        log.Log(L"[PREREQ] " + label + L" installed successfully (exit=0).");
        return EXIT_OK;
    };

    if (missing_dotnet) {
        std::wstring log_dir = JoinPath(GetSystemTempDir(), L"vaqyron-setup-logs");
        ProtectedDirHandle log_guard;
        if (!CreateProtectedAdminDirectory(log_dir, true, log_guard, err)) {
            cleanup_prereqs();
            return EXIT_PREREQ_INSTALL_FAILED;
        }
        std::wstring dn_log = JoinPath(log_dir, L"dotnet8-prereq-" + GenerateRandomHexW(8) + L".log");
        ExitCode rc = download_verify_run(
            L"Microsoft .NET 8 Desktop Runtime (x64)",
            kDotNet8DesktopUrl,
            L"windowsdesktop-runtime-8-win-x64.exe",
            L"/install /quiet /norestart /log " + QuoteArg(dn_log));
        if (rc != EXIT_OK) {
            cleanup_prereqs();
            return rc;
        }
    }

    if (missing_wv2) {
        ExitCode rc = download_verify_run(
            L"Microsoft Edge WebView2 Evergreen Runtime",
            kWebView2BootstrapUrl,
            L"MicrosoftEdgeWebview2Setup.exe",
            L"/silent /install");
        if (rc != EXIT_OK) {
            cleanup_prereqs();
            return rc;
        }
    }

    cleanup_prereqs();

    if (reboot_needed) {
        err = L"Microsoft prerequisites were installed, and Windows requires a restart before continuing.\n\n"
              L"Please restart your computer, then double-click VAQYRON-Setup.exe again to complete VAQYRON installation.";
        return EXIT_REBOOT_REQUIRED;
    }
    return EXIT_OK;
}

// Native equivalent of Install-VaqyronTestnet.ps1 lines 342-356 (roots + operator SID)
bool CheckStandardRootsAndOperator(std::wstring& err, SetupLogger& log) {
    // 1. Standard C:\Program Files and C:\ProgramData roots
    wchar_t pf[MAX_PATH]{}, pd[MAX_PATH]{};
    GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH);
    GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH);
    if (ToLowerW(pf) != L"c:\\program files" || ToLowerW(pd) != L"c:\\programdata") {
        err = L"Standard C:\\Program Files and C:\\ProgramData roots are required for TESTNET public release.";
        return false;
    }

    // 2. Local enabled operator SID check (never SYSTEM) + existing GuiOperatorSids preservation
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        err = L"Unable to inspect current Windows user token.";
        return false;
    }
    DWORD need = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &need);
    std::vector<uint8_t> buf(need);
    if (!GetTokenInformation(token, TokenUser, buf.data(), need, &need)) {
        CloseHandle(token);
        err = L"Unable to read current Windows user SID.";
        return false;
    }
    CloseHandle(token);

    PSID user_sid = reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid;
    LPWSTR sid_str_raw = nullptr;
    if (!ConvertSidToStringSidW(user_sid, &sid_str_raw) || !sid_str_raw) {
        err = L"Unable to format current Windows user SID.";
        return false;
    }
    std::wstring sid_str(sid_str_raw);
    LocalFree(sid_str_raw);

    // Must match S-1-5-21-<d>-<d>-<d>-<d> (local/domain user SID, never S-1-5-18 SYSTEM)
    bool sid_valid = (sid_str.rfind(L"S-1-5-21-", 0) == 0);
    if (sid_valid) {
        int dashes = 0;
        for (size_t i = 9; i < sid_str.size(); ++i) {
            if (sid_str[i] == L'-') ++dashes;
            else if (sid_str[i] < L'0' || sid_str[i] > L'9') { sid_valid = false; break; }
        }
        if (dashes != 3) sid_valid = false;
    }
    if (!sid_valid) {
        err = L"Use the intended enabled local operator account for setup (SYSTEM is not permitted).";
        return false;
    }

    wchar_t acct[256]{}, dom[256]{};
    DWORD acct_len = 256, dom_len = 256;
    SID_NAME_USE snu = SidTypeUnknown;
    if (!LookupAccountSidW(nullptr, user_sid, acct, &acct_len, dom, &dom_len, &snu)) {
        err = L"Unable to resolve local operator account from SID.";
        return false;
    }
    USER_INFO_1* ui1 = nullptr;
    NET_API_STATUS nst = NetUserGetInfo(nullptr, acct, 1, reinterpret_cast<LPBYTE*>(&ui1));
    if (nst != NERR_Success || !ui1) {
        err = L"Use an enabled local operator account for setup.";
        return false;
    }
    bool acct_disabled = (ui1->usri1_flags & UF_ACCOUNTDISABLE) != 0;
    NetApiBufferFree(ui1);
    if (acct_disabled) {
        err = L"Current local operator account is disabled.";
        return false;
    }

    // Check HKLM\SOFTWARE\VAQYRON\Testnet\GuiOperatorSids if present
    HKEY hOp = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VAQYRON\\Testnet", 0, KEY_READ | KEY_WOW64_64KEY, &hOp) == ERROR_SUCCESS) {
        DWORD type = 0, cb = 0;
        if (RegQueryValueExW(hOp, L"GuiOperatorSids", nullptr, &type, nullptr, &cb) == ERROR_SUCCESS && cb > 0) {
            std::vector<wchar_t> vbuf((cb / sizeof(wchar_t)) + 2, L'\0');
            if (RegQueryValueExW(hOp, L"GuiOperatorSids", nullptr, &type,
                                 reinterpret_cast<LPBYTE>(vbuf.data()), &cb) == ERROR_SUCCESS) {
                std::vector<std::wstring> existing_sids;
                if (type == REG_MULTI_SZ) {
                    const wchar_t* p = vbuf.data();
                    while (*p) {
                        existing_sids.emplace_back(p);
                        p += wcslen(p) + 1;
                    }
                } else if (type == REG_SZ) {
                    if (vbuf[0]) existing_sids.emplace_back(vbuf.data());
                }
                if (!existing_sids.empty() && (existing_sids.size() != 1 || existing_sids[0] != sid_str)) {
                    RegCloseKey(hOp);
                    err = L"Setup will not replace an existing GUI operator.";
                    return false;
                }
            }
        }
        RegCloseKey(hOp);
    }
    log.Log(L"[OPERATOR] Verified enabled local operator SID: " + sid_str);
    return true;
}

// Native equivalent of Install-VaqyronTestnet.ps1 MsiEnumRelatedProducts check (lines 364-384)
bool ProbeExistingMsiProduct(const LauncherOptions& opts, bool& installed_out, std::wstring& product_code_out, std::wstring& err) {
    installed_out = false;
    product_code_out.clear();
#ifdef VAQYRON_TEST_HARNESS_BUILD
    if (opts.dry_run_no_install && !opts.test_installed_state.empty()) {
        installed_out = (ToLowerW(opts.test_installed_state) == L"installed");
        if (installed_out) product_code_out = L"{TEST-SIMULATED-PRODUCT}";
        return true;
    }
#else
    (void)opts;
#endif
    wchar_t prod_buf[64]{};
    UINT rc = MsiEnumRelatedProductsW(kMsiUpgradeCode, 0, 0, prod_buf);
    if (rc == ERROR_SUCCESS) {
        installed_out = true;
        product_code_out = prod_buf;
        return true;
    }
    if (rc == ERROR_NO_MORE_ITEMS) {
        installed_out = false;
        return true;
    }
    err = L"Unable to verify existing MSI installation state (MsiEnumRelatedProducts code=" + std::to_wstring(rc) + L")";
    return false;
}

// ---------------------------- Discovery & Complete Native Verification ----------------------------

ExitCode DiscoverSourceBundle(const LauncherOptions& opts, bool elevated,
                              std::wstring& source_dir, std::wstring& original_download_path,
                              std::wstring& extract_temp, ProtectedDirHandle& extract_guard,
                              bool& exclude_self_exe, std::wstring& err, SetupLogger& log) {
    exclude_self_exe = false;
    std::wstring exe_path = GetExePath();
    std::wstring exe_dir = GetParentDir(exe_path);

    auto is_bundle_dir = [](const std::wstring& d) {
        return IsDirectory(d) && !IsReparsePoint(d) &&
               PathExists(JoinPath(d, L"SHA256SUMS.txt")) &&
               PathExists(JoinPath(d, L"public-key.b64"));
    };

    std::wstring candidate_dir;
    std::wstring candidate_zip;

    if (!opts.bundle_arg.empty()) {
        if (IsReparsePoint(opts.bundle_arg)) {
            err = L"Reparse point rejected for bundle path";
            return EXIT_TAMPERED_PACKAGE;
        }
        if (IsDirectory(opts.bundle_arg)) {
            candidate_dir = opts.bundle_arg;
        } else if (PathExists(opts.bundle_arg) &&
                   ToLowerW(opts.bundle_arg).size() > 4 &&
                   ToLowerW(opts.bundle_arg).rfind(L".zip") == opts.bundle_arg.size() - 4) {
            candidate_zip = opts.bundle_arg;
        } else {
            err = L"Specified bundle path does not exist or is not a valid folder/ZIP: " + opts.bundle_arg;
            return EXIT_MISSING_BUNDLE;
        }
    } else if (is_bundle_dir(exe_dir)) {
        candidate_dir = exe_dir;
        exclude_self_exe = true;
    } else {
        std::vector<std::wstring> sub_bundles;
        std::vector<std::wstring> adj_zips;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(JoinPath(exe_dir, L"*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                std::wstring name = fd.cFileName;
                if (name == L"." || name == L"..") continue;
                std::wstring full = JoinPath(exe_dir, name);
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    if (is_bundle_dir(full)) sub_bundles.push_back(full);
                } else if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    std::wstring low = ToLowerW(name);
                    if (low.rfind(L"vaqyron-public-testnet-x64-", 0) == 0 &&
                        low.size() > 4 && low.compare(low.size() - 4, 4, L".zip") == 0) {
                        adj_zips.push_back(full);
                    }
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }

        if (sub_bundles.size() + adj_zips.size() == 0) {
            err = L"No VAQYRON Public TESTNET release package found next to VAQYRON-Setup.exe. "
                  L"Place VAQYRON-Setup.exe alongside the downloaded release ZIP or extracted bundle folder.";
            return EXIT_MISSING_BUNDLE;
        }
        if (sub_bundles.size() + adj_zips.size() > 1) {
            err = L"Multiple VAQYRON release packages found in the same folder. "
                  L"Keep only the desired Install (v1.1.25) or Upgrade (v1.1.26) package next to VAQYRON-Setup.exe, "
                  L"or pass --bundle <path>.";
            return EXIT_AMBIGUOUS_BUNDLE;
        }
        if (!sub_bundles.empty()) candidate_dir = sub_bundles[0];
        else candidate_zip = adj_zips[0];
    }

    if (!candidate_zip.empty()) {
        original_download_path = candidate_zip;
        if (elevated) {
            extract_temp = JoinPath(GetSystemTempDir(), L"vaqyron-setup-zip-" + GenerateRandomHexW(16));
            if (!CreateProtectedAdminDirectory(extract_temp, false, extract_guard, err)) {
                extract_temp.clear();
                return EXIT_INTERNAL_ERROR;
            }
        } else {
            extract_temp = CreateUnprivTempStageDir();
            if (extract_temp.empty()) {
                err = L"Failed to create temporary extraction directory";
                return EXIT_INTERNAL_ERROR;
            }
        }
        log.Log(L"[STAGE] Extracting package archive via immutable snapshot: " + GetFileNameOnly(candidate_zip));
        if (!ExtractZipSafelyWithTar(candidate_zip, extract_temp, elevated, err)) {
            extract_guard.Close();
            DeleteDirectoryRecursive(extract_temp);
            extract_temp.clear();
            return EXIT_TAMPERED_PACKAGE;
        }
        source_dir = extract_temp;
        return EXIT_OK;
    }

    if (IsReparsePoint(candidate_dir)) {
        err = L"Bundle directory cannot be a reparse point / symlink";
        return EXIT_TAMPERED_PACKAGE;
    }
    if (ToLowerW(candidate_dir) == ToLowerW(exe_dir)) {
        exclude_self_exe = true;
    }
    original_download_path = candidate_dir;
    source_dir = candidate_dir;
    return EXIT_OK;
}

ExitCode LoadAndVerifyBundleInMemory(const std::wstring& dir, bool exclude_self_exe,
                                     VerifiedBundle& bundle, std::wstring& err, SetupLogger& log) {
    if (!IsDirectory(dir) || IsReparsePoint(dir)) {
        err = L"Invalid or symlinked bundle directory";
        return EXIT_TAMPERED_PACKAGE;
    }

    std::wstring bad_secret;
    if (HasForbiddenSecretFiles(dir, bad_secret)) {
        err = L"Forbidden secret/key artifact detected in bundle: " + bad_secret;
        return EXIT_TAMPERED_PACKAGE;
    }

    std::wstring self_name_low = ToLowerW(GetFileNameOnly(GetExePath()));

    // 1. Single-read every file in bundle directory (rejecting symlinks, subdirs, hardlinks)
    std::map<std::wstring, std::vector<uint8_t>> raw_files;
    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileW(JoinPath(dir, L"*").c_str(), &fd);
    if (hf == INVALID_HANDLE_VALUE) {
        err = L"Unable to scan bundle directory";
        return EXIT_MISSING_BUNDLE;
    }
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            FindClose(hf);
            err = L"Reparse point rejected in bundle: " + name;
            return EXIT_TAMPERED_PACKAGE;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            FindClose(hf);
            err = L"Unexpected subdirectory rejected in bundle: " + name;
            return EXIT_TAMPERED_PACKAGE;
        }
        if (exclude_self_exe && ToLowerW(name) == self_name_low) continue;

        std::vector<uint8_t> bytes;
        if (!ReadRegularSingleLinkFile(JoinPath(dir, name), bytes, 64 * 1024 * 1024, err)) {
            FindClose(hf);
            return EXIT_TAMPERED_PACKAGE;
        }
        raw_files.emplace(name, std::move(bytes));
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);

    // 2. Detect exactly 1 MSI and operation (provision vs upgrade)
    std::vector<std::wstring> msis;
    for (const auto& [name, _] : raw_files) {
        std::wstring low = ToLowerW(name);
        if (low.rfind(L"vaqyron-public-testnet-x64-", 0) == 0 &&
            low.size() > 4 && low.compare(low.size() - 4, 4, L".msi") == 0) {
            msis.push_back(name);
        }
    }
    if (msis.size() != 1) {
        err = L"Expected exactly 1 VAQYRON-Public-Testnet-x64-*.msi in bundle, found " + std::to_wstring(msis.size());
        return msis.empty() ? EXIT_MISSING_BUNDLE : EXIT_AMBIGUOUS_BUNDLE;
    }
    bundle.msi_name = msis[0];

    bool has_prov = raw_files.count(L"provision.json") && raw_files.count(L"provision.bin");
    bool has_upg = raw_files.count(L"upgrade.json") && raw_files.count(L"upgrade.bin");
    if (has_prov && has_upg) {
        err = L"Ambiguous bundle contains both provision and upgrade authorizations";
        return EXIT_AMBIGUOUS_BUNDLE;
    }
    if (!has_prov && !has_upg) {
        err = L"Missing signed authorization files (provision.json/.bin or upgrade.json/.bin)";
        return EXIT_MISSING_BUNDLE;
    }
    bundle.op = has_upg ? PackageOp::Upgrade : PackageOp::Provision;
    std::string op_name_a = (bundle.op == PackageOp::Upgrade) ? "upgrade" : "provision";
    std::wstring op_name = Utf8ToWide(op_name_a);
    log.Log(L"[DETECT] Package type: " + op_name + L" | MSI: " + bundle.msi_name);

    // 3. Verify pinned release key from exact in-memory public-key.b64 bytes
    auto pk_it = raw_files.find(L"public-key.b64");
    if (pk_it == raw_files.end()) {
        err = L"Missing public-key.b64";
        return EXIT_MISSING_BUNDLE;
    }
    PinnedVerifier verifier;
    if (!verifier.LoadFromBytes(pk_it->second, err)) {
        return EXIT_TAMPERED_PACKAGE;
    }
    log.Log(L"[CRYPTO] Pinned release key fingerprint VERIFIED: " + Utf8ToWide(kPinnedReleaseKeySha256));

    // 4. Verify SHA256SUMS.txt.sig over exact in-memory SHA256SUMS.txt bytes
    auto sums_it = raw_files.find(L"SHA256SUMS.txt");
    auto sig_it = raw_files.find(L"SHA256SUMS.txt.sig");
    if (sums_it == raw_files.end() || sig_it == raw_files.end()) {
        err = L"Missing SHA256SUMS.txt or SHA256SUMS.txt.sig";
        return EXIT_MISSING_BUNDLE;
    }
    if (!verifier.VerifyBytesSignature(sums_it->second, sig_it->second, L"SHA256SUMS.txt", err)) {
        return EXIT_TAMPERED_PACKAGE;
    }
    bundle.sums_sha256 = Sha256Hex(sums_it->second);

    // 5. Parse the EXACT authenticated in-memory SHA256SUMS.txt bytes
    std::map<std::wstring, std::string> expected_hashes;
    std::set<std::wstring> seen_lower;
    std::istringstream iss(std::string(sums_it->second.begin(), sums_it->second.end()));
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (TrimA(line).empty()) continue;
        if (line.size() < 67 || line[64] != ' ' || line[65] != ' ') {
            err = L"Malformed line in SHA256SUMS.txt";
            return EXIT_TAMPERED_PACKAGE;
        }
        std::string hex = line.substr(0, 64);
        for (char c : hex) {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                err = L"Invalid lowercase SHA-256 hex in SHA256SUMS.txt";
                return EXIT_TAMPERED_PACKAGE;
            }
        }
        std::string rel_a = line.substr(66);
        if (rel_a.empty() || rel_a.find('/') != std::string::npos || rel_a.find('\\') != std::string::npos ||
            rel_a.find(':') != std::string::npos || rel_a == "." || rel_a == "..") {
            err = L"Unsafe filename in SHA256SUMS.txt: " + Utf8ToWide(rel_a);
            return EXIT_TAMPERED_PACKAGE;
        }
        std::wstring rel_w = Utf8ToWide(rel_a);
        if (!seen_lower.insert(ToLowerW(rel_w)).second) {
            err = L"Duplicate entry in SHA256SUMS.txt: " + rel_w;
            return EXIT_TAMPERED_PACKAGE;
        }
        expected_hashes[rel_w] = hex;
    }

    // 6. Verify all 9 mandatory files are covered by SHA256SUMS.txt
    std::vector<std::wstring> mandatory = {
        bundle.msi_name,
        L"Install-VaqyronTestnet.ps1",
        L"public-key.b64",
        L"release-inventory.txt",
        L"runtime-manifest.json",
        op_name + L".json",
        op_name + L".bin",
        L"rollback.json",
        L"rollback.bin"
    };
    for (const auto& req : mandatory) {
        if (expected_hashes.find(req) == expected_hashes.end()) {
            err = L"Mandatory bundle artifact missing from SHA256SUMS.txt: " + req;
            return EXIT_MISSING_BUNDLE;
        }
    }

    // 7. Reject unlisted files and verify SHA-256 on exact in-memory bytes of every listed file
    for (const auto& [name, _] : raw_files) {
        if (name == L"SHA256SUMS.txt" || name == L"SHA256SUMS.txt.sig") continue;
        if (expected_hashes.find(name) == expected_hashes.end()) {
            err = L"Unlisted file rejected in bundle directory: " + name;
            return EXIT_TAMPERED_PACKAGE;
        }
    }
    for (const auto& [name, exp_hash] : expected_hashes) {
        auto it = raw_files.find(name);
        if (it == raw_files.end()) {
            err = L"Missing file listed in SHA256SUMS.txt: " + name;
            return EXIT_MISSING_BUNDLE;
        }
        std::string actual = Sha256Hex(it->second);
        if (actual != exp_hash) {
            err = L"SHA-256 mismatch (tampered file) for " + name + L": expected " +
                  Utf8ToWide(exp_hash) + L", got " + Utf8ToWide(actual);
            return EXIT_TAMPERED_PACKAGE;
        }
    }

    bundle.inv_sha256 = Sha256Hex(raw_files.at(L"release-inventory.txt"));
    bundle.manifest_sha256 = Sha256Hex(raw_files.at(L"runtime-manifest.json"));

    // 8. Verify ECDSA signatures AND full authorization schemas on exact in-memory <op>.json and rollback.json bytes
    const auto& op_json_bytes = raw_files.at(op_name + L".json");
    const auto& op_sig_bytes = raw_files.at(op_name + L".bin");
    const auto& rb_json_bytes = raw_files.at(L"rollback.json");
    const auto& rb_sig_bytes = raw_files.at(L"rollback.bin");

    if (!verifier.VerifyBytesSignature(op_json_bytes, op_sig_bytes, op_name + L".json", err)) {
        return EXIT_TAMPERED_PACKAGE;
    }
    if (!verifier.VerifyBytesSignature(rb_json_bytes, rb_sig_bytes, L"rollback.json", err)) {
        return EXIT_TAMPERED_PACKAGE;
    }

    if (!ValidateAuthDocFromBytes(op_json_bytes, op_name_a, bundle.inv_sha256, "", bundle.auth_doc, err)) {
        return (err.find(L"MAINNET DISABLED") != std::wstring::npos) ? EXIT_MAINNET_BLOCKED : EXIT_AUTH_VALIDATION_FAILED;
    }
    if (!ValidateAuthDocFromBytes(rb_json_bytes, "rollback", bundle.inv_sha256, bundle.auth_doc.transaction_id, bundle.rollback_doc, err)) {
        return (err.find(L"MAINNET DISABLED") != std::wstring::npos) ? EXIT_MAINNET_BLOCKED : EXIT_AUTH_VALIDATION_FAILED;
    }
    if (bundle.auth_doc.schema_version != bundle.rollback_doc.schema_version ||
        bundle.auth_doc.purpose != bundle.rollback_doc.purpose) {
        err = L"Paired " + op_name + L" and rollback authorizations must share the same schema_version and purpose";
        return EXIT_AUTH_VALIDATION_FAILED;
    }

    // 9. Generate unique per-attempt transaction ID for durable schema v4 (exact Install-VaqyronTestnet.ps1 parity)
    if (bundle.auth_doc.schema_version == 4) {
        do {
            bundle.tx_id = GenerateRandomHexA(16);
            if (bundle.tx_id.empty()) {
                err = L"Cryptographic RNG failed generating per-attempt transaction ID";
                return EXIT_INTERNAL_ERROR;
            }
        } while (bundle.tx_id == bundle.auth_doc.transaction_id);
    } else {
        bundle.tx_id = bundle.auth_doc.transaction_id;
    }

    bundle.verified_file_count = expected_hashes.size();
    bundle.verified_files = std::move(raw_files);

    std::wstring auth_mode = (bundle.auth_doc.schema_version == 4) ? L"durable" : L"operational";
    std::wstring ttl_label = (bundle.auth_doc.schema_version == 4)
                                 ? L"durable"
                                 : (std::to_wstring(bundle.auth_doc.expires_at - static_cast<int64_t>(std::time(nullptr))) + L"s");
    log.Log(L"BUNDLE_CRYPTO_VERIFIED=PASS files=" + std::to_wstring(bundle.verified_file_count) +
            L" op=" + op_name + L" msi=" + bundle.msi_name);
    log.Log(L"TX_ID=" + Utf8ToWide(bundle.tx_id) +
            L" RELEASE_AUTH_ID=" + Utf8ToWide(bundle.auth_doc.transaction_id) +
            L" INV_SHA256=" + Utf8ToWide(bundle.inv_sha256) +
            L" MANIFEST_SHA256=" + Utf8ToWide(bundle.manifest_sha256) +
            L" AUTH_MODE=" + auth_mode + L" AUTH_TTL_REMAINING=" + ttl_label);
    return EXIT_OK;
}

// Direct native msiexec.exe invocation - ZERO PowerShell dependency!
ExitCode RunNativeMsiExecElevated(const LauncherOptions& opts, const VerifiedBundle& bundle,
                                  const std::wstring& log_path, std::wstring& err, SetupLogger& log) {
    wchar_t sysdir[MAX_PATH];
    GetSystemDirectoryW(sysdir, MAX_PATH);
#ifdef VAQYRON_TEST_HARNESS_BUILD
    std::wstring msiexec_exe = (opts.dry_run_no_install && !opts.test_msiexec_override.empty())
                                   ? opts.test_msiexec_override
                                   : JoinPath(sysdir, L"msiexec.exe");
#else
    (void)opts;
    std::wstring msiexec_exe = JoinPath(sysdir, L"msiexec.exe");
#endif

    std::wstring op_name = (bundle.op == PackageOp::Upgrade) ? L"upgrade" : L"provision";
    std::wstring msi_path = JoinPath(bundle.exec_dir, bundle.msi_name);
    std::wstring auth_json = JoinPath(bundle.exec_dir, op_name + L".json");
    std::wstring auth_sig = JoinPath(bundle.exec_dir, op_name + L".bin");
    std::wstring pub_path = JoinPath(bundle.exec_dir, L"public-key.b64");
    std::wstring inv_path = JoinPath(bundle.exec_dir, L"release-inventory.txt");
    std::wstring rb_json = JoinPath(bundle.exec_dir, L"rollback.json");
    std::wstring rb_sig = JoinPath(bundle.exec_dir, L"rollback.bin");

    // Exact 13 MSI properties matching Install-VaqyronTestnet.ps1 lines 387-402
    std::wostringstream args;
    args << L"/i " << QuoteArg(msi_path)
         << L" VAQYRON_GUI_READY=1"
         << L" VAQYRON_INSTALLATION_ID=" << QuoteArg(Utf8ToWide(kExpectedInstallId))
         << L" VAQYRON_TRANSACTION_ID=" << QuoteArg(Utf8ToWide(bundle.tx_id))
         << L" VAQYRON_PAYLOAD_SHA256=" << QuoteArg(Utf8ToWide(bundle.inv_sha256))
         << L" VAQYRON_MANIFEST_SHA256=" << QuoteArg(Utf8ToWide(bundle.manifest_sha256))
         << L" VAQYRON_AUTHORIZATION_FILE=" << QuoteArg(auth_json)
         << L" VAQYRON_PUBLIC_KEY_FILE=" << QuoteArg(pub_path)
         << L" VAQYRON_SIGNATURE_FILE=" << QuoteArg(auth_sig)
         << L" VAQYRON_RELEASE_INVENTORY_FILE=" << QuoteArg(inv_path)
         << L" VAQYRON_ROLLBACK_AUTHORIZATION_FILE=" << QuoteArg(rb_json)
         << L" VAQYRON_ROLLBACK_SIGNATURE_FILE=" << QuoteArg(rb_sig)
         << L" VAQYRON_ROLLBACK_RELEASE_INVENTORY_FILE=" << QuoteArg(inv_path)
         << L" /l*v " << QuoteArg(log_path);

    log.Log(L"[INSTALL] Invoking native Windows Installer (msiexec.exe) op=" + op_name +
            L" tx=" + Utf8ToWide(bundle.tx_id) + L" (protected log: " + log_path + L")...");

    DWORD rc = 1;
    std::string out;
    if (!RunProcessCapture(msiexec_exe, args.str(), bundle.exec_dir, rc, out)) {
        err = L"Failed to launch Windows Installer (" + msiexec_exe + L")";
        return EXIT_INSTALLER_FAILED;
    }

    if (rc != 0) {
        std::string snippet = TrimA(out);
        if (snippet.size() > 600) snippet = snippet.substr(snippet.size() - 600);
        err = L"Windows Installer exited with code " + std::to_wstring(rc) +
              L". Inspect protected MSI log at: " + log_path +
              (snippet.empty() ? L"" : (L"\n\nDetails:\n" + Utf8ToWide(snippet)));
        return EXIT_INSTALLER_FAILED;
    }

    log.Log(L"VAQYRON_PUBLIC_TESTNET_INSTALL=PASS op=" + op_name +
            L" tx=" + Utf8ToWide(bundle.tx_id) + L" log=" + log_path);
    return EXIT_OK;
}

ExitCode RequestUacElevationAndWait(const LauncherOptions& opts, const VerifiedBundle& bundle,
                                    const std::wstring& source_for_elevated,
                                    std::wstring& err, SetupLogger& log) {
#ifdef VAQYRON_TEST_HARNESS_BUILD
    if (opts.dry_run_no_install && opts.simulate_uac_cancel) {
        err = L"Administrator permission (UAC) was cancelled. No changes were made to your system.";
        return EXIT_UAC_CANCELLED;
    }
#endif
    std::wstring self_exe = GetExePath();
    std::wstring work_dir = GetParentDir(self_exe);
    std::wstring params = L"--elevated-exec --bundle " + QuoteArg(source_for_elevated) +
                          L" --expected-op " + std::wstring(bundle.op == PackageOp::Upgrade ? L"upgrade" : L"provision") +
                          L" --expected-sums-sha256 " + Utf8ToWide(bundle.sums_sha256);
    if (bundle.op == PackageOp::Upgrade && opts.backup_confirmed) {
        params += L" --backup-confirmed";
    }
    if (opts.install_prereqs) {
        params += L" --install-prereqs";
    }
    if (opts.unattended) params += L" --unattended";

    log.Log(L"[UAC] Requesting Administrator elevation via Windows UAC...");
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.hwnd = log.hwnd;
    sei.lpVerb = L"runas";
    sei.lpFile = self_exe.c_str();
    sei.lpParameters = params.c_str();
    sei.lpDirectory = work_dir.c_str();
    sei.nShow = opts.unattended ? SW_HIDE : SW_SHOWNORMAL;

    if (!ShellExecuteExW(&sei)) {
        DWORD le = GetLastError();
        if (le == ERROR_CANCELLED) {
            err = L"Administrator permission (UAC) was cancelled. No changes were made to your system.";
            return EXIT_UAC_CANCELLED;
        }
        err = L"Failed to launch elevated setup process (Win32 error " + std::to_wstring(le) + L")";
        return EXIT_INSTALLER_FAILED;
    }

    DWORD child_rc = EXIT_INSTALLER_FAILED;
    if (sei.hProcess) {
        WaitForSingleObject(sei.hProcess, INFINITE);
        GetExitCodeProcess(sei.hProcess, &child_rc);
        CloseHandle(sei.hProcess);
    }
    if (child_rc != 0) {
        err = L"Elevated installer exited with code " + std::to_wstring(child_rc) +
              L". Inspect protected MSI logs under %SystemRoot%\\Temp\\vaqyron-setup-logs\\.";
        return static_cast<ExitCode>(child_rc);
    }
    return EXIT_OK;
}

void ParseArgs(int argc, wchar_t** argv, LauncherOptions& opts) {
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next_val = [&](std::wstring& dst) -> bool {
            if (i + 1 >= argc) {
                opts.rejected_unknown_or_unsafe_arg = true;
                opts.rejected_arg_detail = L"Missing value for argument: " + a;
                return false;
            }
            dst = argv[++i];
            return true;
        };

        if (a == L"--unattended") opts.unattended = true;
        else if (a == L"--verify-only") opts.verify_only = true;
        else if (a == L"--backup-confirmed") opts.backup_confirmed = true;
        else if (a == L"--install-prereqs") opts.install_prereqs = true;
        else if (a == L"--elevated-exec") opts.elevated_exec = true;
        else if (a == L"--bundle") next_val(opts.bundle_arg);
        else if (a == L"--expected-op") next_val(opts.expected_op_arg);
        else if (a == L"--expected-sums-sha256") next_val(opts.expected_sums_sha256);
#ifdef VAQYRON_TEST_HARNESS_BUILD
        else if (a == L"--dry-run-no-install") opts.dry_run_no_install = true;
        else if (a == L"--simulate-uac-cancel") opts.simulate_uac_cancel = true;
        else if (a == L"--simulate-missing-prereqs") opts.simulate_missing_prereqs = true;
        else if (a == L"--test-installed-state") next_val(opts.test_installed_state);
        else if (a == L"--test-msiexec-override") next_val(opts.test_msiexec_override);
        else if (a == L"--test-verify-sig") next_val(opts.test_verify_sig_path);
#endif
        else {
            opts.rejected_unknown_or_unsafe_arg = true;
            opts.rejected_arg_detail = L"Unsupported or disallowed argument rejected: " + a;
            return;
        }
    }
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    LauncherOptions opts;
    if (argv) {
        ParseArgs(argc, argv, opts);
        LocalFree(argv);
    }

    const bool elevated = IsProcessElevated();

    if (opts.rejected_unknown_or_unsafe_arg) {
        SetupLogger err_log;
        err_log.unattended = opts.unattended;
        err_log.ShowError(L"VAQYRON Setup - Invalid Arguments", opts.rejected_arg_detail);
        err_log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_UNSAFE_PATH));
        return EXIT_UNSAFE_PATH;
    }

    SetupLogger log;
    log.unattended = opts.unattended;
    log.InitWindow();

    log.Log(L"=== VAQYRON Windows x64 Public TESTNET Native Installer (GUI-09K) ===");
    log.Log(L"[NOTICE] TESTNET ONLY - MAINNET DISABLED (Zero PowerShell Dependency)");

#ifdef VAQYRON_TEST_HARNESS_BUILD
    if (!opts.test_verify_sig_path.empty()) {
        std::wstring signer, sig_err;
        if (VerifyMicrosoftAuthenticodeSignature(opts.test_verify_sig_path, signer, sig_err)) {
            log.Log(L"AUTHENT_VERIFY=PASS SIGNER=" + signer);
            log.CloseWindow();
            return EXIT_OK;
        }
        log.Log(L"AUTHENT_VERIFY=FAIL REASON=" + sig_err);
        log.CloseWindow();
        return EXIT_PREREQ_INSTALL_FAILED;
    }
#endif

    VerifiedBundle bundle;
    auto cleanup = [&]() {
        if (bundle.exec_dir_is_temp && !bundle.exec_dir.empty()) {
            std::wstring id_err;
            bool safe_to_delete = (!elevated) || bundle.exec_dir_guard.MatchesCurrentPath(id_err);
            bundle.exec_dir_guard.Close();
            if (safe_to_delete) DeleteDirectoryRecursive(bundle.exec_dir);
        }
        if (!bundle.extract_temp_dir.empty()) {
            std::wstring id_err;
            bool safe_to_delete = (!elevated) || bundle.extract_dir_guard.MatchesCurrentPath(id_err);
            bundle.extract_dir_guard.Close();
            if (safe_to_delete) DeleteDirectoryRecursive(bundle.extract_temp_dir);
        }
    };

    std::wstring err;
    std::wstring source_dir;
    bool exclude_self_exe = false;

    // Step 1: Discover bundle (or extract ZIP via immutable snapshot into protected Admin-only dir when elevated)
    ExitCode rc = DiscoverSourceBundle(opts, elevated, source_dir, bundle.original_download_path,
                                       bundle.extract_temp_dir, bundle.extract_dir_guard,
                                       exclude_self_exe, err, log);
    if (rc != EXIT_OK) {
        log.ShowError(L"VAQYRON Setup - Package Error", err);
        log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(rc));
        cleanup();
        log.CloseWindow();
        return rc;
    }

    // Step 2: Native single-read cryptographic + full schema v3/v4 authorization verification (ZERO PowerShell!)
    rc = LoadAndVerifyBundleInMemory(source_dir, exclude_self_exe, bundle, err, log);
    if (rc != EXIT_OK) {
        log.ShowError(L"VAQYRON Setup - Security Verification Failed", err);
        log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(rc));
        cleanup();
        log.CloseWindow();
        return rc;
    }

    // Anti-swap check across UAC boundary
    if (!opts.expected_op_arg.empty()) {
        std::wstring actual_op = (bundle.op == PackageOp::Upgrade) ? L"upgrade" : L"provision";
        if (actual_op != ToLowerW(opts.expected_op_arg)) {
            err = L"Package swap detected: operation mismatch across elevation boundary";
            log.ShowError(L"VAQYRON Setup - Security Verification Failed", err);
            log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_TAMPERED_PACKAGE));
            cleanup();
            log.CloseWindow();
            return EXIT_TAMPERED_PACKAGE;
        }
    }
    if (!opts.expected_sums_sha256.empty()) {
        if (ToLowerA(WideToUtf8(opts.expected_sums_sha256)) != bundle.sums_sha256) {
            err = L"Package swap detected: SHA256SUMS.txt digest mismatch across elevation boundary";
            log.ShowError(L"VAQYRON Setup - Security Verification Failed", err);
            log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_TAMPERED_PACKAGE));
            cleanup();
            log.CloseWindow();
            return EXIT_TAMPERED_PACKAGE;
        }
    }

    if (opts.verify_only) {
        log.Log(L"VAQYRON_PUBLIC_TESTNET_VERIFY_ONLY=PASS");
        log.ShowSuccess(L"VAQYRON Setup - Verification Passed",
                        L"Native cryptographic and release authorization verification PASSED.\n"
                        L"No installation changes were made.");
        log.Log(L"SETUP_RESULT=PASS EXIT_CODE=0 MODE=VERIFY_ONLY");
        cleanup();
        log.CloseWindow();
        return EXIT_OK;
    }

    // Step 3: Validate existing MSI installation state via native MsiEnumRelatedProductsW
    bool installed = false;
    std::wstring existing_product;
    if (!ProbeExistingMsiProduct(opts, installed, existing_product, err)) {
        log.ShowError(L"VAQYRON Setup - MSI State Error", err);
        log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_PREREQ_OR_OPERATOR_FAILED));
        cleanup();
        log.CloseWindow();
        return EXIT_PREREQ_OR_OPERATOR_FAILED;
    }
    if (bundle.op == PackageOp::Upgrade && !installed) {
        err = L"Incorrect package selected: This Upgrade package (v1.1.26) requires an existing "
              L"VAQYRON TESTNET installation. Please use the Clean Install / Reinstall package (v1.1.25).";
        log.ShowError(L"VAQYRON Setup - Incorrect Package", err);
        log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_WRONG_PACKAGE));
        cleanup();
        log.CloseWindow();
        return EXIT_WRONG_PACKAGE;
    }
    if (bundle.op == PackageOp::Provision && installed) {
        err = L"Incorrect package selected: Active VAQYRON TESTNET installation detected (" + existing_product +
              L"). Please use the Upgrade package (v1.1.26), or uninstall first before reinstalling.";
        log.ShowError(L"VAQYRON Setup - Incorrect Package", err);
        log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_WRONG_PACKAGE));
        cleanup();
        log.CloseWindow();
        return EXIT_WRONG_PACKAGE;
    }

    // Step 4: Verify standard roots, local enabled operator SID & existing GuiOperatorSids
    if (!CheckStandardRootsAndOperator(err, log)) {
        log.ShowError(L"VAQYRON Setup - Operator Check Failed", err);
        log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_PREREQ_OR_OPERATOR_FAILED));
        cleanup();
        log.CloseWindow();
        return EXIT_PREREQ_OR_OPERATOR_FAILED;
    }

    // Step 4B: Detect .NET 8 Desktop Runtime x64 & WebView2 109+; ask user consent if missing
    bool dotnet8_ok = false, webview_ok = false;
    DetectPrerequisitesState(opts, dotnet8_ok, webview_ok);
    log.Log(std::wstring(L"[PREREQ] .NET 8 Desktop Runtime (x64): ") + (dotnet8_ok ? L"PASS" : L"MISSING"));
    log.Log(std::wstring(L"[PREREQ] Microsoft Edge WebView2 (109+): ") + (webview_ok ? L"PASS" : L"MISSING"));
    if (!dotnet8_ok || !webview_ok) {
        if (!opts.install_prereqs) {
            if (!log.ConfirmPrerequisiteInstall(!dotnet8_ok, !webview_ok)) {
                err = L"Required Microsoft runtime(s) are missing and automatic installation was declined.\n\n"
                      L"Install manually from Microsoft and retry:\n"
                      L"  - .NET 8 Desktop Runtime (x64): https://dotnet.microsoft.com/en-us/download/dotnet/8.0\n"
                      L"  - WebView2 Evergreen (109+): https://developer.microsoft.com/en-us/microsoft-edge/webview2/";
                log.ShowError(L"VAQYRON Setup - Prerequisites Required", err);
                log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_PREREQ_OR_OPERATOR_FAILED));
                cleanup();
                log.CloseWindow();
                return EXIT_PREREQ_OR_OPERATOR_FAILED;
            }
            opts.install_prereqs = true;
        }
        if (elevated) {
            rc = InstallMissingPrerequisitesElevated(!dotnet8_ok, !webview_ok, err, log);
            if (rc != EXIT_OK) {
                log.ShowError(rc == EXIT_REBOOT_REQUIRED ? L"VAQYRON Setup - Restart Required" : L"VAQYRON Setup - Prerequisite Install Failed", err);
                log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(rc));
                cleanup();
                log.CloseWindow();
                return rc;
            }
            // Post-install re-verification
            DetectPrerequisitesState(opts, dotnet8_ok, webview_ok);
            if (!dotnet8_ok || !webview_ok) {
                err = L"Microsoft prerequisites did not report as installed after setup. Restart Windows and retry.";
                log.ShowError(L"VAQYRON Setup - Prerequisite Verification Failed", err);
                log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_PREREQ_INSTALL_FAILED));
                cleanup();
                log.CloseWindow();
                return EXIT_PREREQ_INSTALL_FAILED;
            }
        }
    }

    // Step 5: ALWAYS enforce encrypted wallet backup confirmation for upgrades (including --elevated-exec!)
    if (bundle.op == PackageOp::Upgrade) {
        bool confirmed = opts.backup_confirmed || log.ConfirmUpgradeBackup();
        if (!confirmed) {
            err = L"Upgrade cancelled: You must create and confirm an encrypted backup of your local "
                  L"TESTNET wallet before running an upgrade.";
            log.ShowError(L"VAQYRON Setup - Encrypted Wallet Backup Required", err);
            log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_BACKUP_REQUIRED));
            cleanup();
            log.CloseWindow();
            return EXIT_BACKUP_REQUIRED;
        }
        opts.backup_confirmed = true;
        log.Log(L"[SAFETY] Encrypted wallet backup confirmed by user.");
    }

    // Step 6: If elevated, materialize authenticated in-memory bytes as immutable READONLY files inside
    //         an Administrator/SYSTEM-only protected staging directory (DACL+Owner+Handle verified).
    if (elevated) {
        std::wstring sys_temp = GetSystemTempDir();
        std::wstring protected_stage = JoinPath(sys_temp, L"vaqyron-setup-elevated-" + GenerateRandomHexW(16));
        if (!CreateProtectedAdminDirectory(protected_stage, false, bundle.exec_dir_guard, err)) {
            log.ShowError(L"VAQYRON Setup - Protected Staging Failed", err);
            log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_INTERNAL_ERROR));
            cleanup();
            log.CloseWindow();
            return EXIT_INTERNAL_ERROR;
        }
        if (!MaterializeVerifiedBundle(bundle.verified_files, source_dir, protected_stage, true, err)) {
            bundle.exec_dir_guard.Close();
            DeleteDirectoryRecursive(protected_stage);
            log.ShowError(L"VAQYRON Setup - Protected Staging Failed", err);
            log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_INTERNAL_ERROR));
            cleanup();
            log.CloseWindow();
            return EXIT_INTERNAL_ERROR;
        }
        if (!bundle.exec_dir_guard.MatchesCurrentPath(err)) {
            bundle.exec_dir_guard.Close();
            log.ShowError(L"VAQYRON Setup - Protected Staging Identity Failed", err);
            log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_TAMPERED_PACKAGE));
            cleanup();
            log.CloseWindow();
            return EXIT_TAMPERED_PACKAGE;
        }
        bundle.exec_dir = protected_stage;
        bundle.exec_dir_is_temp = true;
        log.Log(L"[PROTECTED] Immutable Admin-only staging verified (DACL+Owner+Handle): " + protected_stage);
    } else {
        bundle.exec_dir = source_dir;
        bundle.exec_dir_is_temp = false;
    }

#ifdef VAQYRON_TEST_HARNESS_BUILD
    if (opts.dry_run_no_install) {
        if (opts.simulate_uac_cancel) {
            std::wstring uac_source = (!bundle.extract_temp_dir.empty() && !bundle.original_download_path.empty())
                                          ? bundle.original_download_path
                                          : source_dir;
            rc = RequestUacElevationAndWait(opts, bundle, uac_source, err, log);
            log.ShowError(L"VAQYRON Setup - Elevation Cancelled", err);
            log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(rc));
            cleanup();
            log.CloseWindow();
            return rc;
        }
        if (!opts.test_msiexec_override.empty()) {
            std::wstring internal_log = JoinPath(GetSystemTempDir(), L"vaqyron-setup-logs\\dryrun-" + GenerateRandomHexW(8) + L".log");
            rc = RunNativeMsiExecElevated(opts, bundle, internal_log, err, log);
            if (rc != EXIT_OK) {
                log.ShowError(L"VAQYRON Setup - Installation Failed", err);
                log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(rc));
                cleanup();
                log.CloseWindow();
                return rc;
            }
        }
        log.Log(L"SETUP_RESULT=PASS EXIT_CODE=0 MODE=DRY_RUN");
        cleanup();
        log.CloseWindow();
        return EXIT_OK;
    }
#endif

    // Step 7: If unprivileged, request UAC elevation and wait for protected elevated child
    if (!elevated) {
        if (opts.elevated_exec) {
            err = L"Elevated execution requested but process is not elevated.";
            log.ShowError(L"VAQYRON Setup - Elevation Error", err);
            log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_UAC_CANCELLED));
            cleanup();
            log.CloseWindow();
            return EXIT_UAC_CANCELLED;
        }
        std::wstring uac_source = (!bundle.extract_temp_dir.empty() && !bundle.original_download_path.empty())
                                      ? bundle.original_download_path
                                      : source_dir;
        rc = RequestUacElevationAndWait(opts, bundle, uac_source, err, log);
        if (rc != EXIT_OK) {
            log.ShowError(rc == EXIT_UAC_CANCELLED ? L"VAQYRON Setup - UAC Cancelled" : L"VAQYRON Setup - Installation Failed", err);
            log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(rc));
            cleanup();
            log.CloseWindow();
            return rc;
        }
        log.ShowSuccess(L"VAQYRON Setup - Completed",
                        L"VAQYRON Public TESTNET Miner Beta (" + bundle.msi_name + L") completed successfully.");
        log.Log(L"SETUP_RESULT=PASS EXIT_CODE=0");
        cleanup();
        log.CloseWindow();
        return EXIT_OK;
    }

    // Step 8: Elevated execution - internally generated protected MSI log path + direct native msiexec.exe
    std::wstring protected_log_dir = JoinPath(GetSystemTempDir(), L"vaqyron-setup-logs");
    ProtectedDirHandle log_dir_guard;
    if (!CreateProtectedAdminDirectory(protected_log_dir, true, log_dir_guard, err)) {
        log.ShowError(L"VAQYRON Setup - Protected Log Directory Failed", err);
        log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_INTERNAL_ERROR));
        cleanup();
        log.CloseWindow();
        return EXIT_INTERNAL_ERROR;
    }
    if (!bundle.exec_dir_guard.MatchesCurrentPath(err)) {
        log.ShowError(L"VAQYRON Setup - Protected Staging Identity Failed", err);
        log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(EXIT_TAMPERED_PACKAGE));
        cleanup();
        log.CloseWindow();
        return EXIT_TAMPERED_PACKAGE;
    }
    std::wstring protected_msi_log = JoinPath(
        protected_log_dir,
        L"vaqyron-testnet-" + std::wstring(bundle.op == PackageOp::Upgrade ? L"upgrade-" : L"install-") +
            GenerateRandomHexW(12) + L".log");

    rc = RunNativeMsiExecElevated(opts, bundle, protected_msi_log, err, log);
    if (rc != EXIT_OK) {
        log.ShowError(L"VAQYRON Setup - Installation Failed", err);
        log.Log(L"SETUP_RESULT=FAIL EXIT_CODE=" + std::to_wstring(rc));
        cleanup();
        log.CloseWindow();
        return rc;
    }

    if (!opts.elevated_exec) {
        log.ShowSuccess(L"VAQYRON Setup - Completed",
                        L"VAQYRON Public TESTNET Miner Beta (" + bundle.msi_name + L") completed successfully.\n"
                        L"Protected MSI log: " + protected_msi_log);
    }
    log.Log(L"SETUP_RESULT=PASS EXIT_CODE=0");
    cleanup();
    log.CloseWindow();
    return EXIT_OK;
}
