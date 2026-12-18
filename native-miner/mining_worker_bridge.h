#ifndef VAQYRON_MINER_MINING_WORKER_BRIDGE_H
#define VAQYRON_MINER_MINING_WORKER_BRIDGE_H

#include <stdint.h>
#include <stddef.h>

#if defined(_WIN32)
#if defined(VAQYRON_MINER_BRIDGE_BUILD)
#define VAQYRON_MINER_BRIDGE_API __declspec(dllexport)
#else
#define VAQYRON_MINER_BRIDGE_API __declspec(dllimport)
#endif
#define VAQYRON_MINER_BRIDGE_CALL __cdecl
#else
#define VAQYRON_MINER_BRIDGE_API
#define VAQYRON_MINER_BRIDGE_CALL
#endif

#ifdef __cplusplus
extern "C" {
#endif

enum {
    VAQYRON_MINER_BRIDGE_ABI_VERSION = 1,
    VAQYRON_MINER_BRIDGE_OK = 0,
    VAQYRON_MINER_BRIDGE_INVALID_ARGUMENT = 1,
    VAQYRON_MINER_BRIDGE_INVALID_STATE = 2,
    VAQYRON_MINER_BRIDGE_RUNTIME_FAILURE = 3,
    VAQYRON_MINER_BRIDGE_INTERNAL_FAILURE = 4,
};

enum {
    VAQYRON_MINER_SCAN_FOUND = 1,
    VAQYRON_MINER_SCAN_RANGE_EXHAUSTED = 2,
    VAQYRON_MINER_SCAN_CANCELLED = 3,
    VAQYRON_MINER_SCAN_STALE_GENERATION = 4,
};

typedef struct VaqyronMinerAbiInfoV1 {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t job_size;
    uint32_t result_size;
    uint32_t candidate_size;
    uint32_t reserved;
} VaqyronMinerAbiInfoV1;

typedef struct VaqyronMinerJobV1 {
    uint32_t struct_size;
    uint32_t abi_version;
    char chain_type[32];
    char genesis_hash[65];
    uint8_t header_template[80];
    uint8_t expected_parent[32];
    uint64_t generation;
    uint64_t nonce_begin;
    uint64_t nonce_end_exclusive;
} VaqyronMinerJobV1;

typedef struct VaqyronMinerScanResultV1 {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t status;
    uint32_t reserved;
    uint64_t attempts;
    uint64_t next_nonce;
} VaqyronMinerScanResultV1;

typedef struct VaqyronMinerCandidateV1 {
    uint32_t struct_size;
    uint32_t abi_version;
    uint64_t generation;
    uint32_t nonce;
    uint32_t reserved;
    uint8_t header[80];
    uint8_t digest[32];
    uint8_t target[32];
} VaqyronMinerCandidateV1;

VAQYRON_MINER_BRIDGE_API int32_t VAQYRON_MINER_BRIDGE_CALL
vaqyron_miner_bridge_abi_info(VaqyronMinerAbiInfoV1* info);

VAQYRON_MINER_BRIDGE_API int32_t VAQYRON_MINER_BRIDGE_CALL
vaqyron_miner_bridge_runtime_create(void** runtime);

VAQYRON_MINER_BRIDGE_API int32_t VAQYRON_MINER_BRIDGE_CALL
vaqyron_miner_bridge_submit_job(void* runtime, const VaqyronMinerJobV1* job);

VAQYRON_MINER_BRIDGE_API int32_t VAQYRON_MINER_BRIDGE_CALL
vaqyron_miner_bridge_scan(void* runtime, VaqyronMinerScanResultV1* result);

VAQYRON_MINER_BRIDGE_API int32_t VAQYRON_MINER_BRIDGE_CALL
vaqyron_miner_bridge_cancel(void* runtime);

VAQYRON_MINER_BRIDGE_API int32_t VAQYRON_MINER_BRIDGE_CALL
vaqyron_miner_bridge_update_generation(void* runtime, uint64_t generation);

VAQYRON_MINER_BRIDGE_API int32_t VAQYRON_MINER_BRIDGE_CALL
vaqyron_miner_bridge_get_candidate(
    void* runtime,
    VaqyronMinerCandidateV1* candidate);

VAQYRON_MINER_BRIDGE_API int32_t VAQYRON_MINER_BRIDGE_CALL
vaqyron_miner_bridge_recompute_digest(
    const uint8_t* header,
    uint32_t header_length,
    uint8_t* digest,
    uint32_t digest_capacity);

VAQYRON_MINER_BRIDGE_API int32_t VAQYRON_MINER_BRIDGE_CALL
vaqyron_miner_bridge_runtime_destroy(void* runtime);

#ifdef __cplusplus
}

static_assert(sizeof(VaqyronMinerAbiInfoV1) == 24);
static_assert(alignof(VaqyronMinerAbiInfoV1) == 4);
static_assert(offsetof(VaqyronMinerAbiInfoV1, struct_size) == 0);
static_assert(offsetof(VaqyronMinerAbiInfoV1, abi_version) == 4);
static_assert(offsetof(VaqyronMinerAbiInfoV1, job_size) == 8);
static_assert(offsetof(VaqyronMinerAbiInfoV1, result_size) == 12);
static_assert(offsetof(VaqyronMinerAbiInfoV1, candidate_size) == 16);
static_assert(offsetof(VaqyronMinerAbiInfoV1, reserved) == 20);

static_assert(sizeof(VaqyronMinerJobV1) == 248);
static_assert(alignof(VaqyronMinerJobV1) == 8);
static_assert(offsetof(VaqyronMinerJobV1, struct_size) == 0);
static_assert(offsetof(VaqyronMinerJobV1, abi_version) == 4);
static_assert(offsetof(VaqyronMinerJobV1, chain_type) == 8);
static_assert(offsetof(VaqyronMinerJobV1, genesis_hash) == 40);
static_assert(offsetof(VaqyronMinerJobV1, header_template) == 105);
static_assert(offsetof(VaqyronMinerJobV1, expected_parent) == 185);
static_assert(offsetof(VaqyronMinerJobV1, generation) == 224);
static_assert(offsetof(VaqyronMinerJobV1, nonce_begin) == 232);
static_assert(offsetof(VaqyronMinerJobV1, nonce_end_exclusive) == 240);

static_assert(sizeof(VaqyronMinerScanResultV1) == 32);
static_assert(alignof(VaqyronMinerScanResultV1) == 8);
static_assert(offsetof(VaqyronMinerScanResultV1, struct_size) == 0);
static_assert(offsetof(VaqyronMinerScanResultV1, abi_version) == 4);
static_assert(offsetof(VaqyronMinerScanResultV1, status) == 8);
static_assert(offsetof(VaqyronMinerScanResultV1, reserved) == 12);
static_assert(offsetof(VaqyronMinerScanResultV1, attempts) == 16);
static_assert(offsetof(VaqyronMinerScanResultV1, next_nonce) == 24);

static_assert(sizeof(VaqyronMinerCandidateV1) == 168);
static_assert(alignof(VaqyronMinerCandidateV1) == 8);
static_assert(offsetof(VaqyronMinerCandidateV1, struct_size) == 0);
static_assert(offsetof(VaqyronMinerCandidateV1, abi_version) == 4);
static_assert(offsetof(VaqyronMinerCandidateV1, generation) == 8);
static_assert(offsetof(VaqyronMinerCandidateV1, nonce) == 16);
static_assert(offsetof(VaqyronMinerCandidateV1, reserved) == 20);
static_assert(offsetof(VaqyronMinerCandidateV1, header) == 24);
static_assert(offsetof(VaqyronMinerCandidateV1, digest) == 104);
static_assert(offsetof(VaqyronMinerCandidateV1, target) == 136);
#endif

#endif
