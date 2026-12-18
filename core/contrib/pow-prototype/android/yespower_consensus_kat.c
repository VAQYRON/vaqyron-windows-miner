/*
 * Frozen KAT fixtures are copied from src/test/pow_tests.cpp.
 * Copyright (c) 2015-2022 The Bitcoin Core developers
 * Distributed under the MIT software license; see COPYING.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "yespower.h"

static const uint8_t PERSONALIZATION[] = "VAQYRON:pow:yespower:v1";
_Static_assert(sizeof(PERSONALIZATION) - 1 == 23,
               "consensus personalization must be 23 bytes");

typedef struct {
    const char *header_hex;
    const char *digest_hex;
} test_vector_t;

typedef struct {
    yespower_local_t local;
    int initialized;
} worker_state_t;

static const test_vector_t TEST_VECTORS[] = {
    {
        "040000001f1e1d1c1b1a191817161514131211100f0e0d0c0b0a0908070605040302010000112233445566778899aabbccddeeff00112233445566778899aabbccddeeff01f15365ffff7f1c2a000000",
        "a2358778eec38c3cea83dab72d3bc6187c07451d56971c33d8ef833b2c6e3c5a",
    },
    {
        "050000003f3e3d3c3b3a393837363534333231302f2e2d2c2b2a2928272625242322212055555555555555555555555555555555555555555555555555555555555555557bf15365ffff7f1c63000000",
        "30736e42eac69d2a67a54d20ec62f933a60b4a10acb518439a04bd2e66b1d6a6",
    },
};

static int hex_value(char digit)
{
    if (digit >= '0' && digit <= '9') return digit - '0';
    if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
    if (digit >= 'A' && digit <= 'F') return digit - 'A' + 10;
    return -1;
}

static int decode_hex(const char *hex, uint8_t *output, size_t output_size)
{
    size_t i;

    if (strlen(hex) != output_size * 2) return -1;
    for (i = 0; i < output_size; ++i) {
        const int high = hex_value(hex[i * 2]);
        const int low = hex_value(hex[i * 2 + 1]);
        if (high < 0 || low < 0) return -1;
        output[i] = (uint8_t)((high << 4) | low);
    }
    return 0;
}

static int run_worker(worker_state_t *worker, unsigned worker_id,
                      uint8_t outputs[2][32])
{
    const yespower_params_t params = {
        YESPOWER_1_0,
        2048,
        16,
        PERSONALIZATION,
        sizeof(PERSONALIZATION) - 1,
    };
    size_t vector_index;

    for (vector_index = 0;
         vector_index < sizeof(TEST_VECTORS) / sizeof(TEST_VECTORS[0]);
         ++vector_index) {
        uint8_t header[80];
        uint8_t expected[32];
        unsigned iteration;

        if (decode_hex(TEST_VECTORS[vector_index].header_hex,
                       header, sizeof(header)) != 0 ||
            decode_hex(TEST_VECTORS[vector_index].digest_hex,
                       expected, sizeof(expected)) != 0) {
            fprintf(stderr, "worker %u: malformed KAT fixture %zu\n",
                    worker_id, vector_index);
            return -1;
        }

        for (iteration = 0; iteration < 2; ++iteration) {
            yespower_binary_t digest;

            if (yespower(&worker->local, header, sizeof(header),
                         &params, &digest) != 0) {
                fprintf(stderr, "worker %u: yespower failed for KAT %zu\n",
                        worker_id, vector_index);
                return -1;
            }
            if (memcmp(digest.uc, expected, sizeof(expected)) != 0) {
                fprintf(stderr, "worker %u: digest mismatch for KAT %zu\n",
                        worker_id, vector_index);
                return -1;
            }
            if (iteration == 0) {
                memcpy(outputs[vector_index], digest.uc, sizeof(digest.uc));
            } else if (memcmp(outputs[vector_index], digest.uc,
                              sizeof(digest.uc)) != 0) {
                fprintf(stderr,
                        "worker %u: repeated digest differs for KAT %zu\n",
                        worker_id, vector_index);
                return -1;
            }
        }
    }

    return 0;
}

int main(void)
{
    worker_state_t workers[2] = {0};
    uint8_t outputs[2][2][32] = {{{0}}};
    size_t i;
    int result = 0;

    for (i = 0; i < sizeof(workers) / sizeof(workers[0]); ++i) {
        if (yespower_init_local(&workers[i].local) != 0) {
            fprintf(stderr, "worker %zu: yespower state initialization failed\n", i);
            result = 1;
            goto cleanup;
        }
        workers[i].initialized = 1;
    }

    for (i = 0; i < sizeof(workers) / sizeof(workers[0]); ++i) {
        if (run_worker(&workers[i], (unsigned)i, outputs[i]) != 0) {
            result = 1;
            goto cleanup;
        }
    }

    for (i = 0; i < sizeof(TEST_VECTORS) / sizeof(TEST_VECTORS[0]); ++i) {
        if (memcmp(outputs[0][i], outputs[1][i], sizeof(outputs[0][i])) != 0) {
            fprintf(stderr, "worker-local states disagree for KAT %zu\n", i);
            result = 1;
            goto cleanup;
        }
    }

    puts("Current-consensus Yespower ARM64 KATs passed.");

cleanup:
    for (i = 0; i < sizeof(workers) / sizeof(workers[0]); ++i) {
        if (workers[i].initialized &&
            yespower_free_local(&workers[i].local) != 0) {
            fprintf(stderr, "worker %zu: yespower state cleanup failed\n", i);
            result = 1;
        }
    }
    return result;
}
