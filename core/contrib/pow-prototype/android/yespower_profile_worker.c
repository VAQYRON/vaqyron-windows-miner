#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "yespower.h"

extern int vaqyron_prototype_yespower_tls_reference(
    const uint8_t *src, size_t srclen,
    const yespower_params_t *params, yespower_binary_t *dst);

typedef struct {
    uint32_t N;
    uint32_t r;
} profile_t;

static void write_le32(uint8_t *destination, uint32_t value)
{
    destination[0] = (uint8_t)value;
    destination[1] = (uint8_t)(value >> 8);
    destination[2] = (uint8_t)(value >> 16);
    destination[3] = (uint8_t)(value >> 24);
}

static int parse_profile(const char *name, profile_t *profile)
{
    if (strcmp(name, "L") == 0) {
        profile->N = 1024;
        profile->r = 8;
        return 1;
    }
    if (strcmp(name, "B") == 0) {
        profile->N = 2048;
        profile->r = 16;
        return 1;
    }
    if (strcmp(name, "H") == 0) {
        profile->N = 4096;
        profile->r = 32;
        return 1;
    }
    return 0;
}

static int parse_request(char *line, char **implementation,
                         char **sample_type, char **sample_index)
{
    char *first;
    char *second;
    char *end;
    unsigned long index;

    if (strncmp(line, "HASH\t", 5) != 0) return 0;
    *implementation = line + 5;
    first = strchr(*implementation, '\t');
    if (first == NULL) return 0;
    *first++ = '\0';
    *sample_type = first;
    second = strchr(*sample_type, '\t');
    if (second == NULL) return 0;
    *second++ = '\0';
    *sample_index = second;

    if (strcmp(*implementation, "optimized") != 0 &&
        strcmp(*implementation, "reference") != 0) return 0;
    if (strcmp(*sample_type, "cold") != 0 &&
        strcmp(*sample_type, "warm") != 0 &&
        strcmp(*sample_type, "parity") != 0) return 0;
    if ((*sample_type)[0] == '\0' || (*sample_index)[0] == '\0') return 0;
    if (strchr(*sample_index, '\t') != NULL) return 0;
    errno = 0;
    index = strtoul(*sample_index, &end, 10);
    if (errno != 0 || *end != '\0' || index == 0) return 0;
    if (strcmp(*sample_type, "parity") == 0 &&
        strcmp(*implementation, "reference") != 0) return 0;
    if (strcmp(*sample_type, "parity") != 0 &&
        strcmp(*implementation, "optimized") != 0) return 0;
    return 1;
}

static int64_t elapsed_ns(const struct timespec *start,
                          const struct timespec *finish)
{
    return (int64_t)(finish->tv_sec - start->tv_sec) * INT64_C(1000000000) +
           (int64_t)finish->tv_nsec - (int64_t)start->tv_nsec;
}

static void print_result(const char *profile, const char *implementation,
                         const char *sample_type, const char *sample_index,
                         int success, int64_t latency_ns,
                         const yespower_binary_t *digest)
{
    size_t i;
    static const char digits[] = "0123456789abcdef";
    char hex[65] = {0};

    if (success) {
        for (i = 0; i < sizeof(digest->uc); ++i) {
            hex[i * 2] = digits[digest->uc[i] >> 4];
            hex[i * 2 + 1] = digits[digest->uc[i] & 0x0f];
        }
    }

    printf("{\"profile\":\"%s\",\"implementation\":\"%s\","
           "\"sample_type\":\"%s\",\"sample_index\":%s,"
           "\"hash_latency_ns\":",
           profile, implementation, sample_type, sample_index);
    if (success) printf("%" PRId64, latency_ns);
    else printf("null");
    printf(",\"digest\":\"%s\",\"success\":%s,\"error\":\"%s\"}\n",
           hex, success ? "true" : "false",
           success ? "" : "yespower_or_clock_failed");
    fflush(stdout);
}

int main(int argc, char **argv)
{
    uint8_t input[80] = {0};
    profile_t profile;
    yespower_params_t params;
    char *line = NULL;
    size_t line_capacity = 0;
    ssize_t line_length;

    if (argc != 2 || !parse_profile(argv[1], &profile)) {
        fputs("usage: yespower-arm64-profile-worker <L|B|H>\n", stderr);
        return 2;
    }

    write_le32(input, 1);
    memset(input + 36, 0x11, 32);
    write_le32(input + 68, 1700000000U);
    write_le32(input + 72, 0x1d00ffffU);
    write_le32(input + 76, 0);
    params.version = YESPOWER_1_0;
    params.N = profile.N;
    params.r = profile.r;
    params.pers = NULL;
    params.perslen = 0;

    printf("{\"ready\":true,\"profile\":\"%s\",\"N\":%" PRIu32
           ",\"r\":%" PRIu32 "}\n", argv[1], profile.N, profile.r);
    fflush(stdout);

    while ((line_length = getline(&line, &line_capacity, stdin)) >= 0) {
        char *implementation;
        char *sample_type;
        char *sample_index;
        yespower_binary_t digest;
        struct timespec start;
        struct timespec finish;
        int result;
        int64_t latency;

        if (line_length > 0 && line[line_length - 1] == '\n') {
            line[--line_length] = '\0';
        }
        if (strcmp(line, "QUIT") == 0) {
            free(line);
            return 0;
        }
        if (!parse_request(line, &implementation, &sample_type, &sample_index)) {
            free(line);
            return 2;
        }

        alarm(10);
        if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
            alarm(0);
            print_result(argv[1], implementation, sample_type, sample_index,
                         0, 0, &digest);
            free(line);
            return 1;
        }
        result = strcmp(implementation, "optimized") == 0
            ? yespower_tls(input, sizeof(input), &params, &digest)
            : vaqyron_prototype_yespower_tls_reference(
                  input, sizeof(input), &params, &digest);
        alarm(0);
        if (clock_gettime(CLOCK_MONOTONIC, &finish) != 0) {
            print_result(argv[1], implementation, sample_type, sample_index,
                         0, 0, &digest);
            free(line);
            return 1;
        }

        latency = elapsed_ns(&start, &finish);
        print_result(argv[1], implementation, sample_type, sample_index,
                     result == 0 && latency >= 0, latency, &digest);
        if (result != 0 || latency < 0) {
            free(line);
            return 1;
        }
    }

    free(line);
    return 0;
}
