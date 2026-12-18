#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "yespower.h"

static void write_le32(uint8_t *destination, uint32_t value)
{
    destination[0] = (uint8_t)value;
    destination[1] = (uint8_t)(value >> 8);
    destination[2] = (uint8_t)(value >> 16);
    destination[3] = (uint8_t)(value >> 24);
}

int main(void)
{
    uint8_t input[80] = {0};
    yespower_params_t params = {YESPOWER_1_0, 1024, 32, NULL, 0};
    yespower_binary_t output;
    static const char expected[] =
        "41165b96c84d97915c181de55af22ed84f6dfd042c6fc9ae6bb1b6a2bbd347b2";
    char actual[sizeof(expected)];
    static const char digits[] = "0123456789abcdef";
    size_t i;

    write_le32(input, 1);
    memset(input + 36, 0x11, 32);
    write_le32(input + 68, 1700000000U);
    write_le32(input + 72, 0x1d00ffffU);
    write_le32(input + 76, 0);

    if (yespower_tls(input, sizeof(input), &params, &output) != 0) {
        fputs("yespower_tls failed\n", stderr);
        return 2;
    }

    for (i = 0; i < sizeof(output.uc); ++i) {
        actual[i * 2] = digits[output.uc[i] >> 4];
        actual[i * 2 + 1] = digits[output.uc[i] & 0x0f];
    }
    actual[sizeof(actual) - 1] = '\0';
    puts(actual);

    if (strcmp(actual, expected) != 0) {
        fprintf(stderr, "known-answer mismatch; expected %s\n", expected);
        return 1;
    }
    return 0;
}
