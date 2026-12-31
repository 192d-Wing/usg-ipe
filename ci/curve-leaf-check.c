#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct modulus {
    uint64_t p[12];
    uint64_t factor;
};

extern uint64_t probe_curve_arithmetic(void *leaf, uint64_t *out, const uint64_t *a,
                                       const uint64_t *b, const struct modulus *modulus,
                                       uint64_t *scratch, uint32_t operation);

static void check(void *leaf, const struct modulus *modulus, const uint64_t *a,
                  const uint64_t *b, const uint64_t *expected, unsigned operation) {
    uint64_t scratch[14] = {0};
    const uint64_t zero_scratch[14] = {0};
    uint64_t output[14] = {0x1234};
    uint64_t input[12];
    output[13] = 0x5678;
    memcpy(input, a, sizeof input);
    memcpy(output + 1, a, sizeof input);
    // Exercise an aliased first operand, as in the linked ladder.
    uint64_t residual = probe_curve_arithmetic(
        leaf, output + 1, output + 1, b, modulus, scratch, operation);
    if (residual || output[0] != 0x1234 || output[13] != 0x5678
        || memcmp(scratch, zero_scratch, sizeof scratch)
        || memcmp(output + 1, expected, sizeof input)) {
        fputs("Packaged field arithmetic or erasure check failed\n", stderr);
        exit(EXIT_FAILURE);
    }
    memset(output + 1, 0, sizeof input);
    // The first test verified zero scratch on return. Run again with a
    // distinct destination using the initialized, clean scratch contract.
    memset(scratch, 0, sizeof scratch);
    residual = probe_curve_arithmetic(leaf, output + 1, input, b, modulus,
                                      scratch, operation);
    if (residual || output[0] != 0x1234 || output[13] != 0x5678
        || memcmp(scratch, zero_scratch, sizeof scratch)
        || memcmp(input, a, sizeof input)
        || memcmp(output + 1, expected, sizeof input)) {
        fputs("Packaged field out-of-place arithmetic or erasure check failed\n", stderr);
        exit(EXIT_FAILURE);
    }
}

int main(int argc, char **argv) {
    unsigned long offset;
    if (argc != 3 || sscanf(argv[2], "%lx", &offset) != 1 || !offset)
        return EXIT_FAILURE;
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        return EXIT_FAILURE;
    }
    struct link_map *map;
    if (dlinfo(handle, RTLD_DI_LINKMAP, &map) != 0)
        return EXIT_FAILURE;
    void *leaf = (void *)((uintptr_t)map->l_addr + offset);
    const uint64_t zero[12] = {0};
    const uint64_t one[12] = {1};
    const uint64_t one_p384[12] = {1, 0xffffffff, 0xffffffff, 0, 1};
    const uint64_t one_x25519[12] = {0, 0, 0, 0, 38};
    const struct modulus p384 = {{
        0xffffffff, 0, 0, 0xffffffff, 0xfffffffe, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff
    }, 1};
    const struct modulus x25519 = {{
        0xffffffed, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff, 0x7fffffff
    }, 0x286bca1b};
    const struct modulus *fields[] = {&p384, &x25519};
    const uint64_t *montgomery_ones[] = {one_p384, one_x25519};
    for (unsigned i = 0; i < 2; i++) {
        uint64_t minus_one[12];
        memcpy(minus_one, fields[i]->p, sizeof minus_one);
        minus_one[0]--;
        check(leaf, fields[i], minus_one, montgomery_ones[i], minus_one, 0);
        check(leaf, fields[i], minus_one, one, zero, 1);
        check(leaf, fields[i], zero, one, minus_one, 2);
        check(leaf, fields[i], one, one, zero, 2);
    }
    puts("Packaged curve arithmetic passed both fields, aliasing and stack/register erasure");
    return EXIT_SUCCESS;
}
