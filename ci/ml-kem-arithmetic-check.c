#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern uint64_t probe_ml_kem_arithmetic(void *leaf, const uint16_t *a, const uint16_t *b,
                                       uint16_t *out, const uint16_t *gamma);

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

    uint16_t gamma[128];
    uint32_t random = 203;
    for (unsigned i = 0; i < 128; i++) {
        unsigned exponent = 1;
        for (unsigned bit = 0; bit < 7; bit++)
            exponent |= ((i >> bit) & 1u) << (7 - bit);
        unsigned power = 1;
        for (unsigned j = 0; j < exponent; j++)
            power = power * 17 % 3329;
        gamma[i] = power;
    }
    for (unsigned run = 0; run < 66; run++) {
        uint16_t a[256], b[256], expected[256] = {0}, result[258] = {0};
        result[0] = 0x5678;
        result[257] = 0x1234;
        for (unsigned term = 0; term < 4; term++) {
            for (unsigned i = 0; i < 256; i++) {
                random = random * 1664525u + 1013904223u;
                a[i] = run < 2 ? run * 3328 : random % 3329;
                random = random * 1664525u + 1013904223u;
                b[i] = run < 2 ? 3328 : random % 3329;
            }
            for (unsigned i = 0; i < 128; i++) {
                unsigned j = 2 * i;
                unsigned same = a[j] * (unsigned)b[j];
                unsigned wrap = (a[j+1] * (unsigned)b[j+1] % 3329) * gamma[i];
                unsigned cross = a[j] * (unsigned)b[j+1] + a[j+1] * (unsigned)b[j];
                expected[j] = (expected[j] + same + wrap) % 3329;
                expected[j+1] = (expected[j+1] + cross) % 3329;
            }
            uint64_t residue = probe_ml_kem_arithmetic(leaf, a, b, result + 1, gamma);
            if (residue || result[0] != 0x5678 || result[257] != 0x1234
                || memcmp(expected, result + 1, sizeof expected)) {
                fprintf(stderr, "ML-KEM dot product probe failed at run %u, term %u\n", run, term);
                return EXIT_FAILURE;
            }
        }
    }
    puts("Packaged ML-KEM arithmetic passed FIPS 203 base products and register erasure");
    return EXIT_SUCCESS;
}
