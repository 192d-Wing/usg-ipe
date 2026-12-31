#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern uint64_t probe_ml_kem_ntt(void *leaf, const uint16_t *input, uint16_t *output,
                                const uint16_t *twiddles, uint32_t inverse);

static uint16_t twiddles[128];

static void reference(uint16_t *f, int inverse) {
    unsigned k = inverse ? 127 : 1;
    for (unsigned level = 0; level < 7; level++) {
        unsigned len = inverse ? 2u << level : 128u >> level;
        for (unsigned start = 0; start < 256; start += 2 * len) {
            unsigned zeta = twiddles[k];
            k = inverse ? k - 1 : k + 1;
            for (unsigned j = start; j < start + len; j++) {
                unsigned a = f[j];
                unsigned b = f[j + len];
                if (inverse) {
                    f[j] = (a + b) % 3329;
                    f[j + len] = (b + 3329 - a) * zeta % 3329;
                } else {
                    unsigned t = b * zeta % 3329;
                    f[j] = (a + t) % 3329;
                    f[j + len] = (a + 3329 - t) % 3329;
                }
            }
        }
    }
    if (inverse) {
        for (unsigned i = 0; i < 256; i++)
            f[i] = f[i] * 3303u % 3329;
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
    unsigned power = 1;
    for (unsigned i = 0; i < 128; i++) {
        unsigned reverse = 0;
        for (unsigned bit = 0; bit < 7; bit++)
            reverse = (reverse << 1) | ((i >> bit) & 1u);
        twiddles[reverse] = power;
        power = power * 17 % 3329;
    }
    uint32_t random = 1;
    for (unsigned run = 0; run < 66; run++) {
        uint16_t input[256];
        uint16_t saved[256];
        uint16_t reference_output[256];
        uint16_t guarded[258];
        for (unsigned i = 0; i < 256; i++) {
            random = 1664525u * random + 1013904223u;
            input[i] = run < 2 ? (run ? 3328 : 0) : random % 3329;
        }
        memcpy(saved, input, sizeof input);
        for (unsigned inverse = 0; inverse <= 1; inverse++) {
            guarded[0] = 0x1234;
            guarded[257] = 0x5678;
            memcpy(reference_output, input, sizeof input);
            reference(reference_output, inverse);
            uint64_t residue = probe_ml_kem_ntt(leaf, input, guarded + 1, twiddles, inverse);
            if (residue || guarded[0] != 0x1234 || guarded[257] != 0x5678
                || memcmp(saved, input, sizeof input)
                || memcmp(reference_output, guarded + 1, sizeof input)) {
                fprintf(stderr, "ML-KEM NTT probe failed run %u, inverse %u, erasure %s\n",
                        run, inverse, residue ? "failed" : "passed");
                return EXIT_FAILURE;
            }
        }
    }
    puts("Packaged ML-KEM private NTT passed forward/inverse oracle and scratch erasure");
    return EXIT_SUCCESS;
}
