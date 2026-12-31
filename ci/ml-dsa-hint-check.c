#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(condition) do {     if (!(condition)) {         fprintf(stderr, "ML-DSA hint probe check failed at line %d: %s\n", __LINE__, #condition);         exit(EXIT_FAILURE);     } } while (0)

extern uint64_t probe_ml_dsa_hint(void *leaf, const uint32_t *r, const uint32_t *ct0,
                                 uint8_t *hint, size_t *weight, uint8_t *bound);

extern uint64_t probe_ml_dsa_hint_finish(void *leaf, size_t *weight, uint8_t *bound,
                                        size_t omega, size_t expected);

enum { Q = 8380417, GAMMA2 = 261888, TWO_GAMMA2 = 2 * GAMMA2 };

// Direct reference for FIPS 204 Algorithms 36, 37 and 39 on canonical inputs.
static uint32_t high_bits(uint32_t coefficient) {
    int32_t low = (int32_t)(coefficient % TWO_GAMMA2);
    if (low > GAMMA2)
        low -= TWO_GAMMA2;
    int32_t difference = (int32_t)coefficient - low;
    return difference == Q - 1 ? 0 : (uint32_t)difference / TWO_GAMMA2;
}

static void check(void *leaf, uint32_t r, uint32_t ct0, size_t initial, uint8_t bound) {
    uint8_t flags[] = {0x5a, 0, 0xa5, bound, 0xc3};
    size_t counts[] = {0xabcdef, initial, 0x123456};
    uint32_t inputs[] = {r, ct0};
    const uint8_t expected = high_bits((r + ct0) % Q) != high_bits(r);
    const uint32_t norm = ct0 < Q - ct0 ? ct0 : Q - ct0;

    CHECK(probe_ml_dsa_hint(leaf, &inputs[0], &inputs[1], &flags[1], &counts[1], &flags[3]) == 0);
    CHECK(flags[1] == expected && flags[3] == (bound && norm < GAMMA2));
    CHECK(counts[1] == initial + expected);
    CHECK(flags[0] == 0x5a && flags[2] == 0xa5 && flags[4] == 0xc3);
    CHECK(counts[0] == 0xabcdef && counts[2] == 0x123456);
    CHECK(inputs[0] == r && inputs[1] == ct0);
}

static void check_finish(void *leaf) {
    const size_t weights[] = {0, 54, 55, 56, 74, 75, 76, SIZE_MAX};
    const size_t limits[] = {55, 75};
    for (size_t i = 0; i < sizeof weights / sizeof *weights; ++i) {
        for (size_t j = 0; j < sizeof limits / sizeof *limits; ++j) {
            for (uint8_t bound = 0; bound <= 1; ++bound) {
                size_t counts[] = {0xabcdef, weights[i], 0x123456};
                uint8_t flags[] = {0x5a, bound, 0xa5};
                size_t expected = bound && weights[i] <= limits[j];
                CHECK(probe_ml_dsa_hint_finish(leaf, &counts[1], &flags[1], limits[j], expected) == 0);
                CHECK(counts[1] == 0 && flags[1] == 0);
                CHECK(counts[0] == 0xabcdef && counts[2] == 0x123456);
                CHECK(flags[0] == 0x5a && flags[2] == 0xa5);
            }
        }
    }
}

static uintptr_t parse_offset(const char *text) {
    uintptr_t offset;
    CHECK(sscanf(text, "%lx", &offset) == 1 && offset != 0);
    return offset;
}

int main(int argc, char **argv) {
    CHECK(argc == 4);
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        return EXIT_FAILURE;
    }
    struct link_map *map;
    CHECK(dlinfo(handle, RTLD_DI_LINKMAP, &map) == 0);
    const uintptr_t base = (uintptr_t)map->l_addr;
    void *leaf = (void *)(base + parse_offset(argv[2]));
    void *finish = (void *)(base + parse_offset(argv[3]));

    // Sweep every canonical input in each position. The second expression
    // also permutes the entire field so the sum crosses the reduction boundary.
    for (uint32_t x = 0; x < Q; ++x) {
        check(leaf, x, GAMMA2, 0, 1);
        check(leaf, (x * 257U) % Q, x, SIZE_MAX, (uint8_t)(x & 1U));
    }
    check(leaf, GAMMA2, Q - 1, SIZE_MAX, 0);
    check(leaf, Q - 1, GAMMA2 - 1, SIZE_MAX, 1);
    check_finish(finish);
    puts("Packaged ML-DSA hint passed canonical-field sweeps and register/flag erasure");
    puts("Packaged ML-DSA hint finalizer passed decision and original-owner erasure checks");
    return dlclose(handle) != 0;
}
