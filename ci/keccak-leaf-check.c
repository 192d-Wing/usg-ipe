#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __aarch64__
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Keccak probe check failed at line %d: %s\n", __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

// The function address is from the packaged ELF's symbol table. The probe
// samples the just-returned register and stack state before any other call.
extern uint64_t probe_keccak(void *leaf, uint64_t *state, const uint64_t *rc,
                             size_t rounds, const uint16_t *cycle, unsigned mode);

static const uint64_t rc[24] = {
    0x1, 0x8082, 0x800000000000808a, 0x8000000080008000, 0x808b, 0x80000001,
    0x8000000080008081, 0x8000000000008009, 0x8a, 0x88, 0x80008009, 0x8000000a,
    0x8000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008,
};

static const uint64_t zero_state_result[25] = {
    0xf1258f7940e1dde7, 0x84d5ccf933c0478a, 0xd598261ea65aa9ee,
    0xbd1547306f80494d, 0x8b284e056253d057, 0xff97a42d7f8e6fd4,
    0x90fee5a0a44647c4, 0x8c5bda0cd6192e76, 0xad30a6f71b19059c,
    0x30935ab7d08ffc64, 0xeb5aa93f2317d635, 0xa9a6e6260d712103,
    0x81a57c16dbcf555f, 0x43b831cd0347c826, 0x01f22f1a11a5569f,
    0x05e5635a21d9ae61, 0x64befef28cc970f2, 0x613670957bc46611,
    0xb87c5a554fd00ecb, 0x8c3ee88a1ccf32c8, 0x940c7922ae3a2614,
    0x1841f924a2c509e4, 0x16f53526e70465c2, 0x75f644e97f30a13b,
    0xeaf1ff7b5ceca249,
};

extern uint64_t probe_g_absorb(void *leaf, uint64_t *state, const uint8_t *first,
                               const uint8_t *tail, size_t len);
extern uint64_t probe_g_split(void *leaf, const uint64_t *state, uint8_t *a, uint8_t *b);

static const uint8_t g_expected[2][64] = {
    {
        0x5e, 0x43, 0x48, 0x1c, 0x3e, 0xeb, 0x39, 0x7e,
        0xb1, 0x92, 0x50, 0x52, 0x29, 0xb6, 0x7a, 0x20,
        0x1e, 0xa8, 0x93, 0xc3, 0xe2, 0xcb, 0x32, 0xda,
        0x8b, 0xc3, 0x42, 0xfa, 0x4d, 0xea, 0x05, 0x78,
        0x3b, 0xe6, 0x52, 0xe1, 0xc6, 0x2c, 0x09, 0xcc,
        0xd0, 0x84, 0x94, 0xaa, 0x24, 0xd1, 0x18, 0xe2,
        0x21, 0xce, 0x1d, 0xcd, 0xea, 0xaa, 0x72, 0x8c,
        0x10, 0x13, 0xd9, 0xee, 0x1a, 0xb3, 0x7d, 0x5b,
    },
    {
        0xcb, 0x29, 0x60, 0x1e, 0xfb, 0xee, 0x71, 0xf4,
        0xdf, 0xbb, 0x7f, 0x1c, 0x2b, 0xda, 0xea, 0xfd,
        0xb2, 0x12, 0xdf, 0x6a, 0xe3, 0x5f, 0x8b, 0xb1,
        0xee, 0x6c, 0x0a, 0x24, 0x5b, 0x99, 0xf3, 0xf3,
        0x5a, 0x82, 0x95, 0x75, 0x67, 0xa3, 0x0c, 0xfb,
        0x01, 0xae, 0x28, 0xb9, 0x4c, 0x72, 0x23, 0xa6,
        0x2c, 0x5c, 0x78, 0x6e, 0x86, 0x24, 0xb8, 0xfa,
        0xdd, 0xcb, 0x91, 0x3e, 0x3a, 0xb2, 0xce, 0x71,
    },
};

static void check_g(void *permutation, unsigned mode, const uint16_t *cycle,
                    void *absorb, void *split) {
    uint8_t first[32], tail[32];
    for (unsigned i = 0; i < 32; ++i) {
        first[i] = (uint8_t)i;
        tail[i] = (uint8_t)(i + 32);
    }

    for (unsigned test = 0; test < 2; ++test) {
        uint64_t guarded[27] = {0};
        uint8_t block[200] = {0};
        const size_t len = test == 0 ? 1 : 32;
        tail[0] = test == 0 ? 3 : 32;
        guarded[0] = 0x1234;
        guarded[26] = 0x5678;
        memcpy(block, first, 32);
        memcpy(block + 32, tail, len);
        block[32 + len] = 6;
        block[71] |= 0x80;
        CHECK(probe_g_absorb(absorb, guarded + 1, first, tail, len) == 0);
        CHECK(guarded[0] == 0x1234 && guarded[26] == 0x5678);
        CHECK(memcmp(guarded + 1, block, sizeof block) == 0);
        CHECK(probe_keccak(permutation, guarded + 1, rc, 24, cycle, mode) == 0);
        uint8_t a[34] = {0xa1}, b[34] = {0xb1};
        a[33] = 0xa2;
        b[33] = 0xb2;
        CHECK(probe_g_split(split, guarded + 1, a + 1, b + 1) == 0);
        CHECK(a[0] == 0xa1 && a[33] == 0xa2 && b[0] == 0xb1 && b[33] == 0xb2);
        CHECK(memcmp(a + 1, g_expected[test], 32) == 0);
        CHECK(memcmp(b + 1, g_expected[test] + 32, 32) == 0);
    }
    printf("Packaged ML-KEM G mode %u passed both SHA3-512 shapes and register erasure\n", mode);
}

static void check_mode(void *leaf, unsigned mode, void *absorb, void *split) {
    uint16_t cycle[24];
    unsigned x = 1, y = 0;
    for (unsigned t = 0; t < 24; ++t) {
        unsigned old_x = x;
        x = y;
        y = (2 * old_x + 3 * y) % 5;
        cycle[t] = (uint16_t)(8 * (5 * y + x) | (((t + 1) * (t + 2) / 2 % 64) << 8));
    }

    if (absorb && split)
        check_g(leaf, mode, cycle, absorb, split);

    uint64_t state[25] = {0};
    CHECK(probe_keccak(leaf, state, rc + 24, 0, cycle, mode) == 0);
    for (size_t i = 0; i < 25; ++i)
        CHECK(state[i] == 0);
    CHECK(probe_keccak(leaf, state, rc, 24, cycle, mode) == 0);
    CHECK(memcmp(state, zero_state_result, sizeof state) == 0);

    for (size_t rounds = 1; rounds <= 24; ++rounds) {
        uint64_t expected[25];
        for (size_t i = 0; i < 25; ++i)
            state[i] = expected[i] = 0x9e3779b97f4a7c15 * (i + rounds);
        CHECK(probe_keccak(leaf, expected, rc + 24 - rounds, rounds, cycle, 0) == 0);
        CHECK(probe_keccak(leaf, state, rc + 24 - rounds, rounds, cycle, mode) == 0);
        CHECK(memcmp(state, expected, sizeof state) == 0);
    }
    printf("Packaged Keccak mode %u passed permutation and stack/register erasure checks\n", mode);
}

int main(int argc, char **argv) {
    CHECK(argc >= 3);
    const int require_accelerated = argc > 3 && strcmp(argv[3], "--require-accelerated") == 0;
    const int first_offset = 3 + require_accelerated;
    CHECK(argc == first_offset || argc == first_offset + 2);
    uintptr_t offset;
    CHECK(sscanf(argv[2], "%lx", &offset) == 1);
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        return 1;
    }
    struct link_map *map;
    CHECK(dlinfo(handle, RTLD_DI_LINKMAP, &map) == 0);
    void *leaf = (void *)((uintptr_t)map->l_addr + offset);
    void *absorb = NULL, *split = NULL;
    if (argc == first_offset + 2) {
        uintptr_t absorb_offset, split_offset;
        CHECK(sscanf(argv[first_offset], "%lx", &absorb_offset) == 1 && absorb_offset);
        CHECK(sscanf(argv[first_offset + 1], "%lx", &split_offset) == 1 && split_offset);
        absorb = (void *)((uintptr_t)map->l_addr + absorb_offset);
        split = (void *)((uintptr_t)map->l_addr + split_offset);
    }
    check_mode(leaf, 0, absorb, split);
#ifdef __x86_64__
    const int bmi1 = __builtin_cpu_supports("bmi");
    const int avx512 = __builtin_cpu_supports("avx2") &&
                       __builtin_cpu_supports("avx512f") &&
                       __builtin_cpu_supports("avx512vl");
    CHECK(!require_accelerated || avx512);
    if (bmi1)
        check_mode(leaf, 1, absorb, split);
    if (avx512)
        check_mode(leaf, 2, absorb, split);
#elif defined(__aarch64__)
    const int sha3 = (getauxval(AT_HWCAP) & HWCAP_SHA3) != 0;
    CHECK(!require_accelerated || sha3);
    if (sha3)
        check_mode(leaf, 1, absorb, split);
#endif
    return dlclose(handle) != 0;
}
