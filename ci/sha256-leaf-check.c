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

#define CHECK(condition) do {     if (!(condition)) {         fprintf(stderr, "SHA-256 probe check failed at line %d: %s\n", __LINE__, #condition);         exit(EXIT_FAILURE);     } } while (0)

typedef uint64_t probe(void *leaf, uint32_t *state, const uint8_t *block,
                       const uint32_t *constants, unsigned mode);
extern probe probe_sha256_portable;
extern probe probe_sha256_hardware;

static const uint32_t initial[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

// NIST SHA-256 examples, represented as host-endian feed-forward words.
static const uint32_t abc[8] = {
    0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223,
    0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad,
};
static const uint32_t long_message[8] = {
    0x248d6a61, 0xd20638b8, 0xe5c02693, 0x0c3e6039,
    0xa33ce459, 0x64ff2167, 0xf6ecedd4, 0x19db06c1,
};

struct implementation {
    void *leaf;
    const uint32_t *constants;
    probe *check;
    unsigned mode;
};

static void check_blocks(struct implementation implementation, const uint8_t *blocks,
                         size_t count, const uint32_t *iv, uint32_t *result) {
    // State has only word alignment, with canaries around its eight words.
    _Alignas(16) uint32_t guarded[10];
    guarded[0] = 0xaaaaaaaa;
    guarded[9] = 0xbbbbbbbb;
    memcpy(&guarded[1], iv, sizeof initial);
    for (size_t i = 0; i < count; ++i) {
        uint8_t before[64];
        memcpy(before, blocks + 64 * i, sizeof before);
        CHECK(implementation.check(implementation.leaf, &guarded[1], blocks + 64 * i,
                                   implementation.constants, implementation.mode) == 0);
        CHECK(memcmp(before, blocks + 64 * i, sizeof before) == 0);
        CHECK(guarded[0] == 0xaaaaaaaa && guarded[9] == 0xbbbbbbbb);
    }
    memcpy(result, &guarded[1], sizeof initial);
}

static void check_known_answers(struct implementation implementation) {
    _Alignas(16) uint8_t unaligned[1 + 128] = {0};
    uint8_t *blocks = unaligned + 1;
    uint32_t result[8];
    memcpy(blocks, "abc", 3);
    blocks[3] = 0x80;
    blocks[63] = 24;
    check_blocks(implementation, blocks, 0, initial, result);
    CHECK(memcmp(result, initial, sizeof result) == 0);
    check_blocks(implementation, blocks, 1, initial, result);
    CHECK(memcmp(result, abc, sizeof result) == 0);

    memset(blocks, 0, 128);
    memcpy(blocks, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56);
    blocks[56] = 0x80;
    blocks[126] = 1;
    blocks[127] = 0xc0;
    check_blocks(implementation, blocks, 2, initial, result);
    CHECK(memcmp(result, long_message, sizeof result) == 0);
}

static void check_hardware(struct implementation hardware, struct implementation portable,
                           const char *description) {
    check_known_answers(hardware);
    _Alignas(16) uint8_t unaligned[1 + 64 * 3];
    uint8_t *blocks = unaligned + 1;
    for (size_t i = 0; i < 64 * 3; ++i)
        blocks[i] = (uint8_t)(i * 147 + 39);
    const uint32_t arbitrary[8] = {
        0xfffffffe, 0x80818283, 0x11223344, 0x55aa55aa,
        0x00112233, 0xaabbccdd, 0x00000000, 0xffffffff,
    };
    uint32_t reference[8], result[8];
    check_blocks(portable, blocks, 3, arbitrary, reference);
    check_blocks(hardware, blocks, 3, arbitrary, result);
    CHECK(memcmp(result, reference, sizeof result) == 0);
    printf("Packaged SHA-256 %s passed known answers, arbitrary state and register erasure\n",
           description);
}

static uintptr_t parse_offset(const char *text) {
    uintptr_t offset;
    CHECK(sscanf(text, "%lx", &offset) == 1 && offset != 0);
    return offset;
}

int main(int argc, char **argv) {
    CHECK(argc == 5 || (argc == 6 && strcmp(argv[5], "--require-accelerated") == 0));
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        return EXIT_FAILURE;
    }
    struct link_map *map;
    CHECK(dlinfo(handle, RTLD_DI_LINKMAP, &map) == 0);
    uintptr_t base = (uintptr_t)map->l_addr;
    const uint32_t *constants = (const uint32_t *)(base + parse_offset(argv[4]));
    struct implementation portable = {
        (void *)(base + parse_offset(argv[2])), constants, probe_sha256_portable, 0,
    };
    struct implementation hardware = {
        (void *)(base + parse_offset(argv[3])), constants, probe_sha256_hardware, 0,
    };
    check_known_answers(portable);
    puts("Packaged SHA-256 portable passed known answers and stack/register erasure");

#ifdef __x86_64__
    const int sha = __builtin_cpu_supports("sha") && __builtin_cpu_supports("sse4.1");
    const int avx = __builtin_cpu_supports("avx");
    const int avx512 = __builtin_cpu_supports("avx512f");
    CHECK(argc != 6 || (sha && avx512));
    if (sha) {
        check_hardware(hardware, portable, "SHA-NI SSE cleanup");
        if (avx) {
            hardware.mode = 1;
            check_hardware(hardware, portable, "SHA-NI AVX cleanup");
        }
        if (avx512) {
            hardware.mode = 2;
            check_hardware(hardware, portable, "SHA-NI full ZMM cleanup");
        }
    }
#elif defined(__aarch64__)
    const int sha2 = (getauxval(AT_HWCAP) & HWCAP_SHA2) != 0;
    CHECK(argc != 6 || sha2);
    if (sha2)
        check_hardware(hardware, portable, "ARM SHA2 cleanup");
#endif
    return dlclose(handle) != 0;
}
