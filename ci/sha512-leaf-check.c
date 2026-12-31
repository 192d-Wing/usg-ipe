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

#define CHECK(condition) do {     if (!(condition)) {         fprintf(stderr, "SHA-512 probe check failed at line %d: %s\n", __LINE__, #condition);         exit(EXIT_FAILURE);     } } while (0)

typedef uint64_t probe(void *leaf, uint64_t *state, const uint8_t *block,
                       const uint64_t *constants, unsigned mode);
extern probe probe_sha512_portable;
extern probe probe_sha512_hardware;

// NIST SHA-512 examples, represented as host-endian feed-forward words.
static const uint64_t initial[8] = {
    UINT64_C(0x6a09e667f3bcc908), UINT64_C(0xbb67ae8584caa73b),
    UINT64_C(0x3c6ef372fe94f82b), UINT64_C(0xa54ff53a5f1d36f1),
    UINT64_C(0x510e527fade682d1), UINT64_C(0x9b05688c2b3e6c1f),
    UINT64_C(0x1f83d9abfb41bd6b), UINT64_C(0x5be0cd19137e2179),
};

static const uint64_t abc[8] = {
    UINT64_C(0xddaf35a193617aba), UINT64_C(0xcc417349ae204131),
    UINT64_C(0x12e6fa4e89a97ea2), UINT64_C(0x0a9eeee64b55d39a),
    UINT64_C(0x2192992a274fc1a8), UINT64_C(0x36ba3c23a3feebbd),
    UINT64_C(0x454d4423643ce80e), UINT64_C(0x2a9ac94fa54ca49f),
};

static const uint64_t long_message[8] = {
    UINT64_C(0x8e959b75dae313da), UINT64_C(0x8cf4f72814fc143f),
    UINT64_C(0x8f7779c6eb9f7fa1), UINT64_C(0x7299aeadb6889018),
    UINT64_C(0x501d289e4900f7e4), UINT64_C(0x331b99dec4b5433a),
    UINT64_C(0xc7d329eeb6dd2654), UINT64_C(0x5e96e55b874be909),
};

// FIPS 180-4 SHA-512 round constants supplied to the raw leaf.
static const uint64_t constants[80] = {
    UINT64_C(0x428a2f98d728ae22), UINT64_C(0x7137449123ef65cd), UINT64_C(0xb5c0fbcfec4d3b2f),
    UINT64_C(0xe9b5dba58189dbbc), UINT64_C(0x3956c25bf348b538), UINT64_C(0x59f111f1b605d019),
    UINT64_C(0x923f82a4af194f9b), UINT64_C(0xab1c5ed5da6d8118), UINT64_C(0xd807aa98a3030242),
    UINT64_C(0x12835b0145706fbe), UINT64_C(0x243185be4ee4b28c), UINT64_C(0x550c7dc3d5ffb4e2),
    UINT64_C(0x72be5d74f27b896f), UINT64_C(0x80deb1fe3b1696b1), UINT64_C(0x9bdc06a725c71235),
    UINT64_C(0xc19bf174cf692694), UINT64_C(0xe49b69c19ef14ad2), UINT64_C(0xefbe4786384f25e3),
    UINT64_C(0x0fc19dc68b8cd5b5), UINT64_C(0x240ca1cc77ac9c65), UINT64_C(0x2de92c6f592b0275),
    UINT64_C(0x4a7484aa6ea6e483), UINT64_C(0x5cb0a9dcbd41fbd4), UINT64_C(0x76f988da831153b5),
    UINT64_C(0x983e5152ee66dfab), UINT64_C(0xa831c66d2db43210), UINT64_C(0xb00327c898fb213f),
    UINT64_C(0xbf597fc7beef0ee4), UINT64_C(0xc6e00bf33da88fc2), UINT64_C(0xd5a79147930aa725),
    UINT64_C(0x06ca6351e003826f), UINT64_C(0x142929670a0e6e70), UINT64_C(0x27b70a8546d22ffc),
    UINT64_C(0x2e1b21385c26c926), UINT64_C(0x4d2c6dfc5ac42aed), UINT64_C(0x53380d139d95b3df),
    UINT64_C(0x650a73548baf63de), UINT64_C(0x766a0abb3c77b2a8), UINT64_C(0x81c2c92e47edaee6),
    UINT64_C(0x92722c851482353b), UINT64_C(0xa2bfe8a14cf10364), UINT64_C(0xa81a664bbc423001),
    UINT64_C(0xc24b8b70d0f89791), UINT64_C(0xc76c51a30654be30), UINT64_C(0xd192e819d6ef5218),
    UINT64_C(0xd69906245565a910), UINT64_C(0xf40e35855771202a), UINT64_C(0x106aa07032bbd1b8),
    UINT64_C(0x19a4c116b8d2d0c8), UINT64_C(0x1e376c085141ab53), UINT64_C(0x2748774cdf8eeb99),
    UINT64_C(0x34b0bcb5e19b48a8), UINT64_C(0x391c0cb3c5c95a63), UINT64_C(0x4ed8aa4ae3418acb),
    UINT64_C(0x5b9cca4f7763e373), UINT64_C(0x682e6ff3d6b2b8a3), UINT64_C(0x748f82ee5defb2fc),
    UINT64_C(0x78a5636f43172f60), UINT64_C(0x84c87814a1f0ab72), UINT64_C(0x8cc702081a6439ec),
    UINT64_C(0x90befffa23631e28), UINT64_C(0xa4506cebde82bde9), UINT64_C(0xbef9a3f7b2c67915),
    UINT64_C(0xc67178f2e372532b), UINT64_C(0xca273eceea26619c), UINT64_C(0xd186b8c721c0c207),
    UINT64_C(0xeada7dd6cde0eb1e), UINT64_C(0xf57d4f7fee6ed178), UINT64_C(0x06f067aa72176fba),
    UINT64_C(0x0a637dc5a2c898a6), UINT64_C(0x113f9804bef90dae), UINT64_C(0x1b710b35131c471b),
    UINT64_C(0x28db77f523047d84), UINT64_C(0x32caab7b40c72493), UINT64_C(0x3c9ebe0a15c9bebc),
    UINT64_C(0x431d67c49c100d4c), UINT64_C(0x4cc5d4becb3e42b6), UINT64_C(0x597f299cfc657e2a),
    UINT64_C(0x5fcb6fab3ad6faec), UINT64_C(0x6c44198c4a475817),
};

struct implementation {
    void *leaf;
    const uint64_t *constants;
    probe *check;
    unsigned mode;
};

static void check_blocks(struct implementation implementation, const uint8_t *blocks,
                         size_t count, const uint64_t *iv, uint64_t *result) {
    // State has only word alignment, with canaries around its eight words.
    _Alignas(16) uint64_t guarded[10];
    guarded[0] = 0xaaaaaaaa;
    guarded[9] = 0xbbbbbbbb;
    memcpy(&guarded[1], iv, sizeof initial);
    for (size_t i = 0; i < count; ++i) {
        uint8_t before[128];
        memcpy(before, blocks + 128 * i, sizeof before);
        CHECK(implementation.check(implementation.leaf, &guarded[1], blocks + 128 * i,
                                   implementation.constants, implementation.mode) == 0);
        CHECK(memcmp(before, blocks + 128 * i, sizeof before) == 0);
        CHECK(guarded[0] == 0xaaaaaaaa && guarded[9] == 0xbbbbbbbb);
    }
    memcpy(result, &guarded[1], sizeof initial);
}

static void check_known_answers(struct implementation implementation) {
    _Alignas(16) uint8_t unaligned[1 + 256] = {0};
    uint8_t *blocks = unaligned + 1;
    uint64_t result[8];
    memcpy(blocks, "abc", 3);
    blocks[3] = 0x80;
    blocks[127] = 24;
    check_blocks(implementation, blocks, 0, initial, result);
    CHECK(memcmp(result, initial, sizeof result) == 0);
    check_blocks(implementation, blocks, 1, initial, result);
    CHECK(memcmp(result, abc, sizeof result) == 0);

    memset(blocks, 0, 256);
    memcpy(blocks, "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                   "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112);
    blocks[112] = 0x80;
    blocks[254] = 3;
    blocks[255] = 0x80;
    check_blocks(implementation, blocks, 2, initial, result);
    CHECK(memcmp(result, long_message, sizeof result) == 0);
}

static void check_hardware(struct implementation hardware, struct implementation portable,
                           const char *description) {
    check_known_answers(hardware);
    _Alignas(16) uint8_t unaligned[1 + 128 * 3];
    uint8_t *blocks = unaligned + 1;
    for (size_t i = 0; i < 128 * 3; ++i)
        blocks[i] = (uint8_t)(i * 147 + 39);
    const uint64_t arbitrary[8] = {
        0xfffffffe, 0x80818283, 0x11223344, 0x55aa55aa,
        0x00112233, 0xaabbccdd, 0x00000000, 0xffffffff,
    };
    uint64_t reference[8], result[8];
    check_blocks(portable, blocks, 3, arbitrary, reference);
    check_blocks(hardware, blocks, 3, arbitrary, result);
    CHECK(memcmp(result, reference, sizeof result) == 0);
    printf("Packaged SHA-512 %s passed known answers, arbitrary state and register erasure\n",
           description);
}

static uintptr_t parse_offset(const char *text) {
    uintptr_t offset;
    CHECK(sscanf(text, "%lx", &offset) == 1 && offset != 0);
    return offset;
}

int main(int argc, char **argv) {
    CHECK(argc == 4 || (argc == 5 && strcmp(argv[4], "--require-accelerated") == 0));
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        return EXIT_FAILURE;
    }
    struct link_map *map;
    CHECK(dlinfo(handle, RTLD_DI_LINKMAP, &map) == 0);
    uintptr_t base = (uintptr_t)map->l_addr;
    struct implementation portable = {
        (void *)(base + parse_offset(argv[2])), constants, probe_sha512_portable, 0,
    };
    struct implementation hardware = {
        (void *)(base + parse_offset(argv[3])), constants, probe_sha512_hardware, 0,
    };
    check_known_answers(portable);
    puts("Packaged SHA-512 portable passed known answers and stack/register erasure");

#ifdef __x86_64__
    const int avx2 = __builtin_cpu_supports("avx2");
    const int avx512 = __builtin_cpu_supports("avx512f");
    CHECK(argc != 5 || (avx2 && avx512));
    if (avx2) {
        hardware.mode = 1;
        check_hardware(hardware, portable, "AVX2 full YMM cleanup");
    }
    if (avx2 && avx512) {
        hardware.mode = 2;
        check_hardware(hardware, portable, "AVX2 full ZMM cleanup");
    }
#elif defined(__aarch64__)
    const int sha512 = (getauxval(AT_HWCAP) & HWCAP_SHA512) != 0;
    CHECK(argc != 5 || sha512);
    if (sha512)
        check_hardware(hardware, portable, "ARM SHA512 cleanup");
#endif
    return dlclose(handle) != 0;
}
