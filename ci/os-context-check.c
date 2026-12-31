/* Linux reference-only probes. The markers are public test data. */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

/* These checks must run in optimized builds too. Print the check identity
 * only, never the content of captured registers, memory, or dump files. */
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "fixture check failed at line %d: %s\n", __LINE__, #condition); \
        exit(1); \
    } \
} while (0)

#define WORD UINT64_C(0x4f6a8de328b751c9)
#define CORE_LIMIT (16 * 1024 * 1024)
#if defined(__x86_64__)
#define NATIVE_VECTOR __attribute__((target("avx512f")))
#define VECTOR_REGISTER "zmm16"
#define LOAD_VECTOR "vmovdqu64 (%[vector]), %%zmm16\n\t"
#define ZERO_VECTOR "vpxord %%zmm16, %%zmm16, %%zmm16\n\t"
#define VECTOR_NOTE NT_X86_XSTATE
#define VECTOR_SIZE 64
#elif defined(__aarch64__)
#define NATIVE_VECTOR
#define VECTOR_REGISTER "v16"
#define LOAD_VECTOR "ldr q16, [%[vector]]\n\t"
#define ZERO_VECTOR "movi v16.16b, #0\n\t"
#define VECTOR_NOTE NT_PRFPREG
#define VECTOR_SIZE 16
#else
#error Unsupported native target
#endif

static const uint64_t scalar = WORD;
static const uint8_t vector[64] = {
    0xa1, 0x72, 0x96, 0x08, 0xff, 0x53, 0x79, 0x14, 0x7e, 0x82, 0x61, 0xe9, 0x0c, 0x35, 0xb8, 0x44,
    0x94, 0x0c, 0x2f, 0x8a, 0x11, 0x23, 0xf7, 0x41, 0x3e, 0xa6, 0xd3, 0x56, 0x6a, 0x80, 0xee, 0x09,
    0x74, 0x1d, 0xf2, 0xb9, 0x65, 0x47, 0xae, 0x0c, 0x87, 0x33, 0x55, 0x91, 0xec, 0x12, 0xc8, 0xda,
    0xfa, 0xc2, 0xe8, 0x1d, 0x6e, 0xb6, 0x29, 0x5f, 0x07, 0x64, 0xab, 0x33, 0x52, 0xdc, 0x90, 0x78,
};

static bool has(const void *buf, size_t size, const void *mark, size_t length) {
    return memmem(buf, size, mark, length) != NULL;
}

static bool has_scalar(const void *buf, size_t size) {
    return has(buf, size, &scalar, sizeof(scalar));
}

static bool has_vector(const void *buf, size_t size) {
    return has(buf, size, vector, VECTOR_SIZE);
}

static void wipe(void *buf, size_t size) {
    explicit_bzero(buf, size);
    const volatile unsigned char *bytes = buf;
    for (size_t i = 0; i < size; ++i)
        CHECK(bytes[i] == 0);
}

/* Deliver the synthetic signal without a C call between loading registers
 * and entering the kernel. Clear the markers before returning to C. */
NATIVE_VECTOR static __attribute__((noinline)) long send_marker(int pid, int tid, int sig) {
#if defined(__x86_64__)
    long result;
    __asm__ volatile(
        "mov (%[word]), %%r12\n\t"
        LOAD_VECTOR
        "syscall\n\t"
        "xor %%r12d, %%r12d\n\t"
        ZERO_VECTOR
        : "=a"(result)
        : "a"((long)SYS_tgkill), "D"((long)pid), "S"((long)tid), "d"((long)sig),
          [word] "r"(&scalar), [vector] "r"(vector)
        : "r11", "rcx", "r12", VECTOR_REGISTER, "memory", "cc");
    return result;
#else
    register long x0 __asm__("x0") = pid;
    register long x1 __asm__("x1") = tid;
    register long x2 __asm__("x2") = sig;
    register long x8 __asm__("x8") = SYS_tgkill;
    __asm__ volatile(
        "ldr x19, [%[word]]\n\t"
        LOAD_VECTOR
        "svc #0\n\t"
        "mov x19, xzr\n\t"
        ZERO_VECTOR
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x8), [word] "r"(&scalar), [vector] "r"(vector)
        : "x19", VECTOR_REGISTER, "memory", "cc");
    return x0;
#endif
}

static volatile sig_atomic_t delivered;

static void on_usr1(int signo) {
    if (signo == SIGUSR1)
        ++delivered;
}

static void signal_probe(void) {
    const size_t size = (size_t)SIGSTKSZ * 2;
    void *area = mmap(NULL, size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED);
    stack_t stack = {.ss_sp = area, .ss_size = size};
    CHECK(sigaltstack(&stack, NULL) == 0);
    struct sigaction sa = {.sa_handler = on_usr1, .sa_flags = SA_ONSTACK};
    CHECK(sigemptyset(&sa.sa_mask) == 0);
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
    sigset_t only, saved;
    CHECK(sigemptyset(&only) == 0 && sigaddset(&only, SIGUSR1) == 0);
    CHECK(sigprocmask(SIG_UNBLOCK, &only, &saved) == 0);

    CHECK(sigprocmask(SIG_BLOCK, &only, NULL) == 0);
    CHECK(send_marker(getpid(), gettid(), SIGUSR1) == 0);
    sigset_t pending;
    CHECK(sigpending(&pending) == 0 && sigismember(&pending, SIGUSR1) == 1);
    CHECK(delivered == 0);
    CHECK(sigprocmask(SIG_UNBLOCK, &only, NULL) == 0);
    CHECK(delivered == 1);
    CHECK(!has_scalar(area, size) && !has_vector(area, size));
    wipe(area, size);

    CHECK(send_marker(getpid(), gettid(), SIGUSR1) == 0);
    CHECK(delivered == 2);
    CHECK(has_scalar(area, size) && has_vector(area, size));
    CHECK(sigprocmask(SIG_SETMASK, &saved, NULL) == 0);
    stack.ss_flags = SS_DISABLE;
    CHECK(sigaltstack(&stack, NULL) == 0);
    wipe(area, size);
    CHECK(munmap(area, size) == 0);
    puts("signal: unmasked scalar/vector capture observed; masked delivery deferred; owned stack wiped");
}

/* Wait in the marked synthetic state. The release store tells the parent
 * that the fixture reached it. The parent always kills and reaps this child. */
NATIVE_VECTOR static __attribute__((noinline, noreturn)) void wait_marked(_Atomic unsigned *ready) {
#if defined(__x86_64__)
    __asm__ volatile(
        "mov (%[word]), %%r12\n\t" LOAD_VECTOR
        "movl $1, (%[ready])\n\t"
        "1: pause\n\tjmp 1b"
        :
        : [word] "r"(&scalar), [vector] "r"(vector), [ready] "r"(ready)
        : "r12", VECTOR_REGISTER, "memory");
#else
    __asm__ volatile(
        "ldr x19, [%[word]]\n\t" LOAD_VECTOR
        "mov w9, #1\n\tstlr w9, [%[ready]]\n\t"
        "1: yield\n\tb 1b"
        :
        : [word] "r"(&scalar), [vector] "r"(vector), [ready] "r"(ready)
        : "x9", "x19", VECTOR_REGISTER, "memory");
#endif
    __builtin_unreachable();
}

static int reap(pid_t pid) {
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    return status;
}

static void check_regset(pid_t pid, unsigned note, bool (*marked)(const void *, size_t)) {
    uint8_t data[65536];
    struct iovec buffer = {.iov_base = data, .iov_len = sizeof(data)};
    CHECK(ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)note, &buffer) == 0);
    CHECK(marked(data, buffer.iov_len));
    wipe(data, sizeof(data));
}

static void debugger_probe(bool dumpable) {
    _Atomic unsigned *ready = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(ready != MAP_FAILED);
    atomic_init(ready, 0);
    const pid_t parent = getpid();
    const pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) == 0 && getppid() == parent);
        CHECK(prctl(PR_SET_DUMPABLE, (unsigned long)dumpable, 0, 0, 0) == 0);
        wait_marked(ready);
    }
    for (unsigned i = 0; !atomic_load_explicit(ready, memory_order_acquire); ++i) {
        CHECK(i < 5000);
        usleep(1000);
    }
    const long attached = ptrace(PTRACE_ATTACH, pid, NULL, NULL);
    if (dumpable) {
        CHECK(attached == 0 && WIFSTOPPED(reap(pid)));
        check_regset(pid, NT_PRSTATUS, has_scalar);
        check_regset(pid, VECTOR_NOTE, has_vector);
        CHECK(ptrace(PTRACE_DETACH, pid, NULL, (void *)(uintptr_t)SIGKILL) == 0);
    } else {
        CHECK(attached < 0 && errno == EPERM);
        CHECK(kill(pid, SIGKILL) == 0);
    }
    CHECK(WIFSIGNALED(reap(pid)));
    CHECK(munmap(ready, 4096) == 0);
}

static void check_notes(int fd, size_t size) {
    const uint8_t *file = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(file != MAP_FAILED && size >= sizeof(Elf64_Ehdr));
    Elf64_Ehdr eh;
    memcpy(&eh, file, sizeof(eh));
    CHECK(memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0);
    CHECK(eh.e_ident[EI_CLASS] == ELFCLASS64 && eh.e_ident[EI_DATA] == ELFDATA2LSB);
    CHECK(eh.e_type == ET_CORE && eh.e_phentsize == sizeof(Elf64_Phdr));
    CHECK(eh.e_phoff <= size && eh.e_phnum <= (size - eh.e_phoff) / sizeof(Elf64_Phdr));
    bool gpr = false, vec = false;
    for (size_t i = 0; i < eh.e_phnum; ++i) {
        Elf64_Phdr ph;
        memcpy(&ph, file + eh.e_phoff + i * sizeof(ph), sizeof(ph));
        if (ph.p_type != PT_NOTE)
            continue;
        CHECK(ph.p_offset <= size && ph.p_filesz <= size - ph.p_offset);
        gpr |= has_scalar(file + ph.p_offset, ph.p_filesz);
        vec |= has_vector(file + ph.p_offset, ph.p_filesz);
    }
    CHECK(gpr && vec);
    CHECK(munmap((void *)file, size) == 0);
}

static void crash_probe(bool dumpable) {
    const pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        const struct rlimit limit = {CORE_LIMIT, CORE_LIMIT};
        CHECK(setrlimit(RLIMIT_CORE, &limit) == 0);
        CHECK(prctl(PR_SET_DUMPABLE, (unsigned long)dumpable, 0, 0, 0) == 0);
        CHECK(send_marker(getpid(), gettid(), SIGSEGV) == 0);
        _exit(100);
    }
    const int status = reap(pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
    char path[64];
    CHECK(snprintf(path, sizeof(path), "core.%ld", (long)pid) > 0);
    if (dumpable) {
        const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        struct stat st;
        CHECK(WCOREDUMP(status) && fd >= 0 && fstat(fd, &st) == 0);
        CHECK(S_ISREG(st.st_mode) && st.st_uid == geteuid() && (st.st_mode & 077) == 0);
        CHECK(st.st_size > 0 && st.st_size <= CORE_LIMIT);
        check_notes(fd, (size_t)st.st_size);
        CHECK(close(fd) == 0 && unlink(path) == 0);
    } else {
        CHECK(!WCOREDUMP(status));
    }
    CHECK(access(path, F_OK) < 0 && errno == ENOENT);
}

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
#if defined(__x86_64__)
    if (!__builtin_cpu_supports("avx512f")) {
        fputs("runner lacks CPU/OS AVX-512F support\n", stderr);
        return 77;
    }
#endif
    if (strcmp(argv[1], "--check-cpu") == 0) {
#if defined(__x86_64__)
        puts("AVX-512F and OS vector state enabled");
#else
        puts("native ARM64 selected");
#endif
        return 0;
    }
    alarm(30);
    if (strcmp(argv[1], "--signals-debugger") == 0) {
        /* A failed probe must not generate its own core. */
        CHECK(prctl(PR_SET_DUMPABLE, 0UL, 0, 0, 0) == 0);
        signal_probe();
        debugger_probe(true);
        debugger_probe(false);
        puts("debugger: own dumpable child captured; non-dumpable child denied; read buffer wiped");
    } else if (strcmp(argv[1], "--crash") == 0) {
        CHECK(prctl(PR_SET_DUMPABLE, 0UL, 0, 0, 0) == 0);
        crash_probe(true);
        crash_probe(false);
        puts("crash: private register notes verified and unlinked; non-dumpable child produced no core");
    } else {
        return 2;
    }
    return 0;
}
