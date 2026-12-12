/* Controlled inputs for the retained generic GMP RV64/AMD64 LP64 builds. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

_Static_assert(sizeof(unsigned long) == 8 && sizeof(long) == 8, "GMP LP64 required");
typedef void (*divide_fn)(unsigned long *, long, const unsigned long *, long, unsigned long *);
typedef long (*itch_fn)(long, long);

#ifdef GMP_L3_ARCHIVE
extern void __gmpn_sec_div_r(unsigned long *, long, const unsigned long *, long, unsigned long *);
extern long __gmpn_sec_div_r_itch(long, long);
#endif

static _Alignas(64) unsigned long dividend[8], divisor[2], scratch[256];

/* A fixed checkpoint in the non-PIE harness, reached after the public
 * wrapper and its tail callees return. This label is outside GMP. */
__attribute__((noinline, noclone))
static void invoke_division(divide_fn divide)
{
    divide(dividend, 8, divisor, 2, scratch);
    __asm__ volatile (".globl gmp_l3_after_division\n"
                      "gmp_l3_after_division:" ::: "memory");
}

int main(int argc, char **argv)
{
#ifdef GMP_L3_ARCHIVE
    if (argc != 2)
        return 2;
    const char *cookie_text = argv[1];
#else
    if (argc != 3)
        return 2;
    const char *cookie_text = argv[2];
#endif
    char *end = NULL;
    uint64_t cookie = strtoull(cookie_text, &end, 16);
    if (!cookie || *end)
        return 2;
#ifdef GMP_L3_ARCHIVE
    divide_fn divide = __gmpn_sec_div_r;
    itch_fn itch = __gmpn_sec_div_r_itch;
    uintptr_t bias = 0;
#else
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        fprintf(stderr, "%s\n", dlerror());
        return 3;
    }
    divide_fn divide = (divide_fn)dlsym(library, "__gmpn_sec_div_r");
    itch_fn itch = (itch_fn)dlsym(library, "__gmpn_sec_div_r_itch");
    Dl_info image;
    if (!divide || !itch || !dladdr((void *)divide, &image) || strcmp(image.dli_fname, argv[1]))
        return 4;
    uintptr_t bias = (uintptr_t)image.dli_fbase;
#endif
    long limbs = itch(8, 2);
    if (limbs < 0 || limbs > 256)
        return 5;
    printf("LAYOUT %" PRIxPTR " %" PRIxPTR " %" PRIxPTR " %" PRIxPTR " %ld\n", bias,
           (uintptr_t)dividend, (uintptr_t)divisor, (uintptr_t)scratch, limbs);
    for (unsigned int trial = 0; trial < 2; ++trial) {
        memset(scratch, 0, sizeof(scratch));
        for (unsigned int i = 0; i < 8; ++i)
            dividend[i] = 0x123456789abcedf1UL * (i + 1) + (unsigned long)trial * 65537;
        divisor[0] = 0xf234567811222333UL + trial;
        divisor[1] = 0x9abcdef033446688UL;
        syscall(SYS_getpid, cookie, 1UL, (unsigned long)trial, bias);
        invoke_division(divide);
        syscall(SYS_getpid, cookie, 2UL, (unsigned long)trial, bias);
        printf("VALUE %u %016lx %016lx\n", trial, dividend[0], dividend[1]);
    }
    return 0;
}
