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
typedef long (*itch_fn)(long, long);

#ifdef GMP_L3_QUOTIENT
typedef unsigned long (*divide_fn)(unsigned long *, unsigned long *, long,
                                   const unsigned long *, long, unsigned long *);
#define DIV_SYMBOL "__gmpn_sec_div_qr"
#define ITCH_SYMBOL "__gmpn_sec_div_qr_itch"
static _Alignas(64) unsigned long quotient[6];
#else
typedef void (*divide_fn)(unsigned long *, long, const unsigned long *, long, unsigned long *);
#define DIV_SYMBOL "__gmpn_sec_div_r"
#define ITCH_SYMBOL "__gmpn_sec_div_r_itch"
#endif

#ifdef GMP_L3_ARCHIVE
#ifdef GMP_L3_QUOTIENT
extern unsigned long __gmpn_sec_div_qr(unsigned long *, unsigned long *, long,
                                      const unsigned long *, long, unsigned long *);
extern long __gmpn_sec_div_qr_itch(long, long);
#else
extern void __gmpn_sec_div_r(unsigned long *, long, const unsigned long *, long, unsigned long *);
extern long __gmpn_sec_div_r_itch(long, long);
#endif
#endif

static _Alignas(64) unsigned long dividend[8], divisor[2], scratch[256];

/* A fixed checkpoint in the non-PIE harness, reached after the public
 * wrapper and its tail callees return. This label is outside GMP. */
__attribute__((noinline, noclone))
#ifdef GMP_L3_QUOTIENT
static unsigned long invoke_division(divide_fn divide)
{
    unsigned long high = divide(quotient, dividend, 8, divisor, 2, scratch);
    __asm__ volatile (".globl gmp_l3_after_division\n"
                      "gmp_l3_after_division:" ::: "memory");
    return high;
}
#else
static void invoke_division(divide_fn divide)
{
    divide(dividend, 8, divisor, 2, scratch);
    __asm__ volatile (".globl gmp_l3_after_division\n"
                      "gmp_l3_after_division:" ::: "memory");
}
#endif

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
#ifdef GMP_L3_QUOTIENT
    divide_fn divide = __gmpn_sec_div_qr;
    itch_fn itch = __gmpn_sec_div_qr_itch;
#else
    divide_fn divide = __gmpn_sec_div_r;
    itch_fn itch = __gmpn_sec_div_r_itch;
#endif
    uintptr_t bias = 0;
#else
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        fprintf(stderr, "%s\n", dlerror());
        return 3;
    }
    divide_fn divide = (divide_fn)dlsym(library, DIV_SYMBOL);
    itch_fn itch = (itch_fn)dlsym(library, ITCH_SYMBOL);
    Dl_info image;
    if (!divide || !itch || !dladdr((void *)divide, &image) || strcmp(image.dli_fname, argv[1]))
        return 4;
    uintptr_t bias = (uintptr_t)image.dli_fbase;
#endif
    long limbs = itch(8, 2);
    if (limbs < 0 || limbs > 256)
        return 5;
    printf("LAYOUT %" PRIxPTR " %" PRIxPTR " %" PRIxPTR " %" PRIxPTR " %ld", bias,
           (uintptr_t)dividend, (uintptr_t)divisor, (uintptr_t)scratch, limbs);
#ifdef GMP_L3_QUOTIENT
    printf(" %" PRIxPTR, (uintptr_t)quotient);
#endif
    putchar('\n');
    for (unsigned int trial = 0; trial < 2; ++trial) {
        memset(scratch, 0, sizeof(scratch));
#ifdef GMP_L3_QUOTIENT
        memset(quotient, 0, sizeof(quotient));
#endif
        for (unsigned int i = 0; i < 8; ++i)
            dividend[i] = 0x123456789abcedf1UL * (i + 1) + (unsigned long)trial * 65537;
        divisor[0] = 0xf234567811222333UL + trial;
        divisor[1] = 0x9abcdef033446688UL;
        syscall(SYS_getpid, cookie, 1UL, (unsigned long)trial, bias);
#ifdef GMP_L3_QUOTIENT
        unsigned long high = invoke_division(divide);
#else
        invoke_division(divide);
#endif
        syscall(SYS_getpid, cookie, 2UL, (unsigned long)trial, bias);
        printf("VALUE %u %016lx %016lx", trial, dividend[0], dividend[1]);
#ifdef GMP_L3_QUOTIENT
        for (unsigned int i = 0; i < 6; ++i)
            printf(" %016lx", quotient[i]);
        printf(" %016lx", high);
#endif
        putchar('\n');
    }
    return 0;
}
