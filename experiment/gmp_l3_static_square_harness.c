/* Controlled GMP secure modular exponentiation with archived LP64 libgmp.a. */
#define _GNU_SOURCE
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

_Static_assert(sizeof(unsigned long) == 8 && sizeof(long) == 8, "GMP LP64 required");
extern void __gmpn_sec_powm(unsigned long *, const unsigned long *, long,
                          const unsigned long *, unsigned long, const unsigned long *, long,
                          unsigned long *);
extern long __gmpn_sec_powm_itch(long, unsigned long, long);

static _Alignas(64) unsigned long result[4], base[4], exponent[1], modulus[4], scratch[4096];

__attribute__((noinline, noclone))
static void invoke_square_path(long limbs)
{
    __gmpn_sec_powm(result, base, limbs, exponent, 16, modulus, limbs, scratch);
    __asm__ volatile (".globl gmp_l3_after_square_path\n"
                      "gmp_l3_after_square_path:" ::: "memory");
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "1") && strcmp(argv[2], "4")))
        return 2;
    char *end = NULL;
    uint64_t cookie = strtoull(argv[1], &end, 16);
    if (!cookie || *end)
        return 2;
    long limbs = argv[2][0] - '0';
    long used = __gmpn_sec_powm_itch(limbs, 16, limbs);
    if (used <= 0 || used > (long)(sizeof(scratch) / sizeof(scratch[0])))
        return 3;

    printf("LAYOUT %" PRIxPTR " %" PRIxPTR " %" PRIxPTR " %" PRIxPTR " %" PRIxPTR " %ld %ld\n",
           (uintptr_t)result, (uintptr_t)base, (uintptr_t)exponent,
           (uintptr_t)modulus, (uintptr_t)scratch, limbs, used);
    for (unsigned int trial = 0; trial < 2; ++trial) {
        memset(result, 0, sizeof(result));
        memset(scratch, 0, sizeof(scratch));
        for (long i = 0; i < limbs; ++i) {
            base[i] = 0x134579bdf02468abUL + (unsigned long)i * 257 + trial * 17;
            modulus[i] = 0xb13579bdf124689bUL + (unsigned long)i * 256 + trial * 2;
        }
        exponent[0] = trial ? 0xb61cUL : 0x89a3UL;
        syscall(SYS_getpid, cookie, 1UL, (unsigned long)trial, 0UL);
        invoke_square_path(limbs);
        syscall(SYS_getpid, cookie, 2UL, (unsigned long)trial, 0UL);
        printf("VALUE %u", trial);
        for (long i = 0; i < limbs; ++i)
            printf(" %016lx", result[i]);
        putchar('\n');
    }
    return 0;
}
