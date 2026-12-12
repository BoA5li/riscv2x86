/* API-v1 function-window observer for a single-threaded user-mode probe. */
#include <qemu/qemu-plugin.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static uint64_t root, bias, cookie, pid_syscall;
static uint64_t returns[32], sites[32], nreturns, nsites;
static unsigned int samples, count, hit_mask;
static int phase, bad, returning;
static FILE *output;

static void instruction(unsigned int cpu, void *data)
{
    uint64_t pc = (uintptr_t)data;
    if (!phase)
        return;
    if (cpu) {
        bad = 1;
        return;
    }
    if (phase == 2 && returning) {
        fprintf(output, "E %u %" PRIx64 " %x\n", samples, pc, hit_mask);
        phase = 3;
        returning = 0;
        return;
    }
    if (phase == 1 && pc == bias + root) {
        fprintf(output, "B %u %" PRIx64 "\n", samples, pc);
        phase = 2;
    }
    if (phase != 2)
        return;
    for (unsigned int i = 0; i < nsites; ++i)
        if (pc == bias + sites[i])
            hit_mask |= 1U << i;
    for (unsigned int i = 0; i < nreturns; ++i)
        if (pc == bias + returns[i])
            returning = 1;
}

static void memory(unsigned int cpu, qemu_plugin_meminfo_t info, uint64_t address, void *data)
{
    if (phase != 2)
        return;
    unsigned int shift = qemu_plugin_mem_size_shift(info);
    if (cpu || shift > 6 || count >= 100000) {
        bad = 1;
        return;
    }
    fprintf(output, "M %u %" PRIx64 " %" PRIx64 " %u %c\n", samples,
            (uint64_t)(uintptr_t)data, address, 1U << shift,
            qemu_plugin_mem_is_store(info) ? 'W' : 'R');
    ++count;
}

static void syscall_entry(qemu_plugin_id_t id, unsigned int cpu, int64_t number,
                          uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                          uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8)
{
    (void)id; (void)a5; (void)a6; (void)a7; (void)a8;
    if (number != (int64_t)pid_syscall || a1 != cookie) {
        if (phase == 2)
            bad = 1;
        return;
    }
    if (cpu || a3 != samples || samples >= 2) {
        bad = 1;
        return;
    }
    if (a2 == 1 && phase == 0 && a4 <= UINT64_MAX / 2 && !(a4 & 4095)) {
        if (samples && a4 != bias)
            bad = 1;
        bias = a4;
        hit_mask = 0;
        phase = 1;
        fprintf(output, "A %u %" PRIx64 "\n", samples, bias);
    } else if (a2 == 2 && phase == 3 && a4 == bias) {
        ++samples;
        phase = 0;
    } else {
        bad = 1;
    }
}

static void translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    (void)id;
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); ++i) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        void *pc = (void *)(uintptr_t)qemu_plugin_insn_vaddr(insn);
        qemu_plugin_register_vcpu_insn_exec_cb(insn, instruction, QEMU_PLUGIN_CB_NO_REGS, pc);
        qemu_plugin_register_vcpu_mem_cb(insn, memory, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW, pc);
    }
}

static void finish(qemu_plugin_id_t id, void *data)
{
    (void)id; (void)data;
    fprintf(output, "F %u %u %d\n", samples, count, bad || phase != 0);
    fclose(output);
}

static uint64_t number(const char *text)
{
    char *end;
    errno = 0;
    uint64_t result = strtoull(text, &end, 16);
    return errno || end == text || *end ? 0 : result;
}

static uint64_t addresses(const char *text, uint64_t *out)
{
    char *copy = strdup(text), *state = NULL;
    uint64_t count = 0;
    if (!copy)
        return 0;
    for (char *s = strtok_r(copy, ":", &state); s; s = strtok_r(NULL, ":", &state)) {
        if (count == 32 || !(out[count] = number(s))) {
            count = 0;
            break;
        }
        ++count;
    }
    free(copy);
    return count;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                                           int argc, char **argv)
{
    if (QEMU_PLUGIN_VERSION != 1 || !info || info->system_emulation || argc != 5)
        return -1;
    if (!strcmp(info->target_name, "riscv64"))
        pid_syscall = 172;
    else if (!strcmp(info->target_name, "x86_64"))
        pid_syscall = 39;
    else
        return -1;
    if (strncmp(argv[0], "root=", 5) || strncmp(argv[1], "returns=", 8)
        || strncmp(argv[2], "sites=", 6) || strncmp(argv[3], "cookie=", 7)
        || strncmp(argv[4], "output=", 7))
        return -1;
    root = number(argv[0] + 5);
    nreturns = addresses(argv[1] + 8, returns);
    nsites = addresses(argv[2] + 6, sites);
    cookie = number(argv[3] + 7);
    if (!root || !nreturns || nsites != 2 || !cookie)
        return -1;
    output = fopen(argv[4] + 7, "wx");
    if (!output)
        return -1;
    fprintf(output, "H %s %" PRIx64 "\n", info->target_name, cookie);
    qemu_plugin_register_vcpu_syscall_cb(id, syscall_entry);
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate);
    qemu_plugin_register_atexit_cb(id, finish, NULL);
    return 0;
}
