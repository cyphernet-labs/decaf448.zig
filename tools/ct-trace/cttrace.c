/*
 * QEMU TCG plugin for the constant-time trace check (`zig build ct-check`).
 *
 * Between a "begin" and an "end" marker store issued by the guest harness (see `ct_marker.h`)
 * it records
 *   - the number of executed instructions and a hash of the sequence of instruction addresses,
 *   - the number of memory accesses and a hash of the sequence of (address, load/store, size).
 * Two calls with different secrets executed the same control flow and touched memory in the
 * same pattern exactly when all four values are equal. One line per traced call is printed:
 *
 *   TRACE <index> <instructions> <memory accesses> <instruction hash> <memory hash>
 *
 * Diagnosis (`zig build ct-check -Dct-diff=<a>,<b>`): with the environment variable
 * CTTRACE_DIFF=<a>,<b> set, the events of trace <a> are kept in memory and compared with
 * trace <b> as it executes; the first divergence is printed in lines starting with "DIFF".
 */
#include <qemu-plugin.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ct_marker.h"

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static uint64_t marker_begin, marker_end;
static bool recording;
static uint64_t n_insn, n_mem, h_pc, h_mem;
static long trace_index;

static inline uint64_t mix(uint64_t h, uint64_t v)
{
    h ^= v;
    h *= 0x9E3779B97F4A7C15ull;
    h ^= h >> 32;
    return h;
}

/* ---- optional divergence report between two traces ---- */

#define DIFF_MAX_EVENTS ((size_t)16 << 20) /* at most 128 MiB of kept events */
#define DIFF_CONTEXT 6

static long diff_a = -1, diff_b = -1;
static uint64_t *diff_events;
static size_t diff_len, diff_cap, diff_pos;
static bool diff_done;

/* An event is an instruction address or a memory access, packed into one word. */
static inline uint64_t insn_event(uint64_t pc) { return pc << 1; }
static inline uint64_t mem_event(uint64_t vaddr, uint64_t tag) { return (vaddr << 5) | (tag << 1) | 1; }

static void print_event(const char *who, uint64_t event)
{
    if (event & 1) {
        uint64_t tag = (event >> 1) & 15;
        printf("DIFF   %s: %s of %u bytes at %" PRIx64 "\n", who, (tag & 1) ? "store" : "load",
               1u << (tag >> 1), event >> 5);
    } else {
        printf("DIFF   %s: instruction at %" PRIx64 "\n", who, event >> 1);
    }
}

static void diff_event(uint64_t event)
{
    if (trace_index == diff_a) {
        if (diff_len == diff_cap && diff_cap < DIFF_MAX_EVENTS) {
            diff_cap = diff_cap ? diff_cap * 2 : 1 << 16;
            diff_events = realloc(diff_events, diff_cap * sizeof(*diff_events));
            if (!diff_events) abort();
        }
        if (diff_len < diff_cap) diff_events[diff_len++] = event;
    } else if (trace_index == diff_b && !diff_done) {
        if (diff_pos < diff_len && diff_events[diff_pos] == event) {
            diff_pos++;
            return;
        }
        diff_done = true;
        if (diff_pos >= diff_len && diff_len == DIFF_MAX_EVENTS) {
            printf("DIFF traces %ld and %ld agree for the first %zu events (comparison limit)\n",
                   diff_a, diff_b, diff_len);
            return;
        }
        printf("DIFF traces %ld and %ld diverge at event %zu\n", diff_a, diff_b, diff_pos);
        for (size_t i = diff_pos > DIFF_CONTEXT ? diff_pos - DIFF_CONTEXT : 0; i < diff_pos; i++) {
            print_event("both ", diff_events[i]);
        }
        if (diff_pos < diff_len) {
            print_event("first", diff_events[diff_pos]);
        } else {
            printf("DIFF   first: (trace ended)\n");
        }
        print_event("other", event);
    }
}

static void diff_trace_end(void)
{
    if (trace_index == diff_b && !diff_done) {
        diff_done = true;
        if (diff_pos < diff_len) {
            printf("DIFF traces %ld and %ld diverge at event %zu\n", diff_a, diff_b, diff_pos);
            print_event("first", diff_events[diff_pos]);
            printf("DIFF   other: (trace ended)\n");
        } else {
            printf("DIFF traces %ld and %ld are identical (%zu events)\n", diff_a, diff_b, diff_len);
        }
    }
}

/* ---- instrumentation ---- */

static void insn_exec(unsigned int vcpu_index, void *userdata)
{
    if (recording) {
        uint64_t pc = (uint64_t)(uintptr_t)userdata;
        n_insn++;
        h_pc = mix(h_pc, pc);
        if (diff_a >= 0) diff_event(insn_event(pc));
    }
}

static void mem_access(unsigned int vcpu_index, qemu_plugin_meminfo_t info, uint64_t vaddr, void *userdata)
{
    bool is_store = qemu_plugin_mem_is_store(info);

    if (is_store && vaddr == marker_begin) {
        recording = true;
        n_insn = n_mem = 0;
        h_pc = 0x243F6A8885A308D3ull;
        h_mem = 0x13198A2E03707344ull;
        return;
    }
    if (is_store && vaddr == marker_end) {
        if (recording) {
            if (diff_a >= 0) diff_trace_end();
            printf("TRACE %ld %" PRIu64 " %" PRIu64 " %016" PRIx64 " %016" PRIx64 "\n",
                   trace_index, n_insn, n_mem, h_pc, h_mem);
            fflush(stdout);
            trace_index++;
        }
        recording = false;
        return;
    }
    if (recording) {
        uint64_t tag = (is_store ? 1u : 0u) | (qemu_plugin_mem_size_shift(info) << 1);
        n_mem++;
        h_mem = mix(mix(h_mem, vaddr), tag);
        if (diff_a >= 0) diff_event(mem_event(vaddr, tag));
    }
}

static void tb_trans(struct qemu_plugin_tb *tb, void *userdata)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t vaddr = qemu_plugin_insn_vaddr(insn);
        qemu_plugin_register_vcpu_insn_exec_cb(insn, insn_exec, QEMU_PLUGIN_CB_NO_REGS, (void *)(uintptr_t)vaddr);
        qemu_plugin_register_vcpu_mem_cb(insn, mem_access, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW, NULL);
    }
}

static void at_exit(void *userdata)
{
    fflush(stdout);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv)
{
    if (!strcmp(info->target_name, "arm")) {
        marker_begin = CT_MARKER_CORTEX_M;
    } else if (!strcmp(info->target_name, "aarch64")) {
        marker_begin = CT_MARKER_AARCH64;
    } else if (!strcmp(info->target_name, "x86_64")) {
        marker_begin = CT_MARKER_X86_64;
    } else if (!strcmp(info->target_name, "riscv64")) {
        marker_begin = CT_MARKER_RISCV64;
    } else {
        fprintf(stderr, "cttrace: no trace marker defined for target '%s'\n", info->target_name);
        return -1;
    }
    marker_end = marker_begin + CT_MARKER_END_OFFSET;

    const char *diff = getenv("CTTRACE_DIFF");
    if (diff && *diff) {
        long a, b;
        if (sscanf(diff, "%ld,%ld", &a, &b) != 2 || a < 0 || b < 0 || a == b) {
            fprintf(stderr, "cttrace: CTTRACE_DIFF must be two different trace indices, e.g. 0,1\n");
            return -1;
        }
        diff_a = a < b ? a : b;
        diff_b = a < b ? b : a;
    }

    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_trans, NULL);
    qemu_plugin_register_atexit_cb(id, at_exit, NULL);
    return 0;
}
