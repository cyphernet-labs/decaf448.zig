/*
 * Constant-time trace harness for the decaf448 C API (`zig build ct-check`).
 *
 * For each operation it performs the same call with many different SECRET inputs while the
 * public inputs stay fixed. Every call is bracketed by two marker stores (`ct_marker.h`); the
 * QEMU plugin (`cttrace.c`) records the instructions executed and the memory accessed in
 * between. All inputs and outputs live in fixed global buffers, so an address can only differ
 * between two calls if the code under test makes it differ.
 *
 * Output, one line per traced call and identical on every platform:
 *   "T <operation> <secret index> <return code> <hex of output>"
 * followed by "DONE". The same file is also built for the host (without markers) to produce
 * the reference results that every emulated run must reproduce byte for byte.
 */
#include <stddef.h>
#include <stdint.h>

#include "ct_marker.h"
#include "decaf448.h"

void plat_puts(const char *s);
void plat_exit(void);

#if defined(CT_HOST)
#define ct_trace_begin() ((void)0)
#define ct_trace_end() ((void)0)
#else
#if defined(__x86_64__)
#define CT_MARKER CT_MARKER_X86_64
#elif defined(__aarch64__)
#define CT_MARKER CT_MARKER_AARCH64
#elif defined(__arm__)
#define CT_MARKER CT_MARKER_CORTEX_M
#elif defined(__riscv) && __riscv_xlen == 64
#define CT_MARKER CT_MARKER_RISCV64
#else
#error "no trace marker defined for this target (see ct_marker.h)"
#endif
#define ct_trace_begin() (*(volatile uint32_t *)(uintptr_t)CT_MARKER = 1)
#define ct_trace_end() (*(volatile uint32_t *)(uintptr_t)(CT_MARKER + CT_MARKER_END_OFFSET) = 1)
#endif

#define N_SECRETS 24

/* ---- fixed global buffers (their addresses never depend on the secret index) ---- */
static decaf448_scalar_t g_s, g_t, g_out_s;
static decaf448_wide_scalar_t g_w;
static decaf448_element_t g_p, g_out_e;
static decaf448_seckey_t g_sk, g_out_sk;
static decaf448_pubkey_t g_pk, g_out_pk;
static decaf448_tweak_t g_tw;
static volatile uint8_t g_sink;
static const uint8_t g_table[16] = { 3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3 };

static decaf448_scalar_t secrets[N_SECRETS];
static decaf448_scalar_t secrets2[N_SECRETS];
static decaf448_wide_scalar_t wides[N_SECRETS];
static decaf448_element_t points[N_SECRETS];

/* ---- small libc-free helpers ---- */
static uint64_t rng_state = 0x0123456789ABCDEFull;
static uint64_t rng(void) /* splitmix64 */
{
    uint64_t z = (rng_state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static void fill(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rng(); }
static void zero(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = 0; }
static void copy(uint8_t *d, const uint8_t *s, size_t n) { for (size_t i = 0; i < n; i++) d[i] = s[i]; }

static char line[256];
static void emit(const char *op, int idx, int rc, const uint8_t *out, size_t n)
{
    static const char hexd[] = "0123456789abcdef";
    char *q = line;
    *q++ = 'T'; *q++ = ' ';
    while (*op) *q++ = *op++;
    *q++ = ' ';
    *q++ = (char)('0' + idx / 10); *q++ = (char)('0' + idx % 10);
    *q++ = ' ';
    if (rc < 0) { *q++ = '-'; rc = -rc; }
    *q++ = (char)('0' + rc);
    *q++ = ' ';
    for (size_t i = 0; i < n; i++) { *q++ = hexd[out[i] >> 4]; *q++ = hexd[out[i] & 15]; }
    *q++ = '\n'; *q = 0;
    plat_puts(line);
}

/* ---- deliberately leaky controls: the tracer must flag both, or the check itself is broken ---- */
__attribute__((noinline)) static int leaky_branch(const uint8_t *secret)
{
    volatile int acc = 0;
    for (int i = 0; i < (secret[0] & 15); i++) acc += i; /* iteration count depends on the secret */
    return acc;
}
__attribute__((noinline)) static uint8_t leaky_lookup(const uint8_t *secret)
{
    return g_table[secret[0] & 15]; /* load address depends on the secret */
}

static void make_secrets(void)
{
    decaf448_scalar_t one;
    zero(one.bytes, 56); one.bytes[0] = 1;

    for (int i = 0; i < N_SECRETS; i++) {
        fill(wides[i].bytes, 112);
        decaf448_scalar_reduce_wide(&secrets[i], &wides[i]);
        fill(g_w.bytes, 112);
        decaf448_scalar_reduce_wide(&secrets2[i], &g_w);
    }
    /* Edge-shaped secrets, all canonical (< l) and non-zero. */
    zero(secrets[0].bytes, 56); secrets[0].bytes[0] = 1;                 /* 1 */
    zero(secrets[1].bytes, 56); secrets[1].bytes[0] = 2;                 /* 2 */
    decaf448_scalar_neg(&secrets[2], &one);                              /* l - 1 */
    zero(secrets[3].bytes, 56); secrets[3].bytes[55] = 0x20;             /* 2^445: a single top bit */
    for (int i = 0; i < 56; i++) secrets[4].bytes[i] = 0x88;             /* every 4-bit window = 8 */
    secrets[4].bytes[55] = 0x08;
    for (int i = 0; i < 56; i++) secrets[5].bytes[i] = 0x77;             /* every 4-bit window = 7 */
    secrets[5].bytes[55] = 0x07;
    zero(secrets[6].bytes, 56); secrets[6].bytes[0] = 0x0F;              /* 15 */
    zero(secrets[7].bytes, 56); secrets[7].bytes[27] = 0x80;             /* 2^223 */
    for (int i = 0; i < 56; i++) secrets[8].bytes[i] = 0xFF;             /* 2^445 - 1: all ones */
    secrets[8].bytes[55] = 0x1F;
    zero(wides[0].bytes, 112);                                           /* wide 0 */
    for (int i = 0; i < 112; i++) wides[1].bytes[i] = 0xFF;              /* wide 2^896 - 1 */
    zero(wides[2].bytes, 112); wides[2].bytes[0] = 1;                    /* wide 1 */

    /* Valid public points: multiples of the generator by unrelated scalars. */
    for (int i = 0; i < N_SECRETS; i++) decaf448_element_scalarmul_base(&points[i], &secrets2[i]);
}

int main(void)
{
    int rc;
    make_secrets();

    /* Fixed public inputs. */
    copy(g_p.bytes, points[11].bytes, 56);
    copy(g_pk.bytes, points[12].bytes, 56);

    /* 1. Variable-base scalar multiplication: secret scalar, fixed public point. */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_s.bytes, secrets[i].bytes, 56);
        ct_trace_begin(); rc = decaf448_element_scalarmul(&g_out_e, &g_p, &g_s); ct_trace_end();
        emit("scalarmul", i, rc, g_out_e.bytes, 56);
    }
    /* 2. Fixed-base scalar multiplication: secret scalar. */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_s.bytes, secrets[i].bytes, 56);
        ct_trace_begin(); rc = decaf448_element_scalarmul_base(&g_out_e, &g_s); ct_trace_end();
        emit("scalarmul_base", i, rc, g_out_e.bytes, 56);
    }
    /* 3. Public key from secret key. */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_sk.bytes, secrets[i].bytes, 56);
        ct_trace_begin(); rc = decaf448_pubkey_from_seckey(&g_out_pk, &g_sk); ct_trace_end();
        emit("pubkey_from_seckey", i, rc, g_out_pk.bytes, 56);
    }
    /* 4. Public-key tweak: secret tweak, fixed public key. */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_tw.bytes, secrets[i].bytes, 56);
        ct_trace_begin(); rc = decaf448_pubkey_tweak_add(&g_out_pk, &g_pk, &g_tw); ct_trace_end();
        emit("pubkey_tweak_add", i, rc, g_out_pk.bytes, 56);
    }
    /* 5. Secret-key tweak: secret key and secret tweak. */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_sk.bytes, secrets[i].bytes, 56);
        copy(g_tw.bytes, secrets2[i].bytes, 56);
        ct_trace_begin(); rc = decaf448_seckey_tweak_add(&g_out_sk, &g_sk, &g_tw); ct_trace_end();
        emit("seckey_tweak_add", i, rc, g_out_sk.bytes, 56);
    }
    /* 6. Scalar arithmetic on secret scalars. */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_s.bytes, secrets[i].bytes, 56);
        copy(g_t.bytes, secrets2[i].bytes, 56);
        ct_trace_begin(); rc = decaf448_scalar_mul(&g_out_s, &g_s, &g_t); ct_trace_end();
        emit("scalar_mul", i, rc, g_out_s.bytes, 56);
    }
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_s.bytes, secrets[i].bytes, 56);
        copy(g_t.bytes, secrets2[i].bytes, 56);
        ct_trace_begin(); rc = decaf448_scalar_add(&g_out_s, &g_s, &g_t); ct_trace_end();
        emit("scalar_add", i, rc, g_out_s.bytes, 56);
    }
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_s.bytes, secrets[i].bytes, 56);
        copy(g_t.bytes, secrets2[i].bytes, 56);
        ct_trace_begin(); rc = decaf448_scalar_sub(&g_out_s, &g_s, &g_t); ct_trace_end();
        emit("scalar_sub", i, rc, g_out_s.bytes, 56);
    }
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_s.bytes, secrets[i].bytes, 56);
        ct_trace_begin(); rc = decaf448_scalar_neg(&g_out_s, &g_s); ct_trace_end();
        emit("scalar_neg", i, rc, g_out_s.bytes, 56);
    }
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_w.bytes, wides[i].bytes, 112);
        ct_trace_begin(); rc = decaf448_scalar_reduce_wide(&g_out_s, &g_w); ct_trace_end();
        emit("scalar_reduce_wide", i, rc, g_out_s.bytes, 56);
    }
    /* 7. Group operations on varying valid points (decode, add, encode on varying field values). */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_p.bytes, points[i].bytes, 56);
        copy(g_s.bytes, secrets[13].bytes, 56);
        ct_trace_begin(); rc = decaf448_element_scalarmul(&g_out_e, &g_p, &g_s); ct_trace_end();
        emit("scalarmul_varpoint", i, rc, g_out_e.bytes, 56);
    }
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_p.bytes, points[i].bytes, 56);
        ct_trace_begin(); rc = decaf448_element_add(&g_out_e, &g_p, (const decaf448_element_t *)&g_pk); ct_trace_end();
        emit("element_add_varpoint", i, rc, g_out_e.bytes, 56);
    }

    /* 8. Controls that MUST differ between secrets. */
    for (int i = 0; i < N_SECRETS; i++) {
        uint8_t r;
        copy(g_s.bytes, secrets[i].bytes, 56);
        ct_trace_begin(); r = (uint8_t)leaky_branch(g_s.bytes); ct_trace_end();
        g_sink = r;
        emit("control_leaky_branch", i, 0, &r, 1);
    }
    for (int i = 0; i < N_SECRETS; i++) {
        uint8_t r;
        copy(g_s.bytes, secrets[i].bytes, 56);
        ct_trace_begin(); r = leaky_lookup(g_s.bytes); ct_trace_end();
        g_sink = r;
        emit("control_leaky_lookup", i, 0, &r, 1);
    }

    plat_puts("DONE\n");
    plat_exit();
    return 0;
}
