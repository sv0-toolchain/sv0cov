/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* SPDX-FileCopyrightText: 2026 Sasank Vishnubhatla */
/*
 * sv0cov native coverage runtime: arena, transport, flush and publication
 * (CV-114, CV-115).
 *
 * __sv0cov_start runs once, from the generated hosted main before user code:
 *
 *   1. transport (SPEC 14.3): exactly the four SV0COV_* names are
 *      recognized; any other name with that prefix, a duplicate, a
 *      malformed value, or a missing SV0COV_PROFILE_DIR / SV0COV_RUN_ID is
 *      COV2001. SV0COV_RUN_ID is exact lowercase 32-hex and nonzero;
 *      SV0COV_REQUIRED is 0 or 1 (a malformed value counts as required, so
 *      it fails closed); SV0COV_CONTEXT is at most 256 bytes of valid
 *      UTF-8, and set-but-empty is distinct from absent; SV0COV_PROFILE_DIR
 *      is an absolute path to an existing directory.
 *   2. registration (SPEC 14.1): every module speaks protocol 1 and names
 *      the same 64-hex map ID, counter count, and compiler identity; its
 *      fragments are distinct, 64-hex, and contiguous across its slice;
 *      the module slices tile 0..count with no gap or overlap, and an
 *      empty fragment sits at a positive slice's base or at count. Every
 *      module is checked whatever its position in the aggregator. Else
 *      COV1015.
 *   3. the arena: one _Atomic uint64_t per program counter plus an atomic
 *      overflow bitmap of ceil(count / 64) words.
 *   4. the profile ID (SPEC 16.4): 16 bytes from getentropy, never all zero
 *      and never a predictable fallback. Else COV2002.
 *
 * Raw-profile tier (SPEC 16.4; CV-211). A runtime has no configuration and
 * the transport may not set a tier, so the tier is fixed when this file is
 * compiled: SV0COV_TIER_MAX_COUNTERS and SV0COV_TIER_MAX_BYTES default to the
 * standard tier (4,194,304 counters, 64 MiB) and the build that links this
 * runtime may define them for the large tier (16,777,216 counters, 256 MiB)
 * or for explicit custom ceilings (at most 4,294,967,295 counters and
 * 68,719,476,736 bytes). A map with more counters is refused before user
 * code, and a profile that would encode to more bytes is refused before any
 * file is created, both with COV6001.
 *
 * A failure prints one diagnostic that names the variable or field, never
 * a transport value. In required mode the process then exits with status 1
 * (the sv0 runtime's failure status) before user code; otherwise collection
 * stays off and no complete profile can be published.
 *
 * Flush (SPEC 16.4, 23.4): an atexit handler, so it runs on return from
 * main, exit(), and the sv0 runtime's panic and contract-failure paths
 * (both exit(1)); _exit, signals and crashes publish nothing. It writes
 * <run_id>-<profile_id>.sv0profraw into SV0COV_PROFILE_DIR: a mode-0600
 * mkstemp temporary (.<name>.tmp-XXXXXX) is streamed with a running CRC32C,
 * closed, and committed with an atomic no-replace rename (renamex_np
 * RENAME_EXCL / renameat2 RENAME_NOREPLACE, else link+unlink). Neither the
 * file nor the directory is fsynced (SPEC 23.4, DEC-094): every byte reaches
 * the kernel before the commit, which is all a process crash needs, and a
 * profile an OS crash damages fails its marker or CRC. Counters are read with one index-ordered
 * relaxed load each, in two passes (size, then write). The flush first
 * moves the state from ACTIVE to FLUSHING; a hit that sees FLUSHING is not
 * counted but marks the flush late (CV-422, COV-INS-012). A late mark, or a
 * nonzero set that changes between the passes, means hits ran during the
 * flush, and the profile is withheld as incomplete. Detection is best
 * effort: a hit that read ACTIVE just before the switch and then changes an
 * already nonzero count is invisible, so a complete profile still needs
 * every coverage-producing thread joined before exit. The overflow bitmap
 * marks exactly the written counts equal to UINT64_MAX. When the profile
 * cannot be published (COV2010, COV2011, COV2112, COV2120) required mode
 * ends the process with status 1.
 *
 * Process lifecycle (SPEC 14.2.2; D-4, CV-405). sv0 has no process API, so
 * every fork reaches the runtime as an unmanaged fork (through FFI or
 * linked C). Fork handlers installed before user entry, which only store
 * lock-free atomics: prepare marks this process image's lifecycle
 * unresolved, and nothing clears it (no managed spawn wrapper exists), so
 * its profile is withheld (COV2120); the child disarms the copied arena,
 * so a hit there is not counted, and in required mode it ends the child
 * with status 1 (write and _exit only) before the hit. A forked image never
 * publishes the inherited counters. posix_spawn runs no fork handlers: the
 * parent stays resolved and an instrumented child starts a fresh image with
 * its own profile ID, which is the supported way to start a process. An
 * in-place exec replaces the image before any exit handler runs, so it
 * publishes nothing for the replaced image.
 *
 * __sv0cov_hit is the SPEC 14.2 saturating relaxed compare-and-exchange: a
 * counter at UINT64_MAX stays there and sets its overflow bit.
 */
#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1 /* getentropy, environ, renameat2 (glibc) */
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include "sv0cov_rt.h"

#include <pthread.h>

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;

#define SV0COV_CONTEXT_MAX 256u
#ifndef SV0COV_TIER_MAX_COUNTERS
#define SV0COV_TIER_MAX_COUNTERS 4194304 /* standard tier (SPEC 16.4) */
#endif
#ifndef SV0COV_TIER_MAX_BYTES
#define SV0COV_TIER_MAX_BYTES 67108864 /* standard tier: 64 MiB */
#endif
/* Both ceilings are explicit positive integers inside the protocol maxima. */
_Static_assert((SV0COV_TIER_MAX_COUNTERS) >= 1 && (SV0COV_TIER_MAX_COUNTERS) <= 4294967295LL,
               "SV0COV_TIER_MAX_COUNTERS must be 1..4294967295");
_Static_assert((SV0COV_TIER_MAX_BYTES) >= 1 && (SV0COV_TIER_MAX_BYTES) <= 68719476736LL,
               "SV0COV_TIER_MAX_BYTES must be 1..68719476736");

/* Split build (CV-428, D-25): the toolchain compiles this file twice, with
 * -DSV0COV_RT_PART_HOT at -O2 (__sv0cov_hit and what it calls) and with
 * -DSV0COV_RT_PART_COLD at -O0 (everything else), so a coverage build waits
 * only for the small optimized part. The two objects share the state under
 * a reserved hidden name. With neither macro the file is the whole runtime,
 * as before. */
#if defined(SV0COV_RT_PART_HOT) && defined(SV0COV_RT_PART_COLD)
#error "define at most one of SV0COV_RT_PART_HOT and SV0COV_RT_PART_COLD"
#endif
#if defined(SV0COV_RT_PART_HOT) || defined(SV0COV_RT_PART_COLD)
#define rt __sv0cov_rt_state
#define RT_STATE_LINKAGE __attribute__((visibility("hidden")))
#else
#define RT_STATE_LINKAGE static
#endif

#ifndef SV0COV_RT_PART_HOT
static const uint64_t rt_tier_max_counters = (uint64_t)(SV0COV_TIER_MAX_COUNTERS);
static const uint64_t rt_tier_max_bytes = (uint64_t)(SV0COV_TIER_MAX_BYTES);

static const char *rt_tier_name(void) {
  if (rt_tier_max_counters == 4194304u && rt_tier_max_bytes == 67108864u)
    return "standard";
  if (rt_tier_max_counters == 16777216u && rt_tier_max_bytes == 268435456u)
    return "large";
  return "custom";
}
#endif /* !SV0COV_RT_PART_HOT */

struct rt_state {
  atomic_int state;
  int required;
  uint32_t count;
  _Atomic uint64_t *counters;
  _Atomic uint64_t *overflow;
  const struct __sv0cov_module *const *modules;
  uint32_t module_count;
  uint8_t run_id[16];
  uint8_t profile_id[16];
  char *profile_dir;
  char *context;
  int context_len; /* -1 = absent */
  uint8_t map_id[32];
  pid_t pid;       /* the process image that registered */
  atomic_int late; /* a hit saw the state FLUSHING */
  atomic_int unresolved; /* an unmanaged fork happened in this image */
};
#ifdef SV0COV_RT_PART_HOT
extern RT_STATE_LINKAGE struct rt_state rt;
#else
RT_STATE_LINKAGE struct rt_state rt = {.context_len = -1};
#endif

#ifndef SV0COV_RT_PART_HOT

#ifdef SV0COV_RT_TESTING
void (*sv0cov_rt_test_flush_hook)(void);
#endif

/* ── diagnostics ───────────────────────────────────────────────────────── */

static void rt_diag(const char *code, const char *title, const char *detail) {
  fprintf(stderr, "sv0cov: error[%s]: %s: %s\n", code, title, detail);
}

/* Record a failure: required mode exits now, before user code; otherwise
   collection stays off for the rest of the process. */
static void rt_fail(const char *code, const char *title, const char *detail) {
  rt_diag(code, title, detail);
  atomic_store_explicit(&rt.state, SV0COV_RT_STATE_INCOMPLETE, memory_order_relaxed);
  if (rt.required) {
    fprintf(stderr, "sv0cov: coverage is required (SV0COV_REQUIRED=1); stopping before the program runs\n");
    exit(1);
  }
}

/* ── transport ─────────────────────────────────────────────────────────── */

static int rt_hexval(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  return -1;
}

/* Exact lowercase 64-hex (map, fragment IDs). */
static int rt_is_hex64(const char *s) {
  if (s == NULL)
    return 0;
  size_t i = 0;
  for (; s[i] != '\0'; i++)
    if (i >= 64 || rt_hexval(s[i]) < 0)
      return 0;
  return i == 64;
}

/* Exact lowercase 32-hex, nonzero, into 16 bytes. */
static int rt_decode_run_id(const char *s, uint8_t out[16]) {
  if (strlen(s) != 32)
    return 0;
  int nonzero = 0;
  for (int i = 0; i < 16; i++) {
    int hi = rt_hexval(s[2 * i]);
    int lo = rt_hexval(s[2 * i + 1]);
    if (hi < 0 || lo < 0)
      return 0;
    out[i] = (uint8_t)(hi * 16 + lo);
    nonzero |= out[i];
  }
  return nonzero != 0;
}

/* Strict UTF-8: no overlong forms, no surrogates, nothing above U+10FFFF. */
static int rt_valid_utf8(const unsigned char *s, size_t n) {
  size_t i = 0;
  while (i < n) {
    unsigned c = s[i];
    size_t len;
    unsigned min;
    unsigned cp;
    if (c < 0x80) {
      i++;
      continue;
    } else if (c >= 0xc2 && c <= 0xdf) {
      len = 2, min = 0x80, cp = c & 0x1f;
    } else if (c >= 0xe0 && c <= 0xef) {
      len = 3, min = 0x800, cp = c & 0x0f;
    } else if (c >= 0xf0 && c <= 0xf4) {
      len = 4, min = 0x10000, cp = c & 0x07;
    } else {
      return 0;
    }
    if (n - i < len)
      return 0;
    for (size_t k = 1; k < len; k++) {
      if ((s[i + k] & 0xc0) != 0x80)
        return 0;
      cp = (cp << 6) | (s[i + k] & 0x3f);
    }
    if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
      return 0;
    i += len;
  }
  return 1;
}

enum { T_DIR, T_RUN, T_CONTEXT, T_REQUIRED, T_NAMES };
static const char *const rt_names[T_NAMES] = {
    "SV0COV_PROFILE_DIR", "SV0COV_RUN_ID", "SV0COV_CONTEXT", "SV0COV_REQUIRED"};

/* Read the transport from environ. Returns 0 on success, else fills `why`. */
static int rt_read_transport(char *why, size_t why_len) {
  const char *value[T_NAMES] = {NULL, NULL, NULL, NULL};
  const char *bad = NULL;
  const char *bad_reason = NULL;
  for (char **e = environ; e != NULL && *e != NULL; e++) {
    if (strncmp(*e, "SV0COV_", 7) != 0)
      continue;
    const char *eq = strchr(*e, '=');
    size_t nlen = eq ? (size_t)(eq - *e) : strlen(*e);
    int known = -1;
    for (int k = 0; k < T_NAMES; k++)
      if (strlen(rt_names[k]) == nlen && strncmp(*e, rt_names[k], nlen) == 0)
        known = k;
    if (known < 0 || eq == NULL) {
      if (bad == NULL)
        bad = "", bad_reason = "an unknown SV0COV_* variable is set (only SV0COV_PROFILE_DIR, "
                               "SV0COV_RUN_ID, SV0COV_CONTEXT and SV0COV_REQUIRED are recognized)";
      continue;
    }
    if (value[known] != NULL) {
      if (bad == NULL)
        bad = rt_names[known], bad_reason = "is set more than once";
      continue;
    }
    value[known] = eq + 1;
  }

  /* Required mode first, so every later failure knows whether to stop. */
  if (value[T_REQUIRED] != NULL) {
    if (strcmp(value[T_REQUIRED], "1") == 0) {
      rt.required = 1;
    } else if (strcmp(value[T_REQUIRED], "0") != 0) {
      rt.required = 1; /* fail closed */
      if (bad == NULL)
        bad = "SV0COV_REQUIRED", bad_reason = "is not 0 or 1";
    }
  }
  if (bad != NULL) {
    snprintf(why, why_len, "%s%s%s", bad, *bad ? " " : "", bad_reason);
    return -1;
  }

  const char *dir = value[T_DIR];
  if (dir == NULL) {
    snprintf(why, why_len, "SV0COV_PROFILE_DIR is not set");
    return -1;
  }
  struct stat st;
  if (dir[0] != '/' || stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
    snprintf(why, why_len, "SV0COV_PROFILE_DIR is not an absolute path to an existing directory");
    return -1;
  }
  if (value[T_RUN] == NULL) {
    snprintf(why, why_len, "SV0COV_RUN_ID is not set");
    return -1;
  }
  if (!rt_decode_run_id(value[T_RUN], rt.run_id)) {
    snprintf(why, why_len, "SV0COV_RUN_ID is not 32 lowercase hex digits naming a nonzero run");
    return -1;
  }
  const char *ctx = value[T_CONTEXT];
  if (ctx != NULL) {
    size_t n = strlen(ctx);
    if (n > SV0COV_CONTEXT_MAX || !rt_valid_utf8((const unsigned char *)ctx, n)) {
      snprintf(why, why_len, "SV0COV_CONTEXT is longer than 256 bytes or not valid UTF-8");
      return -1;
    }
  }

  rt.profile_dir = strdup(dir);
  if (ctx != NULL)
    rt.context = strdup(ctx);
  if (rt.profile_dir == NULL || (ctx != NULL && rt.context == NULL)) {
    snprintf(why, why_len, "out of memory copying the transport");
    return -1;
  }
  rt.context_len = ctx != NULL ? (int)strlen(ctx) : -1;
  return 0;
}

/* ── registration ──────────────────────────────────────────────────────── */

/* 1..255 printable ASCII, no whitespace (SPEC 16.3 compiler identity). */
static int rt_is_identity(const char *s) {
  if (s == NULL)
    return 0;
  size_t n = strlen(s);
  if (n == 0 || n > 255)
    return 0;
  for (size_t i = 0; i < n; i++)
    if ((unsigned char)s[i] < 0x21 || (unsigned char)s[i] > 0x7e)
      return 0;
  return 1;
}

/* Returns 0 when the registration is valid, else fills `why`. */
static int rt_check_registration(const struct __sv0cov_module *const *modules, uint32_t module_count,
                                 char *why, size_t why_len) {
  if (modules == NULL || module_count == 0) {
    snprintf(why, why_len, "no module registered");
    return -1;
  }
  const struct __sv0cov_module *first = modules[0];
  if (first == NULL) {
    snprintf(why, why_len, "module 0 is missing");
    return -1;
  }
  uint64_t total = first->program_counter_count;
  for (uint32_t k = 0; k < module_count; k++) {
    const struct __sv0cov_module *m = modules[k];
    if (m == NULL) {
      snprintf(why, why_len, "module %u is missing", k);
      return -1;
    }
    if (m->protocol_major != SV0COV_PROTOCOL_MAJOR) {
      snprintf(why, why_len, "module %u speaks generated-C protocol %u, not %u", k, m->protocol_major,
               SV0COV_PROTOCOL_MAJOR);
      return -1;
    }
    if (!rt_is_hex64(m->map_id) || strcmp(m->map_id, first->map_id) != 0 ||
        m->program_counter_count != first->program_counter_count) {
      snprintf(why, why_len, "module %u names a different or malformed map", k);
      return -1;
    }
    if (m->target == NULL || m->target[0] == '\0' || strcmp(m->target, first->target) != 0 ||
        !rt_is_identity(m->compiler_identity) ||
        strcmp(m->compiler_identity, first->compiler_identity) != 0) {
      snprintf(why, why_len, "module %u has a missing or conflicting target or compiler identity", k);
      return -1;
    }
    if (m->fragment_count == 0 || m->fragments == NULL) {
      snprintf(why, why_len, "module %u registers no fragment", k);
      return -1;
    }
    uint64_t next = m->slice_base;
    for (uint32_t f = 0; f < m->fragment_count; f++) {
      const struct __sv0cov_fragment *fr = &m->fragments[f];
      if (!rt_is_hex64(fr->fragment_id)) {
        snprintf(why, why_len, "module %u fragment %u has a malformed fragment ID", k, f);
        return -1;
      }
      if (fr->slice_base != next) {
        snprintf(why, why_len, "module %u fragment %u overlaps or leaves a gap", k, f);
        return -1;
      }
      next += fr->slice_length;
    }
    if (next != (uint64_t)m->slice_base + m->slice_length) {
      snprintf(why, why_len, "module %u fragments do not cover its slice", k);
      return -1;
    }
    if ((uint64_t)m->slice_base + m->slice_length > total) {
      snprintf(why, why_len, "module %u slice lies outside the program's counters", k);
      return -1;
    }
  }
  /* Every fragment exactly once, program-wide. */
  for (uint32_t a = 0; a < module_count; a++)
    for (uint32_t f = 0; f < modules[a]->fragment_count; f++)
      for (uint32_t b = a; b < module_count; b++)
        for (uint32_t g = (b == a ? f + 1 : 0); g < modules[b]->fragment_count; g++)
          if (strcmp(modules[a]->fragments[f].fragment_id, modules[b]->fragments[g].fragment_id) == 0) {
            snprintf(why, why_len, "a fragment is registered more than once");
            return -1;
          }
  /* The module slices tile 0..total: each lies inside it (checked above),
     no two nonempty slices overlap, and their lengths add up to it. */
  uint64_t sum = 0;
  for (uint32_t a = 0; a < module_count; a++) {
    const struct __sv0cov_module *x = modules[a];
    sum += x->slice_length;
    for (uint32_t b = a + 1; b < module_count; b++) {
      const struct __sv0cov_module *y = modules[b];
      if (x == y) {
        snprintf(why, why_len, "a module is registered more than once");
        return -1;
      }
      if (x->slice_length > 0 && y->slice_length > 0 &&
          (uint64_t)x->slice_base < (uint64_t)y->slice_base + y->slice_length &&
          (uint64_t)y->slice_base < (uint64_t)x->slice_base + x->slice_length) {
        snprintf(why, why_len, "modules %u and %u have overlapping slices", a, b);
        return -1;
      }
    }
  }
  if (sum != total) {
    snprintf(why, why_len, "the module slices do not cover the program's counters exactly once");
    return -1;
  }
  /* A zero-length fragment owns no counter and sits at the base of a
     positive slice or at the total count (SPEC 16.3.3; CV-206). */
  for (uint32_t a = 0; a < module_count; a++)
    for (uint32_t f = 0; f < modules[a]->fragment_count; f++) {
      const struct __sv0cov_fragment *z = &modules[a]->fragments[f];
      if (z->slice_length != 0 || z->slice_base == total)
        continue;
      int placed = 0;
      for (uint32_t b = 0; b < module_count && !placed; b++)
        for (uint32_t g = 0; g < modules[b]->fragment_count; g++)
          if (modules[b]->fragments[g].slice_length > 0 && modules[b]->fragments[g].slice_base == z->slice_base) {
            placed = 1;
            break;
          }
      if (!placed) {
        snprintf(why, why_len, "module %u fragment %u is empty but not at a slice boundary", a, f);
        return -1;
      }
    }
  return 0;
}

/* ── entropy ───────────────────────────────────────────────────────────── */

static int rt_decode_run_id(const char *s, uint8_t out[16]);

static int rt_entropy(uint8_t out[16]) {
#ifdef SV0COV_RT_TESTING
  /* CV-116 byte parity: a fixture-supplied profile ID. */
  const char *fixed = getenv("SV0COVRT_TEST_PROFILE_ID");
  if (fixed != NULL)
    return rt_decode_run_id(fixed, out) ? 0 : -1;
  const char *force = getenv("SV0COVRT_TEST_ENTROPY");
  if (force != NULL && strcmp(force, "fail") == 0)
    return -1;
  if (force != NULL && strcmp(force, "zero") == 0) {
    memset(out, 0, 16);
    return 0;
  }
#endif
  return getentropy(out, 16);
}

/* ── flush and publication ─────────────────────────────────────────────── */

/* CRC32C (reflected Castagnoli, polynomial 0x82f63b78) slicing-by-4 tables,
   written out so no init loop runs at exit (CV-428: the split build compiles
   this part at -O0). rt_crc_table[0][i] is i run through eight reflected
   shift steps; rt_crc_table[j][i] = (rt_crc_table[j-1][i] >> 8) ^
   rt_crc_table[0][rt_crc_table[j-1][i] & 0xff]. */
static const uint32_t rt_crc_table[4][256] = {
    {
     0x00000000u, 0xf26b8303u, 0xe13b70f7u, 0x1350f3f4u, 0xc79a971fu, 0x35f1141cu,
     0x26a1e7e8u, 0xd4ca64ebu, 0x8ad958cfu, 0x78b2dbccu, 0x6be22838u, 0x9989ab3bu,
     0x4d43cfd0u, 0xbf284cd3u, 0xac78bf27u, 0x5e133c24u, 0x105ec76fu, 0xe235446cu,
     0xf165b798u, 0x030e349bu, 0xd7c45070u, 0x25afd373u, 0x36ff2087u, 0xc494a384u,
     0x9a879fa0u, 0x68ec1ca3u, 0x7bbcef57u, 0x89d76c54u, 0x5d1d08bfu, 0xaf768bbcu,
     0xbc267848u, 0x4e4dfb4bu, 0x20bd8edeu, 0xd2d60dddu, 0xc186fe29u, 0x33ed7d2au,
     0xe72719c1u, 0x154c9ac2u, 0x061c6936u, 0xf477ea35u, 0xaa64d611u, 0x580f5512u,
     0x4b5fa6e6u, 0xb93425e5u, 0x6dfe410eu, 0x9f95c20du, 0x8cc531f9u, 0x7eaeb2fau,
     0x30e349b1u, 0xc288cab2u, 0xd1d83946u, 0x23b3ba45u, 0xf779deaeu, 0x05125dadu,
     0x1642ae59u, 0xe4292d5au, 0xba3a117eu, 0x4851927du, 0x5b016189u, 0xa96ae28au,
     0x7da08661u, 0x8fcb0562u, 0x9c9bf696u, 0x6ef07595u, 0x417b1dbcu, 0xb3109ebfu,
     0xa0406d4bu, 0x522bee48u, 0x86e18aa3u, 0x748a09a0u, 0x67dafa54u, 0x95b17957u,
     0xcba24573u, 0x39c9c670u, 0x2a993584u, 0xd8f2b687u, 0x0c38d26cu, 0xfe53516fu,
     0xed03a29bu, 0x1f682198u, 0x5125dad3u, 0xa34e59d0u, 0xb01eaa24u, 0x42752927u,
     0x96bf4dccu, 0x64d4cecfu, 0x77843d3bu, 0x85efbe38u, 0xdbfc821cu, 0x2997011fu,
     0x3ac7f2ebu, 0xc8ac71e8u, 0x1c661503u, 0xee0d9600u, 0xfd5d65f4u, 0x0f36e6f7u,
     0x61c69362u, 0x93ad1061u, 0x80fde395u, 0x72966096u, 0xa65c047du, 0x5437877eu,
     0x4767748au, 0xb50cf789u, 0xeb1fcbadu, 0x197448aeu, 0x0a24bb5au, 0xf84f3859u,
     0x2c855cb2u, 0xdeeedfb1u, 0xcdbe2c45u, 0x3fd5af46u, 0x7198540du, 0x83f3d70eu,
     0x90a324fau, 0x62c8a7f9u, 0xb602c312u, 0x44694011u, 0x5739b3e5u, 0xa55230e6u,
     0xfb410cc2u, 0x092a8fc1u, 0x1a7a7c35u, 0xe811ff36u, 0x3cdb9bddu, 0xceb018deu,
     0xdde0eb2au, 0x2f8b6829u, 0x82f63b78u, 0x709db87bu, 0x63cd4b8fu, 0x91a6c88cu,
     0x456cac67u, 0xb7072f64u, 0xa457dc90u, 0x563c5f93u, 0x082f63b7u, 0xfa44e0b4u,
     0xe9141340u, 0x1b7f9043u, 0xcfb5f4a8u, 0x3dde77abu, 0x2e8e845fu, 0xdce5075cu,
     0x92a8fc17u, 0x60c37f14u, 0x73938ce0u, 0x81f80fe3u, 0x55326b08u, 0xa759e80bu,
     0xb4091bffu, 0x466298fcu, 0x1871a4d8u, 0xea1a27dbu, 0xf94ad42fu, 0x0b21572cu,
     0xdfeb33c7u, 0x2d80b0c4u, 0x3ed04330u, 0xccbbc033u, 0xa24bb5a6u, 0x502036a5u,
     0x4370c551u, 0xb11b4652u, 0x65d122b9u, 0x97baa1bau, 0x84ea524eu, 0x7681d14du,
     0x2892ed69u, 0xdaf96e6au, 0xc9a99d9eu, 0x3bc21e9du, 0xef087a76u, 0x1d63f975u,
     0x0e330a81u, 0xfc588982u, 0xb21572c9u, 0x407ef1cau, 0x532e023eu, 0xa145813du,
     0x758fe5d6u, 0x87e466d5u, 0x94b49521u, 0x66df1622u, 0x38cc2a06u, 0xcaa7a905u,
     0xd9f75af1u, 0x2b9cd9f2u, 0xff56bd19u, 0x0d3d3e1au, 0x1e6dcdeeu, 0xec064eedu,
     0xc38d26c4u, 0x31e6a5c7u, 0x22b65633u, 0xd0ddd530u, 0x0417b1dbu, 0xf67c32d8u,
     0xe52cc12cu, 0x1747422fu, 0x49547e0bu, 0xbb3ffd08u, 0xa86f0efcu, 0x5a048dffu,
     0x8ecee914u, 0x7ca56a17u, 0x6ff599e3u, 0x9d9e1ae0u, 0xd3d3e1abu, 0x21b862a8u,
     0x32e8915cu, 0xc083125fu, 0x144976b4u, 0xe622f5b7u, 0xf5720643u, 0x07198540u,
     0x590ab964u, 0xab613a67u, 0xb831c993u, 0x4a5a4a90u, 0x9e902e7bu, 0x6cfbad78u,
     0x7fab5e8cu, 0x8dc0dd8fu, 0xe330a81au, 0x115b2b19u, 0x020bd8edu, 0xf0605beeu,
     0x24aa3f05u, 0xd6c1bc06u, 0xc5914ff2u, 0x37faccf1u, 0x69e9f0d5u, 0x9b8273d6u,
     0x88d28022u, 0x7ab90321u, 0xae7367cau, 0x5c18e4c9u, 0x4f48173du, 0xbd23943eu,
     0xf36e6f75u, 0x0105ec76u, 0x12551f82u, 0xe03e9c81u, 0x34f4f86au, 0xc69f7b69u,
     0xd5cf889du, 0x27a40b9eu, 0x79b737bau, 0x8bdcb4b9u, 0x988c474du, 0x6ae7c44eu,
     0xbe2da0a5u, 0x4c4623a6u, 0x5f16d052u, 0xad7d5351u},
    {
     0x00000000u, 0x13a29877u, 0x274530eeu, 0x34e7a899u, 0x4e8a61dcu, 0x5d28f9abu,
     0x69cf5132u, 0x7a6dc945u, 0x9d14c3b8u, 0x8eb65bcfu, 0xba51f356u, 0xa9f36b21u,
     0xd39ea264u, 0xc03c3a13u, 0xf4db928au, 0xe7790afdu, 0x3fc5f181u, 0x2c6769f6u,
     0x1880c16fu, 0x0b225918u, 0x714f905du, 0x62ed082au, 0x560aa0b3u, 0x45a838c4u,
     0xa2d13239u, 0xb173aa4eu, 0x859402d7u, 0x96369aa0u, 0xec5b53e5u, 0xfff9cb92u,
     0xcb1e630bu, 0xd8bcfb7cu, 0x7f8be302u, 0x6c297b75u, 0x58ced3ecu, 0x4b6c4b9bu,
     0x310182deu, 0x22a31aa9u, 0x1644b230u, 0x05e62a47u, 0xe29f20bau, 0xf13db8cdu,
     0xc5da1054u, 0xd6788823u, 0xac154166u, 0xbfb7d911u, 0x8b507188u, 0x98f2e9ffu,
     0x404e1283u, 0x53ec8af4u, 0x670b226du, 0x74a9ba1au, 0x0ec4735fu, 0x1d66eb28u,
     0x298143b1u, 0x3a23dbc6u, 0xdd5ad13bu, 0xcef8494cu, 0xfa1fe1d5u, 0xe9bd79a2u,
     0x93d0b0e7u, 0x80722890u, 0xb4958009u, 0xa737187eu, 0xff17c604u, 0xecb55e73u,
     0xd852f6eau, 0xcbf06e9du, 0xb19da7d8u, 0xa23f3fafu, 0x96d89736u, 0x857a0f41u,
     0x620305bcu, 0x71a19dcbu, 0x45463552u, 0x56e4ad25u, 0x2c896460u, 0x3f2bfc17u,
     0x0bcc548eu, 0x186eccf9u, 0xc0d23785u, 0xd370aff2u, 0xe797076bu, 0xf4359f1cu,
     0x8e585659u, 0x9dface2eu, 0xa91d66b7u, 0xbabffec0u, 0x5dc6f43du, 0x4e646c4au,
     0x7a83c4d3u, 0x69215ca4u, 0x134c95e1u, 0x00ee0d96u, 0x3409a50fu, 0x27ab3d78u,
     0x809c2506u, 0x933ebd71u, 0xa7d915e8u, 0xb47b8d9fu, 0xce1644dau, 0xddb4dcadu,
     0xe9537434u, 0xfaf1ec43u, 0x1d88e6beu, 0x0e2a7ec9u, 0x3acdd650u, 0x296f4e27u,
     0x53028762u, 0x40a01f15u, 0x7447b78cu, 0x67e52ffbu, 0xbf59d487u, 0xacfb4cf0u,
     0x981ce469u, 0x8bbe7c1eu, 0xf1d3b55bu, 0xe2712d2cu, 0xd69685b5u, 0xc5341dc2u,
     0x224d173fu, 0x31ef8f48u, 0x050827d1u, 0x16aabfa6u, 0x6cc776e3u, 0x7f65ee94u,
     0x4b82460du, 0x5820de7au, 0xfbc3faf9u, 0xe861628eu, 0xdc86ca17u, 0xcf245260u,
     0xb5499b25u, 0xa6eb0352u, 0x920cabcbu, 0x81ae33bcu, 0x66d73941u, 0x7575a136u,
     0x419209afu, 0x523091d8u, 0x285d589du, 0x3bffc0eau, 0x0f186873u, 0x1cbaf004u,
     0xc4060b78u, 0xd7a4930fu, 0xe3433b96u, 0xf0e1a3e1u, 0x8a8c6aa4u, 0x992ef2d3u,
     0xadc95a4au, 0xbe6bc23du, 0x5912c8c0u, 0x4ab050b7u, 0x7e57f82eu, 0x6df56059u,
     0x1798a91cu, 0x043a316bu, 0x30dd99f2u, 0x237f0185u, 0x844819fbu, 0x97ea818cu,
     0xa30d2915u, 0xb0afb162u, 0xcac27827u, 0xd960e050u, 0xed8748c9u, 0xfe25d0beu,
     0x195cda43u, 0x0afe4234u, 0x3e19eaadu, 0x2dbb72dau, 0x57d6bb9fu, 0x447423e8u,
     0x70938b71u, 0x63311306u, 0xbb8de87au, 0xa82f700du, 0x9cc8d894u, 0x8f6a40e3u,
     0xf50789a6u, 0xe6a511d1u, 0xd242b948u, 0xc1e0213fu, 0x26992bc2u, 0x353bb3b5u,
     0x01dc1b2cu, 0x127e835bu, 0x68134a1eu, 0x7bb1d269u, 0x4f567af0u, 0x5cf4e287u,
     0x04d43cfdu, 0x1776a48au, 0x23910c13u, 0x30339464u, 0x4a5e5d21u, 0x59fcc556u,
     0x6d1b6dcfu, 0x7eb9f5b8u, 0x99c0ff45u, 0x8a626732u, 0xbe85cfabu, 0xad2757dcu,
     0xd74a9e99u, 0xc4e806eeu, 0xf00fae77u, 0xe3ad3600u, 0x3b11cd7cu, 0x28b3550bu,
     0x1c54fd92u, 0x0ff665e5u, 0x759baca0u, 0x663934d7u, 0x52de9c4eu, 0x417c0439u,
     0xa6050ec4u, 0xb5a796b3u, 0x81403e2au, 0x92e2a65du, 0xe88f6f18u, 0xfb2df76fu,
     0xcfca5ff6u, 0xdc68c781u, 0x7b5fdfffu, 0x68fd4788u, 0x5c1aef11u, 0x4fb87766u,
     0x35d5be23u, 0x26772654u, 0x12908ecdu, 0x013216bau, 0xe64b1c47u, 0xf5e98430u,
     0xc10e2ca9u, 0xd2acb4deu, 0xa8c17d9bu, 0xbb63e5ecu, 0x8f844d75u, 0x9c26d502u,
     0x449a2e7eu, 0x5738b609u, 0x63df1e90u, 0x707d86e7u, 0x0a104fa2u, 0x19b2d7d5u,
     0x2d557f4cu, 0x3ef7e73bu, 0xd98eedc6u, 0xca2c75b1u, 0xfecbdd28u, 0xed69455fu,
     0x97048c1au, 0x84a6146du, 0xb041bcf4u, 0xa3e32483u},
    {
     0x00000000u, 0xa541927eu, 0x4f6f520du, 0xea2ec073u, 0x9edea41au, 0x3b9f3664u,
     0xd1b1f617u, 0x74f06469u, 0x38513ec5u, 0x9d10acbbu, 0x773e6cc8u, 0xd27ffeb6u,
     0xa68f9adfu, 0x03ce08a1u, 0xe9e0c8d2u, 0x4ca15aacu, 0x70a27d8au, 0xd5e3eff4u,
     0x3fcd2f87u, 0x9a8cbdf9u, 0xee7cd990u, 0x4b3d4beeu, 0xa1138b9du, 0x045219e3u,
     0x48f3434fu, 0xedb2d131u, 0x079c1142u, 0xa2dd833cu, 0xd62de755u, 0x736c752bu,
     0x9942b558u, 0x3c032726u, 0xe144fb14u, 0x4405696au, 0xae2ba919u, 0x0b6a3b67u,
     0x7f9a5f0eu, 0xdadbcd70u, 0x30f50d03u, 0x95b49f7du, 0xd915c5d1u, 0x7c5457afu,
     0x967a97dcu, 0x333b05a2u, 0x47cb61cbu, 0xe28af3b5u, 0x08a433c6u, 0xade5a1b8u,
     0x91e6869eu, 0x34a714e0u, 0xde89d493u, 0x7bc846edu, 0x0f382284u, 0xaa79b0fau,
     0x40577089u, 0xe516e2f7u, 0xa9b7b85bu, 0x0cf62a25u, 0xe6d8ea56u, 0x43997828u,
     0x37691c41u, 0x92288e3fu, 0x78064e4cu, 0xdd47dc32u, 0xc76580d9u, 0x622412a7u,
     0x880ad2d4u, 0x2d4b40aau, 0x59bb24c3u, 0xfcfab6bdu, 0x16d476ceu, 0xb395e4b0u,
     0xff34be1cu, 0x5a752c62u, 0xb05bec11u, 0x151a7e6fu, 0x61ea1a06u, 0xc4ab8878u,
     0x2e85480bu, 0x8bc4da75u, 0xb7c7fd53u, 0x12866f2du, 0xf8a8af5eu, 0x5de93d20u,
     0x29195949u, 0x8c58cb37u, 0x66760b44u, 0xc337993au, 0x8f96c396u, 0x2ad751e8u,
     0xc0f9919bu, 0x65b803e5u, 0x1148678cu, 0xb409f5f2u, 0x5e273581u, 0xfb66a7ffu,
     0x26217bcdu, 0x8360e9b3u, 0x694e29c0u, 0xcc0fbbbeu, 0xb8ffdfd7u, 0x1dbe4da9u,
     0xf7908ddau, 0x52d11fa4u, 0x1e704508u, 0xbb31d776u, 0x511f1705u, 0xf45e857bu,
     0x80aee112u, 0x25ef736cu, 0xcfc1b31fu, 0x6a802161u, 0x56830647u, 0xf3c29439u,
     0x19ec544au, 0xbcadc634u, 0xc85da25du, 0x6d1c3023u, 0x8732f050u, 0x2273622eu,
     0x6ed23882u, 0xcb93aafcu, 0x21bd6a8fu, 0x84fcf8f1u, 0xf00c9c98u, 0x554d0ee6u,
     0xbf63ce95u, 0x1a225cebu, 0x8b277743u, 0x2e66e53du, 0xc448254eu, 0x6109b730u,
     0x15f9d359u, 0xb0b84127u, 0x5a968154u, 0xffd7132au, 0xb3764986u, 0x1637dbf8u,
     0xfc191b8bu, 0x595889f5u, 0x2da8ed9cu, 0x88e97fe2u, 0x62c7bf91u, 0xc7862defu,
     0xfb850ac9u, 0x5ec498b7u, 0xb4ea58c4u, 0x11abcabau, 0x655baed3u, 0xc01a3cadu,
     0x2a34fcdeu, 0x8f756ea0u, 0xc3d4340cu, 0x6695a672u, 0x8cbb6601u, 0x29faf47fu,
     0x5d0a9016u, 0xf84b0268u, 0x1265c21bu, 0xb7245065u, 0x6a638c57u, 0xcf221e29u,
     0x250cde5au, 0x804d4c24u, 0xf4bd284du, 0x51fcba33u, 0xbbd27a40u, 0x1e93e83eu,
     0x5232b292u, 0xf77320ecu, 0x1d5de09fu, 0xb81c72e1u, 0xccec1688u, 0x69ad84f6u,
     0x83834485u, 0x26c2d6fbu, 0x1ac1f1ddu, 0xbf8063a3u, 0x55aea3d0u, 0xf0ef31aeu,
     0x841f55c7u, 0x215ec7b9u, 0xcb7007cau, 0x6e3195b4u, 0x2290cf18u, 0x87d15d66u,
     0x6dff9d15u, 0xc8be0f6bu, 0xbc4e6b02u, 0x190ff97cu, 0xf321390fu, 0x5660ab71u,
     0x4c42f79au, 0xe90365e4u, 0x032da597u, 0xa66c37e9u, 0xd29c5380u, 0x77ddc1feu,
     0x9df3018du, 0x38b293f3u, 0x7413c95fu, 0xd1525b21u, 0x3b7c9b52u, 0x9e3d092cu,
     0xeacd6d45u, 0x4f8cff3bu, 0xa5a23f48u, 0x00e3ad36u, 0x3ce08a10u, 0x99a1186eu,
     0x738fd81du, 0xd6ce4a63u, 0xa23e2e0au, 0x077fbc74u, 0xed517c07u, 0x4810ee79u,
     0x04b1b4d5u, 0xa1f026abu, 0x4bdee6d8u, 0xee9f74a6u, 0x9a6f10cfu, 0x3f2e82b1u,
     0xd50042c2u, 0x7041d0bcu, 0xad060c8eu, 0x08479ef0u, 0xe2695e83u, 0x4728ccfdu,
     0x33d8a894u, 0x96993aeau, 0x7cb7fa99u, 0xd9f668e7u, 0x9557324bu, 0x3016a035u,
     0xda386046u, 0x7f79f238u, 0x0b899651u, 0xaec8042fu, 0x44e6c45cu, 0xe1a75622u,
     0xdda47104u, 0x78e5e37au, 0x92cb2309u, 0x378ab177u, 0x437ad51eu, 0xe63b4760u,
     0x0c158713u, 0xa954156du, 0xe5f54fc1u, 0x40b4ddbfu, 0xaa9a1dccu, 0x0fdb8fb2u,
     0x7b2bebdbu, 0xde6a79a5u, 0x3444b9d6u, 0x91052ba8u},
    {
     0x00000000u, 0xdd45aab8u, 0xbf672381u, 0x62228939u, 0x7b2231f3u, 0xa6679b4bu,
     0xc4451272u, 0x1900b8cau, 0xf64463e6u, 0x2b01c95eu, 0x49234067u, 0x9466eadfu,
     0x8d665215u, 0x5023f8adu, 0x32017194u, 0xef44db2cu, 0xe964b13du, 0x34211b85u,
     0x560392bcu, 0x8b463804u, 0x924680ceu, 0x4f032a76u, 0x2d21a34fu, 0xf06409f7u,
     0x1f20d2dbu, 0xc2657863u, 0xa047f15au, 0x7d025be2u, 0x6402e328u, 0xb9474990u,
     0xdb65c0a9u, 0x06206a11u, 0xd725148bu, 0x0a60be33u, 0x6842370au, 0xb5079db2u,
     0xac072578u, 0x71428fc0u, 0x136006f9u, 0xce25ac41u, 0x2161776du, 0xfc24ddd5u,
     0x9e0654ecu, 0x4343fe54u, 0x5a43469eu, 0x8706ec26u, 0xe524651fu, 0x3861cfa7u,
     0x3e41a5b6u, 0xe3040f0eu, 0x81268637u, 0x5c632c8fu, 0x45639445u, 0x98263efdu,
     0xfa04b7c4u, 0x27411d7cu, 0xc805c650u, 0x15406ce8u, 0x7762e5d1u, 0xaa274f69u,
     0xb327f7a3u, 0x6e625d1bu, 0x0c40d422u, 0xd1057e9au, 0xaba65fe7u, 0x76e3f55fu,
     0x14c17c66u, 0xc984d6deu, 0xd0846e14u, 0x0dc1c4acu, 0x6fe34d95u, 0xb2a6e72du,
     0x5de23c01u, 0x80a796b9u, 0xe2851f80u, 0x3fc0b538u, 0x26c00df2u, 0xfb85a74au,
     0x99a72e73u, 0x44e284cbu, 0x42c2eedau, 0x9f874462u, 0xfda5cd5bu, 0x20e067e3u,
     0x39e0df29u, 0xe4a57591u, 0x8687fca8u, 0x5bc25610u, 0xb4868d3cu, 0x69c32784u,
     0x0be1aebdu, 0xd6a40405u, 0xcfa4bccfu, 0x12e11677u, 0x70c39f4eu, 0xad8635f6u,
     0x7c834b6cu, 0xa1c6e1d4u, 0xc3e468edu, 0x1ea1c255u, 0x07a17a9fu, 0xdae4d027u,
     0xb8c6591eu, 0x6583f3a6u, 0x8ac7288au, 0x57828232u, 0x35a00b0bu, 0xe8e5a1b3u,
     0xf1e51979u, 0x2ca0b3c1u, 0x4e823af8u, 0x93c79040u, 0x95e7fa51u, 0x48a250e9u,
     0x2a80d9d0u, 0xf7c57368u, 0xeec5cba2u, 0x3380611au, 0x51a2e823u, 0x8ce7429bu,
     0x63a399b7u, 0xbee6330fu, 0xdcc4ba36u, 0x0181108eu, 0x1881a844u, 0xc5c402fcu,
     0xa7e68bc5u, 0x7aa3217du, 0x52a0c93fu, 0x8fe56387u, 0xedc7eabeu, 0x30824006u,
     0x2982f8ccu, 0xf4c75274u, 0x96e5db4du, 0x4ba071f5u, 0xa4e4aad9u, 0x79a10061u,
     0x1b838958u, 0xc6c623e0u, 0xdfc69b2au, 0x02833192u, 0x60a1b8abu, 0xbde41213u,
     0xbbc47802u, 0x6681d2bau, 0x04a35b83u, 0xd9e6f13bu, 0xc0e649f1u, 0x1da3e349u,
     0x7f816a70u, 0xa2c4c0c8u, 0x4d801be4u, 0x90c5b15cu, 0xf2e73865u, 0x2fa292ddu,
     0x36a22a17u, 0xebe780afu, 0x89c50996u, 0x5480a32eu, 0x8585ddb4u, 0x58c0770cu,
     0x3ae2fe35u, 0xe7a7548du, 0xfea7ec47u, 0x23e246ffu, 0x41c0cfc6u, 0x9c85657eu,
     0x73c1be52u, 0xae8414eau, 0xcca69dd3u, 0x11e3376bu, 0x08e38fa1u, 0xd5a62519u,
     0xb784ac20u, 0x6ac10698u, 0x6ce16c89u, 0xb1a4c631u, 0xd3864f08u, 0x0ec3e5b0u,
     0x17c35d7au, 0xca86f7c2u, 0xa8a47efbu, 0x75e1d443u, 0x9aa50f6fu, 0x47e0a5d7u,
     0x25c22ceeu, 0xf8878656u, 0xe1873e9cu, 0x3cc29424u, 0x5ee01d1du, 0x83a5b7a5u,
     0xf90696d8u, 0x24433c60u, 0x4661b559u, 0x9b241fe1u, 0x8224a72bu, 0x5f610d93u,
     0x3d4384aau, 0xe0062e12u, 0x0f42f53eu, 0xd2075f86u, 0xb025d6bfu, 0x6d607c07u,
     0x7460c4cdu, 0xa9256e75u, 0xcb07e74cu, 0x16424df4u, 0x106227e5u, 0xcd278d5du,
     0xaf050464u, 0x7240aedcu, 0x6b401616u, 0xb605bcaeu, 0xd4273597u, 0x09629f2fu,
     0xe6264403u, 0x3b63eebbu, 0x59416782u, 0x8404cd3au, 0x9d0475f0u, 0x4041df48u,
     0x22635671u, 0xff26fcc9u, 0x2e238253u, 0xf36628ebu, 0x9144a1d2u, 0x4c010b6au,
     0x5501b3a0u, 0x88441918u, 0xea669021u, 0x37233a99u, 0xd867e1b5u, 0x05224b0du,
     0x6700c234u, 0xba45688cu, 0xa345d046u, 0x7e007afeu, 0x1c22f3c7u, 0xc167597fu,
     0xc747336eu, 0x1a0299d6u, 0x782010efu, 0xa565ba57u, 0xbc65029du, 0x6120a825u,
     0x0302211cu, 0xde478ba4u, 0x31035088u, 0xec46fa30u, 0x8e647309u, 0x5321d9b1u,
     0x4a21617bu, 0x9764cbc3u, 0xf54642fau, 0x2803e842u}};

/* Buffered writer with a running CRC32C (reflected Castagnoli; the state
   starts at 0xffffffff and is inverted once at the end). */
struct rt_out {
  int fd;
  int failed;
  uint32_t crc;
  size_t used;
  unsigned char buf[65536];
};

static void rt_out_flush(struct rt_out *o) {
  size_t off = 0;
  while (off < o->used && !o->failed) {
    ssize_t w = write(o->fd, o->buf + off, o->used - off);
    if (w < 0 && errno == EINTR)
      continue;
    if (w <= 0)
      o->failed = 1;
    else
      off += (size_t)w;
  }
  o->used = 0;
}

/* Chunked so the buffer check runs once per chunk and the CRC stays in a
   local: this runs once per counter at exit, at -O0 in the split build. */
static void rt_out_bytes(struct rt_out *o, const void *data, size_t n, int in_crc) {
  const unsigned char *p = data;
  while (n > 0) {
    if (o->used == sizeof o->buf)
      rt_out_flush(o);
    size_t k = sizeof o->buf - o->used;
    if (k > n)
      k = n;
    if (in_crc) {
      uint32_t crc = o->crc;
      size_t i = 0;
      for (; i + 4 <= k; i += 4) {
        crc ^= (uint32_t)p[i] | (uint32_t)p[i + 1] << 8 | (uint32_t)p[i + 2] << 16 | (uint32_t)p[i + 3] << 24;
        crc = rt_crc_table[3][crc & 0xffu] ^ rt_crc_table[2][(crc >> 8) & 0xffu] ^
              rt_crc_table[1][(crc >> 16) & 0xffu] ^ rt_crc_table[0][crc >> 24];
      }
      for (; i < k; i++)
        crc = (crc >> 8) ^ rt_crc_table[0][(crc ^ p[i]) & 0xffu];
      o->crc = crc;
    }
    memcpy(o->buf + o->used, p, k);
    o->used += k;
    p += k;
    n -= k;
  }
}

static void rt_out_u32(struct rt_out *o, uint32_t v) {
  unsigned char b[4] = {(unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16),
                        (unsigned char)(v >> 24)};
  rt_out_bytes(o, b, 4, 1);
}

static void rt_out_u64(struct rt_out *o, uint64_t v) {
  unsigned char b[8] = {(unsigned char)v,         (unsigned char)(v >> 8),  (unsigned char)(v >> 16),
                        (unsigned char)(v >> 24), (unsigned char)(v >> 32), (unsigned char)(v >> 40),
                        (unsigned char)(v >> 48), (unsigned char)(v >> 56)};
  rt_out_bytes(o, b, 8, 1);
}

/* One (u32 index, u64 count) pair in a single write: the flush writes one
   per nonzero counter, at -O0 in the split build (CV-428). */
static void rt_out_pair(struct rt_out *o, uint32_t i, uint64_t c) {
  unsigned char b[12] = {(unsigned char)i,         (unsigned char)(i >> 8),  (unsigned char)(i >> 16),
                         (unsigned char)(i >> 24), (unsigned char)c,         (unsigned char)(c >> 8),
                         (unsigned char)(c >> 16), (unsigned char)(c >> 24), (unsigned char)(c >> 32),
                         (unsigned char)(c >> 40), (unsigned char)(c >> 48), (unsigned char)(c >> 56)};
  rt_out_bytes(o, b, 12, 1);
}

static void rt_hex(char *out, const uint8_t *b, size_t n) {
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[2 * i] = digits[b[i] >> 4];
    out[2 * i + 1] = digits[b[i] & 15];
  }
  out[2 * n] = '\0';
}

/* Commit tmp as dst only if dst does not exist. 0, or -1 with errno. */
static int rt_publish_noreplace(const char *tmp, const char *dst) {
#if defined(__APPLE__)
  if (renamex_np(tmp, dst, RENAME_EXCL) == 0)
    return 0;
  if (errno != ENOTSUP && errno != EINVAL)
    return -1;
#elif defined(__linux__) && defined(RENAME_NOREPLACE)
  if (renameat2(AT_FDCWD, tmp, AT_FDCWD, dst, RENAME_NOREPLACE) == 0)
    return 0;
  if (errno != ENOSYS && errno != EINVAL && errno != ENOTSUP)
    return -1;
#endif
  /* link() never replaces an existing name. */
  if (link(tmp, dst) != 0)
    return -1;
  unlink(tmp);
  return 0;
}

/* Publication failed: say why; required mode turns it into status 1. */
static void rt_unpublished(const char *code, const char *title, const char *detail) {
  rt_diag(code, title, detail);
  if (rt.required) {
    fprintf(stderr, "sv0cov: coverage is required (SV0COV_REQUIRED=1); failing the process\n");
    /* _exit skips the stdio flush that follows the exit handlers: write out
       what the program already printed, then fail. */
    fflush(NULL);
    _exit(1);
  }
}

static void rt_fork_prepare(void);
static void rt_fork_child(void);

static void rt_flush(void) {
  if (getpid() != rt.pid) {
    /* A forked child must not publish the counters it inherited. */
    rt_unpublished("COV2120", "unsupported process lifecycle",
                   "a forked process image does not publish its parent's counters");
    return;
  }
  if (atomic_load_explicit(&rt.unresolved, memory_order_acquire) != 0) {
    rt_unpublished("COV2120", "unsupported process lifecycle",
                   "an unmanaged fork left this process image's coverage unresolved; no complete profile");
    return;
  }
  int active = SV0COV_RT_STATE_ACTIVE;
  if (!atomic_compare_exchange_strong_explicit(&rt.state, &active, SV0COV_RT_STATE_FLUSHING, memory_order_acq_rel,
                                               memory_order_acquire)) {
    rt_unpublished("COV2011", "raw profile incomplete",
                   "a coverage hit named an unregistered counter; the counts are not trustworthy");
    return;
  }
  /* Pass 1: size. */
  uint32_t n = rt.count;
  uint32_t pairs = 0;
  int saturated = 0;
  for (uint32_t i = 0; i < n; i++) {
    uint64_t c = atomic_load_explicit(&rt.counters[i], memory_order_relaxed);
    pairs += c != 0;
    saturated |= c == UINT64_MAX;
  }
  uint32_t words = saturated ? (uint32_t)(((uint64_t)n + 63) / 64) : 0;
  /* The encoded length (SPEC 16.4), in 64-bit arithmetic that cannot
     overflow for 32-bit counts: refuse an over-tier profile before any file
     exists (COV-FMT-023). */
  uint64_t encoded = 84u + (uint64_t)(rt.context_len > 0 ? rt.context_len : 0) + 4u + 12u * (uint64_t)pairs + 4u +
                     8u * (uint64_t)words + 8u + 4u;
  if (encoded > rt_tier_max_bytes) {
    char detail[160];
    snprintf(detail, sizeof detail, "the profile would be %llu bytes; the %s raw-profile tier allows %llu",
             (unsigned long long)encoded, rt_tier_name(), (unsigned long long)rt_tier_max_bytes);
    rt_unpublished("COV6001", "resource limit exceeded", detail);
    return;
  }
  uint64_t *bitmap = NULL;
  if (words > 0 && (bitmap = calloc(words, sizeof(uint64_t))) == NULL) {
    rt_unpublished("COV2011", "raw profile incomplete", "out of memory for the overflow bitmap");
    return;
  }

  char name[32 * 2 + 1 + 32 + 16];
  char run_hex[33], profile_hex[33];
  rt_hex(run_hex, rt.run_id, 16);
  rt_hex(profile_hex, rt.profile_id, 16);
  snprintf(name, sizeof name, "%s-%s.sv0profraw", run_hex, profile_hex);
  size_t dlen = strlen(rt.profile_dir);
  size_t dst_size = dlen + 1 + strlen(name) + 1;
  size_t tmp_size = dlen + 2 + strlen(name) + 16;
  char *dst = malloc(dst_size);
  char *tmp = malloc(tmp_size);
  struct rt_out *o = malloc(sizeof *o);
  if (dst == NULL || tmp == NULL || o == NULL) {
    free(bitmap), free(dst), free(tmp), free(o);
    rt_unpublished("COV2011", "raw profile incomplete", "out of memory preparing the profile");
    return;
  }
  snprintf(dst, dst_size, "%s/%s", rt.profile_dir, name);
  snprintf(tmp, tmp_size, "%s/.%s.tmp-XXXXXX", rt.profile_dir, name);
  int fd = mkstemp(tmp); /* mode 0600, unpredictable name */
  if (fd < 0) {
    free(bitmap), free(dst), free(tmp), free(o);
    rt_unpublished("COV2010", "raw profile unavailable", "cannot create a temporary file in SV0COV_PROFILE_DIR");
    return;
  }
  fchmod(fd, 0600);

#ifdef SV0COV_RT_TESTING
  /* CV-422: a hit between the passes, deterministically. */
  if (sv0cov_rt_test_flush_hook != NULL)
    sv0cov_rt_test_flush_hook();
#endif

  /* Pass 2: write. */
  o->fd = fd, o->failed = 0, o->crc = 0xffffffffu, o->used = 0;
  uint32_t flags = 0x04u; /* BACKEND_NATIVE */
#ifdef SV0COV_RT_TESTING
  /* CV-116 byte parity against the VM goldens' flag variants. */
  const char *backend = getenv("SV0COVRT_TEST_BACKEND");
  if (backend != NULL && strcmp(backend, "vm-v1") == 0)
    flags = 0x08u;
  if (backend != NULL && strcmp(backend, "vm-v2") == 0)
    flags = 0x10u;
#endif
  if (rt.context_len >= 0)
    flags |= 0x01u; /* CONTEXT_PRESENT */
  if (saturated)
    flags |= 0x02u; /* OVERFLOW_PRESENT */
  rt_out_bytes(o, "SV0PRF\0\0", 8, 1);
  rt_out_bytes(o, "\x01\x00\x00\x00", 4, 1); /* major 1, minor 0 */
  rt_out_u32(o, flags);
  rt_out_bytes(o, rt.map_id, 32, 1);
  rt_out_bytes(o, rt.run_id, 16, 1);
  rt_out_bytes(o, rt.profile_id, 16, 1);
  rt_out_u32(o, rt.context_len >= 0 ? (uint32_t)rt.context_len : 0u);
  if (rt.context_len > 0)
    rt_out_bytes(o, rt.context, (size_t)rt.context_len, 1);
  rt_out_u32(o, pairs);
  uint32_t written = 0;
  int saw_saturated = 0;
  for (uint32_t i = 0; i < n; i++) {
    uint64_t c = atomic_load_explicit(&rt.counters[i], memory_order_relaxed);
    if (c == 0)
      continue;
    written++;
    if (written <= pairs)
      rt_out_pair(o, i, c);
    if (c == UINT64_MAX) {
      saw_saturated = 1;
      if (bitmap != NULL)
        bitmap[i / 64] |= (uint64_t)1 << (i % 64);
    }
  }
  int racing = written != pairs || saw_saturated != saturated ||
               atomic_load_explicit(&rt.late, memory_order_seq_cst) != 0;
  /* A hit that read ACTIVE before the switch may still mark the run
     incomplete (a bad index): never publish over it. */
  int broken = atomic_load_explicit(&rt.state, memory_order_acquire) != SV0COV_RT_STATE_FLUSHING;
  rt_out_u32(o, words);
  for (uint32_t w = 0; w < words; w++)
    rt_out_u64(o, bitmap[w]);
  rt_out_bytes(o, "SV0DONE!", 8, 1);
  uint32_t crc = o->crc ^ 0xffffffffu;
  unsigned char cb[4] = {(unsigned char)crc, (unsigned char)(crc >> 8), (unsigned char)(crc >> 16),
                         (unsigned char)(crc >> 24)};
  rt_out_bytes(o, cb, 4, 0);
  rt_out_flush(o);
  int io_failed = o->failed;
  io_failed |= close(fd) != 0;
  free(bitmap);
  free(o);

  if (broken || racing || io_failed) {
    unlink(tmp);
    free(dst), free(tmp);
    if (broken)
      rt_unpublished("COV2011", "raw profile incomplete",
                     "a coverage hit named an unregistered counter; the counts are not trustworthy");
    else if (racing)
      rt_unpublished("COV2011", "raw profile incomplete",
                     "coverage hits ran while the profile was being written; join worker threads before exit");
    else
      rt_unpublished("COV2010", "raw profile unavailable", "writing the profile failed");
    return;
  }
  if (rt_publish_noreplace(tmp, dst) != 0) {
    int collided = errno == EEXIST;
    unlink(tmp);
    free(dst), free(tmp);
    if (collided)
      rt_unpublished("COV2112", "raw-profile identity collision", "a profile with this run and profile ID already exists");
    else
      rt_unpublished("COV2010", "raw profile unavailable", "committing the profile failed");
    return;
  }
  free(dst), free(tmp);
}

/* ── entry points ──────────────────────────────────────────────────────── */

void __sv0cov_start(const struct __sv0cov_module *const *modules, uint32_t module_count) {
  char why[256];
  if (atomic_load_explicit(&rt.state, memory_order_relaxed) != SV0COV_RT_STATE_OFF) {
    rt_fail("COV1015", "invalid counter or fragment binding", "coverage registration ran more than once");
    return;
  }
  if (rt_read_transport(why, sizeof why) != 0) {
    rt_fail("COV2001", "invalid runtime transport", why);
    return;
  }
  if (rt_check_registration(modules, module_count, why, sizeof why) != 0) {
    rt_fail("COV1015", "invalid counter or fragment binding", why);
    return;
  }
  uint32_t n = modules[0]->program_counter_count;
  if ((uint64_t)n > rt_tier_max_counters) {
    snprintf(why, sizeof why, "the map has %u counters; the %s raw-profile tier this program was built for allows %llu",
             n, rt_tier_name(), (unsigned long long)rt_tier_max_counters);
    rt_fail("COV6001", "resource limit exceeded", why);
    return;
  }
  size_t words = ((size_t)n + 63) / 64;
  rt.counters = calloc(n ? n : 1, sizeof(_Atomic uint64_t));
  rt.overflow = calloc(words ? words : 1, sizeof(_Atomic uint64_t));
  if (rt.counters == NULL || rt.overflow == NULL) {
    rt_fail("COV2011", "raw profile incomplete", "out of memory allocating the counter arena");
    return;
  }
  if (rt_entropy(rt.profile_id) != 0) {
    rt_fail("COV2002", "runtime entropy unavailable", "the operating system's secure random source failed");
    return;
  }
  int nonzero = 0;
  for (int i = 0; i < 16; i++)
    nonzero |= rt.profile_id[i];
  if (!nonzero) {
    rt_fail("COV2002", "runtime entropy unavailable", "the secure random source returned an all-zero profile ID");
    return;
  }
  for (int i = 0; i < 32; i++)
    rt.map_id[i] = (uint8_t)(rt_hexval(modules[0]->map_id[2 * i]) * 16 + rt_hexval(modules[0]->map_id[2 * i + 1]));
  rt.count = n;
  rt.modules = modules;
  rt.module_count = module_count;
  rt.pid = getpid();
  if (atexit(rt_flush) != 0) {
    rt_fail("COV2011", "raw profile incomplete", "cannot register the exit-time flush");
    return;
  }
  if (pthread_atfork(rt_fork_prepare, NULL, rt_fork_child) != 0) {
    rt_fail("COV2011", "raw profile incomplete", "cannot register the fork handlers");
    return;
  }
  atomic_store_explicit(&rt.state, SV0COV_RT_STATE_ACTIVE, memory_order_release);
}

/* Fork handlers (D-4): async-signal-safe, lock-free atomics only. */
static void rt_fork_prepare(void) {
  if (atomic_load_explicit(&rt.state, memory_order_relaxed) != SV0COV_RT_STATE_OFF)
    atomic_store_explicit(&rt.unresolved, 1, memory_order_release);
}

static void rt_fork_child(void) {
  int active = SV0COV_RT_STATE_ACTIVE;
  atomic_compare_exchange_strong_explicit(&rt.state, &active, SV0COV_RT_STATE_FORKED, memory_order_relaxed,
                                          memory_order_relaxed);
}
#endif /* !SV0COV_RT_PART_HOT */

#ifndef SV0COV_RT_PART_COLD
static void rt_forked_hit(void) {
  if (!rt.required)
    return;
  static const char msg[] = "sv0cov: error[COV2120]: unsupported process lifecycle: a coverage hit ran in a "
                            "forked process image; stopping it before the hit (SV0COV_REQUIRED=1)\n";
  ssize_t ignored = write(2, msg, sizeof msg - 1);
  (void)ignored;
  _exit(1);
}

void __sv0cov_hit(const struct __sv0cov_module *module, uint32_t local_index) {
  int state = atomic_load_explicit(&rt.state, memory_order_relaxed);
  if (state != SV0COV_RT_STATE_ACTIVE) {
    if (state == SV0COV_RT_STATE_FLUSHING)
      atomic_store_explicit(&rt.late, 1, memory_order_relaxed);
    else if (state == SV0COV_RT_STATE_FORKED)
      rt_forked_hit();
    return;
  }
  int registered = 0;
  for (uint32_t k = 0; k < rt.module_count; k++)
    if (rt.modules[k] == module)
      registered = 1;
  if (!registered || local_index >= module->slice_length) {
    /* Generated code never does this; if it happens the counts are suspect. */
    atomic_store_explicit(&rt.state, SV0COV_RT_STATE_INCOMPLETE, memory_order_relaxed);
    return;
  }
  uint64_t i = (uint64_t)module->slice_base + local_index;
  _Atomic uint64_t *c = &rt.counters[i];
  uint64_t old = atomic_load_explicit(c, memory_order_relaxed);
  for (;;) {
    if (old == UINT64_MAX) {
      atomic_fetch_or_explicit(&rt.overflow[i / 64], (uint64_t)1 << (i % 64), memory_order_relaxed);
      return;
    }
    if (atomic_compare_exchange_weak_explicit(c, &old, old + 1, memory_order_relaxed,
                                              memory_order_relaxed))
      return;
  }
}
#endif /* !SV0COV_RT_PART_COLD */

#ifndef SV0COV_RT_PART_HOT
#ifdef SV0COV_RT_TESTING
int sv0cov_rt_test_state(void) { return atomic_load(&rt.state); }
uint32_t sv0cov_rt_test_counter_count(void) { return rt.count; }
uint64_t sv0cov_rt_test_counter(uint32_t index) { return atomic_load(&rt.counters[index]); }
void sv0cov_rt_test_set_counter(uint32_t index, uint64_t value) { atomic_store(&rt.counters[index], value); }
int sv0cov_rt_test_overflow(uint32_t index) {
  return (int)((atomic_load(&rt.overflow[index / 64]) >> (index % 64)) & 1u);
}
int sv0cov_rt_test_required(void) { return rt.required; }
const uint8_t *sv0cov_rt_test_run_id(void) { return rt.run_id; }
const uint8_t *sv0cov_rt_test_profile_id(void) { return rt.profile_id; }
const char *sv0cov_rt_test_profile_dir(void) { return rt.profile_dir; }
int sv0cov_rt_test_context(const char **bytes) {
  *bytes = rt.context;
  return rt.context_len;
}
int sv0cov_rt_test_storage_aligned(void) {
  return (uintptr_t)rt.counters % _Alignof(_Atomic uint64_t) == 0 &&
         (uintptr_t)rt.overflow % _Alignof(_Atomic uint64_t) == 0;
}
unsigned sv0cov_rt_test_counter_size(void) { return (unsigned)sizeof(_Atomic uint64_t); }
void sv0cov_rt_test_clear_overflow(uint32_t index) {
  atomic_fetch_and(&rt.overflow[index / 64], ~((uint64_t)1 << (index % 64)));
}
#endif

int __sv0cov_atomic_u64_lock_free(int *build_time) {
  _Atomic uint64_t probe = 0;
  if (build_time != NULL)
    *build_time = ATOMIC_LLONG_LOCK_FREE;
  return atomic_is_lock_free(&probe) ? 1 : 0;
}
#endif /* !SV0COV_RT_PART_HOT */
