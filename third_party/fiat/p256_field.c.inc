// This handwritten file dispatches to P256 field-arithmetic implementations.
//
// The following logic is applied to each operation individually:
// - Implementations are manually ordered by preference (for performance)
// - Incompatible compiler-implementation combinations are skipped using ifdefs
// - Incompatible processor-implementation combinations are skipped at runtime
// Note that, for example, ARM assembly code is already incompatible with (the
// calling convention of) an x86-targetting compiler, not just the processor.
// Three is no caching of runtime dispatch; may branch predictors do their job.

// This file provides both C and bedrock interfaces to field arithmetic, as
// both are currently used by p256.cc.inc and tests. One or the other may be
// the canonical implementation.

#include <openssl/base.h>
#include "bedrock_unverified_platform.c.inc"

#if defined(OPENSSL_64_BIT)
#include "p256_field_64.br.c.inc"
#else
#include "p256_field_32.br.c.inc"
#endif

#if !defined(OPENSSL_NO_ASM) && defined(__GNUC__) && defined(__x86_64__)
extern "C" {
void fiat_p256_adx_mul(uint64_t*, const uint64_t*, const uint64_t*);
void fiat_p256_adx_sqr(uint64_t*, const uint64_t*);
}
#endif

#if defined(BORINGSSL_HAS_UINT128)
#include "p256_64.h"
#elif defined(OPENSSL_64_BIT)
#include "p256_64_msvc.h"
#else
#include "p256_32.h"
#endif

static inline void p256_coord_mul(br_word_t out, br_word_t x, br_word_t y) {
  // dispatch happens inside fiat_p256_mul because it is also called directly
  fiat_p256_mul((uint64_t*)out, (const uint64_t*)x, (const uint64_t*)y);
}

static inline void p256_coord_sqr(br_word_t out, br_word_t x) {
  // dispatch happens inside fiat_p256_mul because it is also called directly
  return fiat_p256_square((uint64_t*)out, (const uint64_t*)x);
}
