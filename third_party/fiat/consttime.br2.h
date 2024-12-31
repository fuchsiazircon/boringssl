#ifndef _H_CONSTTIME_BR2_CC_INC
#define _H_CONSTTIME_BR2_CC_INC

#include <stdint.h>
#include "../../crypto/internal.h"

static inline uintptr_t value_barrier(uintptr_t a) {
  return value_barrier_w(a);
}

static inline uintptr_t declassify(uintptr_t a) {
  return constant_time_declassify_w(a);
}

static inline uintptr_t nonzero(uintptr_t a) {
  return (intptr_t)(a|((uintptr_t)0-a))>>(8*sizeof(a)-1);
}

static inline uintptr_t cmov(uintptr_t c, uintptr_t vnz, uintptr_t vz) {
#if defined(__clang__) && (defined(__x86_64__) || defined(__aarch64__)) /* && \
  __clang_major__ == 16 && clang_minor__ == 0 && defined(__x86_64__) || \
  __clang_major__ == 19 && clang_minor__ == 1 && defined(__aarch64__) */
  return value_barrier(c ? vnz : vz); // uses cmov and keeps condition flag
#elif !defined(OPENSSL_NO_ASM) && defined(__GNUC__) && defined(__x86_64__)
  __asm__ (
      "testq %[c], %[c]\n"
      "cmovzq %[vz], %[vnz]"
      : [vnz] "+r"(vnz)
      : [vz] "r"(vz)
      , [c] "r"(c)
      : "cc");
  return vnz;
#elif !defined(OPENSSL_NO_ASM) && defined(__GNUC__) && defined(__i386__)
  __asm__ (
      "testl %[c], %[c]\n" // test%z[c] gives "invalid operand" on clang 16.0.6
      "cmovzl %[vz], %[vnz]"
      : [vnz] "+r"(vnz)
      : [vz] "r"(vz)
      , [c] "r"(c)
      : "cc");
  return vnz;
#endif
  uintptr_t m = value_barrier(nonzero(c));
  return (m&vnz) | (~m&vz);
}

static inline void memcxor(uintptr_t d, uintptr_t s, uintptr_t n, uintptr_t mask) {
  constant_time_conditional_memxor((void*)d, (void*)s, n, mask);
}

static inline void memcmov(uintptr_t d, uintptr_t s, uintptr_t n, uintptr_t mask) {
  constant_time_conditional_memcpy((void*)d, (void*)s, n, mask);
}

#endif // _H_CONSTTIME_BR2_CC_INC
