#ifndef _H_BEDROCK_UNVERIFIED_PLATFORM_INC
#define _H_BEDROCK_UNVERIFIED_PLATFORM_INC

#include <stdint.h>

#include "../../crypto/internal.h"

#if defined(OPENSSL_64_BIT)
#define BR_WORD_MAX UINT64_MAX
typedef uint64_t br_word_t;
typedef int64_t br_signed_t;
#elif defined(OPENSSL_32_BIT)
#define BR_UINT32_MAX UINT32_MAX
typedef uint32_t br_word_t;
typedef int32_t br_signed_t;
#else
#error "Must define either OPENSSL_32_BIT or OPENSSL_64_BIT"
#endif

static_assert(sizeof(br_word_t) == sizeof(crypto_word_t), "");
static_assert(sizeof(br_word_t) == sizeof(br_signed_t), "");
static_assert(UINTPTR_MAX <= BR_WORD_MAX, "");

// Load and store

// "An object shall have its stored value accessed only ... a character type."
// These are prepreocessor macors so that they don't affect debug line numbers.
#define _br_load1(a) (*(uint8_t *)(a))
#define _br_store1(a, v) (*(uint8_t *)(a) = (v))

// does we have have language extensions for no-strict-aliasing load/store?
#if defined(__GNUC__) || defined(__clang__) ||                                 \
    (defined(_MSC_VER) && !defined(_M_IX86)) // __unaligned

#if defined(__GNUC__) || defined(__clang__)
typedef __attribute__((aligned(1), may_alias)) uint16_t _br_u16;
typedef __attribute__((aligned(1), may_alias)) uint32_t _br_u32;
typedef __attribute__((aligned(1), may_alias)) uint64_t _br_u64;
#else
typedef __unaligned uint16_t _br_u16;
typedef __unaligned uint32_t _br_u32;
typedef __unaligned uint64_t _br_u64;
#endif

#define _br_load2(a) (*(_br_u16 *)(a))
#define _br_load4(a) (*(_br_u32 *)(a))
#if BR_WORD_MAX == UINT32_MAX
#define _br_load(a) (*(_br_u32 *)(a))
#else
#define _br_load(a) (*(_br_u64 *)(a))
#endif

#define _br_store2(a, v) (*(_br_u16 *)(a) = (v))
#define _br_store4(a, v) (*(_br_u32 *)(a) = (v))
#if BR_WORD_MAX == UINT32_MAX
#define _br_store(a, v) (*(_br_u32 *)(a) = (v))
#else
#define _br_store(a, v) (*(_br_u64 *)(a) = (v))
#endif

#else // language extensions for no-strict-aliasing load/store

static inline br_word_t _br_load2(br_word_t a) {
  uint16_t r = 0;
  memcpy(&r, (void *)a, sizeof(r));
  return r;
}

static inline br_word_t _br_load4(br_word_t a) {
  uint32_t r = 0;
  memcpy(&r, (void *)a, sizeof(r));
  return r;
}

static inline br_word_t _br_load(br_word_t a) {
  br_word_t r = 0;
  memcpy(&r, (void *)a, sizeof(r));
  return r;
}

static inline void _br_store2(br_word_t a, uint16_t v) {
  memcpy((void *)a, &v, sizeof(v));
}

static inline void _br_store4(br_word_t a, uint32_t v) {
  memcpy((void *)a, &v, sizeof(v));
}

static inline void _br_store(br_word_t a, br_word_t v) {
  memcpy((void *)a, &v, sizeof(v));
}

#endif // language extensions for no-strict-aliasing load/store

// Bulk memory operations

static inline void br_memcpy(br_word_t d, br_word_t s, br_word_t n) {
  n &&memcpy((void *)d, (const void *)s, n);
}
static inline void br_memset(br_word_t d, br_word_t v, br_word_t n) {
  n &&memset((void *)d, v, n);
}

// CPU Arithmetic

static inline br_word_t br_full_add(br_word_t x, br_word_t y, br_word_t carry, br_word_t* _sum) {
  br_word_t carry_out = 0;
  static_assert(sizeof(br_word_t) == sizeof(crypto_word_t), "");
  *_sum = CRYPTO_addc_w(x, y, carry, &carry_out);
  return carry_out;
}

static inline br_word_t br_full_sub(br_word_t x, br_word_t y, br_word_t borrow, br_word_t* _diff) {
  br_word_t borrow_out = 0;
  static_assert(sizeof(br_word_t) == sizeof(crypto_word_t), "");
  *_diff = CRYPTO_subc_w(x, y, borrow, &borrow_out);
  return borrow_out;
}

static inline br_word_t br_full_mul(br_word_t a, br_word_t b, br_word_t* _low) {
#if BR_WORD_MAX == UINT32_MAX
  uint64_t r = (uint64_t)a * b;
  *_low = r;
  return r >> 32;
#elif defined(BORINGSSL_HAS_UINT128)
  uint128_t r = (uint128_t)a * b;
  *_low = r;
  return r >> 64;
#elif defined(_M_X64)
  uint64_t hi;
  *_low = _umul128(a, b, &hi);
  return hi;
#elif defined(_M_ARM64)
  *_low = a * b;
  return __umulh(a, b);
#else
  #error "need 64 x 64 -> 128 multiplication"
#endif
}

// Constant-time computations

static inline br_word_t br_value_barrier(br_word_t a) {
#if defined(__GNUC__) || defined(__clang__)
  __asm__("" : "+r"(a) : /* no inputs */);
#endif
  return a;
}

static inline br_word_t br_declassify(br_word_t a) {
  CONSTTIME_DECLASSIFY(&a, sizeof(a));
  return br_value_barrier(a);
}

static inline br_word_t br_broadcast_odd(br_word_t x) {
  br_word_t y;
  x = br_value_barrier(x&(br_word_t)0x1);
  y = -x;
  return y;
}

static inline br_word_t br_broadcast_negative(br_word_t x) {
  br_word_t y;
  y = (br_word_t)((br_signed_t)x>>(((br_word_t)0x20+(((br_word_t)0x1<<32)>>27))-0x1));
  y = br_value_barrier(y);
  return y;
}

static inline br_word_t br_broadcast_nonzero(br_word_t x) {
  br_word_t y;
  y = br_broadcast_negative(x|-x);
  return y;
}

static inline br_word_t br_cmov(br_word_t c, br_word_t vnz, br_word_t vz) {
#if !defined(OPENSSL_NO_ASM) && (defined(__GNUC__) || defined(__clang__)) &&   \
    defined(__x86_64__)
  __asm__("testq %[c], %[c]\n"
          "cmovzq %[vz], %[vnz]"
          : [vnz] "+r"(vnz)
          : [vz] "r"(vz), [c] "r"(c)
          : "cc");
  return vnz;
#elif !defined(OPENSSL_NO_ASM) && (defined(__GNUC__) || defined(__clang__)) && \
    defined(__i386__)
  __asm__(
      "testl %[c], %[c]\n" // test%z[c] gives "invalid operand" on clang 16.0.6
      "cmovzl %[vz], %[vnz]"
      : [vnz] "+r"(vnz)
      : [vz] "r"(vz), [c] "r"(c)
      : "cc");
  return vnz;
#else
  br_word_t r, m;
  m = br_broadcast_nonzero(c);
  r = (m&vnz)|(~m&vz);
  return r;
#endif
}

#endif // _H_BEDROCK_UNVERIFIED_PLATFORM_INC
