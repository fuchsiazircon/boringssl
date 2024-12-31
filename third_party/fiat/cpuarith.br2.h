#ifndef _H_CPUARITH_BR2_CC_INC
#define _H_CPUARITH_BR2_CC_INC

#include <stdint.h>
#include "../../crypto/internal.h"

#if defined(OPENSSL_64_BIT)
static inline uintptr_t shrd(uintptr_t lo, uintptr_t hi, uintptr_t n) {
#if defined(_M_X64)
  return __shiftright128(lo, hi, n);
#elif defined(__GNUC__) || defined(__clang__)
  return (((uint128_t)hi << 64) | (uint128_t)lo) >> (n&63);
#else
  return (n&63) ? ((hi << (64-(n&63))) | (lo >> (n&63))) : lo;
#endif
}
#else
static inline uintptr_t shrd(uintptr_t lo, uintptr_t hi, uintptr_t n) {
  return (((uint64_t)hi << 32) | (uint64_t)lo) >> (n&31);
}
#endif

static inline uintptr_t add_with_carry(uintptr_t x, uintptr_t y, uintptr_t carry, uintptr_t* _sum) {
  uintptr_t sum, carry_out;
#if OPENSSL_HAS_BUILTIN(__builtin_ia32_addcarryx_u64)
  long long unsigned int t;
  carry_out = __builtin_ia32_addcarryx_u64(carry, x, y, &t);
  sum = t;
#elif defined(_M_X64)
  long long unsigned int t;
  carry_out = _addcarry_u64(carry, x, y, &t);
  sum = t;
#elif OPENSSL_HAS_BUILTIN(__builtin_addcl)
  long unsigned int t;
  sum = __builtin_addcl(x, y, carry, &t);
  carry_out = t;
#else
  x += carry;
  carry_out = x < carry;
  sum = x + y;
  carry_out += sum < x;
#endif
  *_sum = sum;
  return carry_out;
}

static inline uintptr_t sub_with_borrow(uintptr_t x, uintptr_t y, uintptr_t borrow, uintptr_t* _dif) {
  uintptr_t dif, borrow_out;
#if OPENSSL_HAS_BUILTIN(__builtin_ia32_subborrow_u64)
  long long unsigned int t;
  borrow_out = __builtin_ia32_subborrow_u64(borrow, x, y, &t);
  dif = t;
#elif defined(_M_X64)
  long long unsigned int t;
  borrow_out = _subborrow_u64(borrow, x, y, &t); // NOTE: edited after generation
  dif = t;
#elif OPENSSL_HAS_BUILTIN(__builtin_subcl)
  long unsigned int t;
  dif = __builtin_subcl(x, y, borrow, &t);
  borrow_out = t;
#else
  dif = x - y - borrow;
  borrow_out = (x < y) | ((x == y) & borrow);
#endif
  *_dif = dif;
  return borrow_out;
}

#endif // _H_CPUARITH_BR2_CC_INC
