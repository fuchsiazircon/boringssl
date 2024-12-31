#ifndef _H_PRELUDE_BR2_H
#define _H_PRELUDE_BR2_H

#include <stdint.h>

static inline uintptr_t _br2_shamt(uintptr_t a) {
  return a&(sizeof(uintptr_t)*8-1);
}

#if defined(__GNUC__) || defined(__clang__) || \
	defined(_MSC_VER) && !defined(_M_IX86) // __unaligned

#if defined(__GNUC__) || defined(__clang__)
typedef __attribute__((aligned(1), may_alias)) uint8_t  _br2_u8 ;
typedef __attribute__((aligned(1), may_alias)) uint16_t _br2_u16;
typedef __attribute__((aligned(1), may_alias)) uint32_t _br2_u32;
typedef __attribute__((aligned(1), may_alias)) uint64_t _br2_u64;
#else
typedef __unaligned uint8_t  _br2_u8 ;
typedef __unaligned uint16_t _br2_u16;
typedef __unaligned uint32_t _br2_u32;
typedef __unaligned uint64_t _br2_u64;
#endif

static inline uintptr_t _br2_load(uintptr_t a, uintptr_t sz) {
  switch (sz) {
  case 1: { return *(_br2_u8*)a; }
  case 2: { return *(_br2_u16*)a; }
  case 4: { return *(_br2_u32*)a; }
  case 8: { return *(_br2_u64*)a; }
  default: 
#if defined(__GNUC__) || defined(__clang__)
  __builtin_unreachable();
#elif defined(_MSC_VER)
  __assume(0);
#endif
  }
}

static inline void _br2_store(uintptr_t a, uintptr_t v, uintptr_t sz) {
  switch (sz) {
  case 1: { *(_br2_u8*)a = v; return; }
  case 2: { *(_br2_u16*)a = v; return; }
  case 4: { *(_br2_u32*)a = v; return; }
  case 8: { *(_br2_u64*)a = v; return; }
  default: 
#if defined(__GNUC__) || defined(__clang__)
  __builtin_unreachable();
#elif defined(_MSC_VER)
  __assume(0);
#endif
  }
}

#else // defined(__GNUC__) || defined(__clang__) ||
      // defined(_MSC_VER) && !defined(_M_IX86)

static inline uintptr_t _br2_load(uintptr_t a, uintptr_t sz) {
  uintptr_t r = 0;
  memcpy(&r, (void*)a, sz);
  return r;
}

static inline void _br2_store(uintptr_t a, uintptr_t v, uintptr_t sz) {
  memcpy((void*)a, &v, sz);
}

#endif // defined(__GNUC__) || defined(__clang__) ||
       // defined(_MSC_VER) && !defined(_M_IX86)

#endif // _H_PRELUDE_BR2_H
