#ifndef _H_MEMORY_BR2_H
#define _H_MEMORY_BR2_H

#include <stdint.h>
#include <string.h>

static inline void br2_memcpy(uintptr_t d, uintptr_t s, uintptr_t n) {
  n && memcpy((void*)d, (void*)s, n);
}

static inline void br2_memset(uintptr_t d, uintptr_t v, uintptr_t n) {
  n && memset((void*)d, v, n);
}

#endif // _H_MEMORY_BR2_H
