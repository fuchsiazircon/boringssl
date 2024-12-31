#ifndef _H_MEMORY_BR2_CC_INC
#define _H_MEMORY_BR2_CC_INC

#include <stdint.h>
#include "../../crypto/internal.h"

static inline void br2_memcpy(uintptr_t d, uintptr_t s, uintptr_t n) {
  OPENSSL_memcpy((void*)d, (void*)s, n);
}

static inline void br2_memset(uintptr_t d, uintptr_t v, uintptr_t n) {
  OPENSSL_memset((void*)d, v, n);
}

#endif // _H_MEMORY_BR2_CC_INC
