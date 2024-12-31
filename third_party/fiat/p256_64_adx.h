#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif

void fiat_p256_adx_mul(uint64_t*, const uint64_t*, const uint64_t*);
void fiat_p256_adx_sqr(uint64_t*, const uint64_t*);

#if defined(__cplusplus)
}  // extern C++
#endif
