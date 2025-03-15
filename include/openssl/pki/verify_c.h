#ifndef OPENSSL_HEADER_VERIFY_H
#define OPENSSL_HEADER_VERIFY_H

#include <openssl/base.h>

#if defined(__cplusplus)
extern "C" {
#endif

enum KeyPurpose {
  ANY_EKU,
  SERVER_AUTH,
  CLIENT_AUTH,
  SERVER_AUTH_STRICT,
  CLIENT_AUTH_STRICT,
  SERVER_AUTH_STRICT_LEAF,
  CLIENT_AUTH_STRICT_LEAF,
};

// Returns 0 on error.
OPENSSL_EXPORT int certificate_verify(enum KeyPurpose key_purpose,
                                      const uint8_t* leaf_cert,
                                      size_t leaf_cert_len,
                                      const uint8_t* intermediates[],
                                      const size_t intermediate_lens[],
                                      size_t num_intermediates);

#if defined(__cplusplus)
}  // extern C
#endif

#endif  // OPENSSL_HEADER_VERIFY_H
