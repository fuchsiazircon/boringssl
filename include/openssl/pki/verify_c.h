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

// Verifies |opts.leaf_cert| using the other values in |opts|. It returns 1 if
// there is a validated chain from leaf to root, or else 0.
OPENSSL_EXPORT int certificate_verify(
    enum KeyPurpose key_purpose, const uint8_t* leaf_cert, size_t leaf_cert_len,
    const uint8_t* intermediates, size_t num_intermediates,
    const size_t* intermediate_lens, const uint8_t* root_certs,
    size_t root_certs_len, int64_t time);

#if defined(__cplusplus)
}  // extern C
#endif

#endif  // OPENSSL_HEADER_VERIFY_H
