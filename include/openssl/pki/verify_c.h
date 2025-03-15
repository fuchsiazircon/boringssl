#ifndef BSSL_VERIFY_C_H_
#define BSSL_VERIFY_C_H_

#include <openssl/base.h>

#if defined(__cplusplus)
extern "C" {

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
OPENSSL_EXPORT int CertificateVerify(KeyPurpose key_purpose,
                                     const uint8_t* leaf_cert,
                                     size_t leaf_cert_len,
                                     const uint8_t* intermediates[],
                                     const size_t intermediate_lens[],
                                     size_t num_intermediates);

}  // extern C
#endif

#endif  // BSSL_VERIFY_C_H_
