#include "openssl/pki/verify_c.h"

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "openssl/pki/verify.h"

namespace {

bssl::CertificateVerifyOptions::KeyPurpose get_key_purpose(
    KeyPurpose key_purpose) {
  switch (key_purpose) {
    case ANY_EKU:
      return bssl::CertificateVerifyOptions::KeyPurpose::ANY_EKU;
    case SERVER_AUTH:
      return bssl::CertificateVerifyOptions::KeyPurpose::SERVER_AUTH;
    case CLIENT_AUTH:
      return bssl::CertificateVerifyOptions::KeyPurpose::CLIENT_AUTH;
    case SERVER_AUTH_STRICT:
      return bssl::CertificateVerifyOptions::KeyPurpose::SERVER_AUTH_STRICT;
    case CLIENT_AUTH_STRICT:
      return bssl::CertificateVerifyOptions::KeyPurpose::CLIENT_AUTH_STRICT;
    case SERVER_AUTH_STRICT_LEAF:
      return bssl::CertificateVerifyOptions::KeyPurpose::
          SERVER_AUTH_STRICT_LEAF;
    case CLIENT_AUTH_STRICT_LEAF:
      return bssl::CertificateVerifyOptions::KeyPurpose::
          CLIENT_AUTH_STRICT_LEAF;
    default:
      return bssl::CertificateVerifyOptions::KeyPurpose::SERVER_AUTH;
  }
}

}  // namespace

int certificate_verify(KeyPurpose key_purpose, const uint8_t* leaf_cert,
                       size_t leaf_cert_len, const uint8_t* intermediates[],
                       const size_t intermediate_lens[],
                       size_t num_intermediates) {
  bssl::CertificateVerifyOptions opts;
  opts.key_purpose = get_key_purpose(key_purpose);
  std::string_view leaf(reinterpret_cast<const char*>(leaf_cert),
                        leaf_cert_len);
  opts.leaf_cert = leaf;
  for (size_t i = 0; i < num_intermediates; ++i) {
    opts.intermediates.push_back(std::string_view(
        reinterpret_cast<const char*>(intermediates[i]), intermediate_lens[i]));
  }
  return bssl::CertificateVerify(opts) ? 1 : 0;
}
