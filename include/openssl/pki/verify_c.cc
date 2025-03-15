#include "openssl/pki/verify_c.h"

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <memory>
#include <string>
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
                       size_t leaf_cert_len, const uint8_t* intermediates,
                       size_t num_intermediates,
                       const size_t* intermediate_lens,
                       const uint8_t* root_certs, size_t root_certs_len,
                       int64_t time) {
  bssl::CertificateVerifyOptions opts;
  opts.key_purpose = get_key_purpose(key_purpose);

  std::string leaf(reinterpret_cast<const char*>(leaf_cert), leaf_cert_len);
  std::vector<std::string> intermediates_vec;
  size_t start = 0;
  for (size_t i = 0; i < num_intermediates; i++) {
    size_t len = intermediate_lens[i];
    std::string cert(reinterpret_cast<const char*>(intermediates) + start, len);
    intermediates_vec.push_back(cert);
    start += len;
  }

  opts.leaf_cert = leaf;
  opts.intermediates.insert(opts.intermediates.end(), intermediates_vec.begin(),
                            intermediates_vec.end());

  std::string roots(reinterpret_cast<const char*>(root_certs), root_certs_len);
  std::string diagnostic;
  std::unique_ptr<bssl::VerifyTrustStore> trust_store =
      bssl::VerifyTrustStore::FromDER(roots, &diagnostic);
  if (trust_store == nullptr) {
    return 0;
  }
  opts.trust_store = trust_store.get();

  if (time >= 0) {
    opts.time = time;
  }

  return bssl::CertificateVerify(opts) ? 1 : 0;
}
