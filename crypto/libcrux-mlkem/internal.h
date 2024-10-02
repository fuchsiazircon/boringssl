#ifndef OPENSSL_HEADER_CRYPTO_LIBCRUX_MLKEM_INTERNAL_H
#define OPENSSL_HEADER_CRYPTO_LIBCRUX_MLKEM_INTERNAL_H

#include "../mlkem/internal.h"

#if defined(__cplusplus)
extern "C" {
#endif

OPENSSL_EXPORT void LCX_MLKEM768_generate_key_external_seed(
    uint8_t out_encoded_public_key[MLKEM768_PUBLIC_KEY_BYTES],
    struct MLKEM768_private_key *out_private_key,
    const uint8_t seed[MLKEM_SEED_BYTES]);

OPENSSL_EXPORT void LCX_MLKEM768_encap_external_entropy(
    uint8_t out_ciphertext[MLKEM768_CIPHERTEXT_BYTES],
    uint8_t out_shared_secret[MLKEM_SHARED_SECRET_BYTES],
    const struct MLKEM768_public_key *public_key,
    const uint8_t entropy[32]);

#if 0 // TODO:
OPENSSL_EXPORT int LCX_MLKEM768_marshal_private_key(
    CBB *out, const struct MLKEM768_private_key *private_key);
#endif

#if defined(__cplusplus)
}
#endif

#endif  // OPENSSL_HEADER_CRYPTO_LIBCRUX_MLKEM_INTERNAL_H
