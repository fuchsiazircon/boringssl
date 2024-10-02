#include <string.h>

#include "../internal.h"
#include "internal.h"

#include <openssl/bytestring.h>
#include <openssl/libcrux-mlkem.h>
#include <openssl/rand.h>

#include "../../third_party/libcrux/libcrux_mlkem768_portable.h"
#include "../../third_party/libcrux/libcrux_mlkem768_portable_types.h"

#if defined(OPENSSL_X86_64)
#include "../../third_party/libcrux/libcrux_mlkem768_avx2.h"
#include "../../third_party/libcrux/libcrux_mlkem768_avx2_types.h"
#endif

void LCX_MLKEM768_generate_key_external_seed(
    uint8_t out_pk[MLKEM768_PUBLIC_KEY_BYTES],
    uint8_t out_sk[MLKEM_SEED_BYTES],
    const uint8_t randomness[MLKEM_SEED_BYTES]) {
#ifdef OPENSSL_X86_64
  if (CRYPTO_is_AVX2_capable()) {
    libcrux_ml_kem_mlkem768_MlKem768KeyPair result =
        libcrux_ml_kem_mlkem768_avx2_generate_key_pair((uint8_t *)randomness);
    memcpy(out_pk, result.pk.value, MLKEM768_PUBLIC_KEY_BYTES);
    memcpy(out_sk, result.sk.value, MLKEM768_PRIVATE_KEY_BYTES);

    return;
  }
#endif  // OPENSSL_X86_64

  libcrux_ml_kem_mlkem768_MlKem768KeyPair result =
      libcrux_ml_kem_mlkem768_portable_generate_key_pair((uint8_t *)randomness);

  memcpy(out_pk, result.pk.value, MLKEM768_PUBLIC_KEY_BYTES);
  memcpy(out_sk, result.sk.value, MLKEM768_PRIVATE_KEY_BYTES);
}

int LCX_MLKEM768_private_key_from_seed(
    struct MLKEM768_private_key *out_key_pair, const uint8_t *seed,
    size_t seed_len) {
  if (seed_len != MLKEM_SEED_BYTES) {
    return 0;
  }
#ifdef OPENSSL_X86_64
  if (CRYPTO_is_AVX2_capable()) {
    libcrux_ml_kem_mlkem768_avx2_unpacked_MlKem768KeyPairUnpacked keys;
    libcrux_ml_kem_mlkem768_avx2_unpacked_generate_key_pair((uint8_t *)seed,
                                                            &keys);
    Eurydice_slice key_slice = EURYDICE_SLICE(
        out_key_pair->opaque.bytes, 0, sizeof(out_key_pair->opaque.bytes));
    libcrux_ml_kem_mlkem768_avx2_unpacked_key_pair_to_bytes(&keys, key_slice);
    return 1;
  }
#endif  // OPENSSL_X86_64

  libcrux_ml_kem_mlkem768_portable_unpacked_generate_key_pair(
      (uint8_t *)seed,
      (libcrux_ml_kem_mlkem768_portable_unpacked_MlKem768KeyPairUnpacked *)
          out_key_pair);
  return 1;
}

void LCX_MLKEM768_public_from_private(struct MLKEM768_public_key *out_public_key,
                        const struct MLKEM768_private_key *key_pair) {
  libcrux_ml_kem_mlkem768_portable_unpacked_public_key(
      (libcrux_ml_kem_mlkem768_portable_unpacked_MlKem768KeyPairUnpacked *)
          key_pair,
      (libcrux_ml_kem_mlkem768_portable_unpacked_MlKem768PublicKeyUnpacked *)
          out_public_key);
}

int Mlkem768_Encapsulate(uint8_t out_ct[MLKEM768_CIPHERTEXT_BYTES],
                         uint8_t out_ss[MLKEM_SHARED_SECRET_BYTES],
                         const uint8_t pk[MLKEM768_PUBLIC_KEY_BYTES],
                         const uint8_t randomness[32]) {
  libcrux_ml_kem_types_MlKemPublicKey_15 public_key;
  memcpy(public_key.value, pk, MLKEM768_PUBLIC_KEY_BYTES);


  bool valid_pk =
      libcrux_ml_kem_mlkem768_portable_validate_public_key(&public_key);
  if (!valid_pk) {
    // The public key is invalid, abort.
    return 0;
  }

#ifdef OPENSSL_X86_64
  if (CRYPTO_is_AVX2_capable()) {
    tuple_3c result = libcrux_ml_kem_mlkem768_avx2_encapsulate(
        &public_key, (uint8_t *)randomness);

    memcpy(out_ct, result.fst.value, MLKEM768_CIPHERTEXT_BYTES);
    memcpy(out_ss, result.snd, MLKEM_SHARED_SECRET_BYTES);

    return 1;
  }
#endif  // OPENSSL_X86_64

  tuple_3c result = libcrux_ml_kem_mlkem768_portable_encapsulate(
      &public_key, (uint8_t *)randomness);

  memcpy(out_ct, result.fst.value, MLKEM768_CIPHERTEXT_BYTES);
  memcpy(out_ss, result.snd, MLKEM_SHARED_SECRET_BYTES);

  return 1;
}

int LCX_MLKEM768_parse_public_key(struct MLKEM768_public_key *out_public_key,
                            CBS *in) {
  libcrux_ml_kem_types_MlKemPublicKey_15 public_key;
  if (!CBS_copy_bytes(in, (uint8_t *)&public_key.value,
                      MLKEM768_PUBLIC_KEY_BYTES)) {
    // Couldn't read the necessary bytes.
    printf("Error reading bytes from CBS\n");
    return 0;
  }

  // Validate the public key
  if (!libcrux_ml_kem_mlkem768_portable_validate_public_key(&public_key)) {
    // The public key is invalid.
    printf("Invalid public key\n");
    return 0;
  }


#ifdef OPENSSL_X86_64
  if (CRYPTO_is_AVX2_capable()) {
    // Unpack the public key
    libcrux_ml_kem_mlkem768_avx2_unpacked_MlKem768PublicKeyUnpacked key;
    libcrux_ml_kem_mlkem768_avx2_unpacked_unpacked_public_key(&public_key,
                                                              &key);

    // Copy m256i from key.
    Eurydice_slice key_slice = EURYDICE_SLICE(
        out_public_key->opaque.bytes, 0, sizeof(out_public_key->opaque.bytes));
    libcrux_ml_kem_mlkem768_avx2_unpacked_public_key_to_bytes(&key, key_slice);

    // Write out public key to bytes

    return 1;
  }
#endif  // OPENSSL_X86_64

  // Unpack the public key
  libcrux_ml_kem_mlkem768_portable_unpacked_unpacked_public_key(
      &public_key,
      (libcrux_ml_kem_mlkem768_portable_unpacked_MlKem768PublicKeyUnpacked *)
          out_public_key);

  return 1;
}

int LCX_MLKEM768_marshal_public_key(
    CBB *out, const struct MLKEM768_public_key *public_key) {
  libcrux_ml_kem_types_MlKemPublicKey_15 serialized;
  libcrux_ml_kem_mlkem768_portable_unpacked_serialized_public_key(
      (libcrux_ml_kem_mlkem768_portable_unpacked_MlKem768PublicKeyUnpacked *)
          public_key,
      &serialized);

  if (!CBB_add_bytes(out, serialized.value, sizeof(serialized.value))) {
    return 0;
  }

  return 1;
}

void LCX_MLKEM768_encap_external_entropy(
    uint8_t out_ciphertext[MLKEM768_CIPHERTEXT_BYTES],
    uint8_t out_shared_secret[MLKEM_SHARED_SECRET_BYTES],
    const struct MLKEM768_public_key *public_key,
    const uint8_t entropy[32]) {
#ifdef OPENSSL_X86_64
  if (CRYPTO_is_AVX2_capable()) {
    // Copy m256i from key.
    Eurydice_slice key_slice = EURYDICE_SLICE(public_key->opaque.bytes, 0,
                                              sizeof(public_key->opaque.bytes));
    libcrux_ml_kem_mlkem768_avx2_unpacked_MlKem768PublicKeyUnpacked key =
        libcrux_ml_kem_mlkem768_avx2_unpacked_public_key_from_bytes(key_slice);


    tuple_3c ct_zz = libcrux_ml_kem_mlkem768_avx2_unpacked_encapsulate(
        &key, (uint8_t *)&entropy[0]);

    OPENSSL_memcpy(out_ciphertext, ct_zz.fst.value, MLKEM768_CIPHERTEXT_BYTES);
    OPENSSL_memcpy(out_shared_secret, ct_zz.snd, MLKEM_SHARED_SECRET_BYTES);

    return;
  }
#endif  // OPENSSL_X86_64

  tuple_3c ct_zz = libcrux_ml_kem_mlkem768_portable_unpacked_encapsulate(
      (libcrux_ml_kem_mlkem768_portable_unpacked_MlKem768PublicKeyUnpacked *)
          public_key,
      (uint8_t *)&entropy[0]);

  OPENSSL_memcpy(out_ciphertext, ct_zz.fst.value, MLKEM768_CIPHERTEXT_BYTES);
  OPENSSL_memcpy(out_shared_secret, ct_zz.snd, MLKEM_SHARED_SECRET_BYTES);
}

int Mlkem768_Decapsulate(uint8_t out_ss[MLKEM_SHARED_SECRET_BYTES],
			 const uint8_t *ct, size_t ciphertext_len,
                         const uint8_t (*sk)[MLKEM768_PRIVATE_KEY_BYTES]) {
  if (ciphertext_len != MLKEM768_CIPHERTEXT_BYTES) {
    return 0;
  }
  libcrux_ml_kem_types_MlKemPrivateKey_55 secret_key;
  memcpy(secret_key.value, sk, MLKEM768_PRIVATE_KEY_BYTES);

  libcrux_ml_kem_mlkem768_MlKem768Ciphertext cipher_text;
  memcpy(cipher_text.value, ct, MLKEM768_CIPHERTEXT_BYTES);


  bool valid = libcrux_ml_kem_mlkem768_portable_validate_private_key(
      &secret_key, &cipher_text);
  if (!valid) {
    // The private key is invalid, abort.
    return 0;
  }

#ifdef OPENSSL_X86_64
  if (CRYPTO_is_AVX2_capable()) {
    libcrux_ml_kem_mlkem768_avx2_decapsulate(&secret_key, &cipher_text, out_ss);
  }
  return 1;
#endif  // OPENSSL_X86_64

  libcrux_ml_kem_mlkem768_portable_decapsulate(&secret_key, &cipher_text,
                                               out_ss);
  return 1;
}
