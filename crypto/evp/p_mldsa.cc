#include <openssl/evp.h>

#include <openssl/mldsa.h>
#include <openssl/err.h>
#include <openssl/mem.h>
#include <openssl/bytestring.h>

#include "internal.h"


static int pkey_mldsa65_copy(EVP_PKEY_CTX *dst, EVP_PKEY_CTX *src) { return 1; }

static int pkey_mldsa65_keygen(EVP_PKEY_CTX *ctx, EVP_PKEY *pkey) {
  MLDSA65_KEY *key = NULL;
  uint8_t *encoded_pub = NULL;
  int ret = 0;

  key = reinterpret_cast<MLDSA65_KEY *>(OPENSSL_malloc(sizeof(MLDSA65_KEY)));
  encoded_pub = reinterpret_cast<uint8_t*>(
                            OPENSSL_malloc(MLDSA65_PUBLIC_KEY_BYTES));
  evp_pkey_set_method(pkey, &mldsa65_asn1_meth);

  if (key == NULL ||
      encoded_pub == NULL ||
      !MLDSA65_generate_key(encoded_pub, key->seed, &key->priv)) {
    goto err;
  }

  CBS cbs;
  CBS_init(&cbs, encoded_pub, MLDSA65_PUBLIC_KEY_BYTES);
  if (!MLDSA65_parse_public_key(&key->pub, &cbs)) {
    goto err;
  }

  key->has_private = 1;

  OPENSSL_free(pkey->pkey);
  pkey->pkey = key;
  key = NULL;
  ret = 1;

err:
  OPENSSL_free(key);
  OPENSSL_free(encoded_pub);
  return ret;
}

static int pkey_mldsa65_sign_message(EVP_PKEY_CTX *ctx, uint8_t *sig,
                                     size_t *siglen, const uint8_t *tbs,
                                     size_t tbslen) {
  const MLDSA65_KEY *key =
      reinterpret_cast<const MLDSA65_KEY *>(ctx->pkey->pkey);
  if (!key->has_private) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_NOT_A_PRIVATE_KEY);
    return 0;
  }

  if (sig == NULL) {
    *siglen = MLDSA65_SIGNATURE_BYTES;
    return 1;
  }

  if (*siglen < MLDSA65_SIGNATURE_BYTES) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_BUFFER_TOO_SMALL);
    return 0;
  }

  if (!MLDSA65_sign(sig, &key->priv, tbs, tbslen, NULL, 0)) {
    return 0;
  }

  *siglen = MLDSA65_SIGNATURE_BYTES;
  return 1;
}

static int pkey_mldsa65_verify_message(EVP_PKEY_CTX *ctx, const uint8_t *sig,
                                       size_t siglen, const uint8_t *tbs,
                                       size_t tbslen) {
  const MLDSA65_KEY *key =
      reinterpret_cast<const MLDSA65_KEY *>(ctx->pkey->pkey);
  if (siglen != MLDSA65_SIGNATURE_BYTES ||
      !MLDSA65_verify(&key->pub, sig, siglen, tbs, tbslen, NULL, 0)) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_INVALID_SIGNATURE);
    return 0;
  }

  return 1;
}

const EVP_PKEY_METHOD mldsa65_pkey_meth = {
    /*pkey_id=*/EVP_PKEY_MLDSA65,
    /*init=*/nullptr,
    /*copy=*/pkey_mldsa65_copy,
    /*cleanup=*/nullptr,
    /*keygen=*/pkey_mldsa65_keygen,
    /*sign=*/nullptr,
    /*sign_message=*/pkey_mldsa65_sign_message,
    /*verify=*/nullptr,
    /*verify_message=*/pkey_mldsa65_verify_message,
    /*verify_recover=*/nullptr,
    /*encrypt=*/nullptr,
    /*decrypt=*/nullptr,
    /*derive=*/nullptr,
    /*paramgen=*/nullptr,
    /*ctrl=*/nullptr,
};
