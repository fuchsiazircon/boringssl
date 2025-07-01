#include <openssl/evp.h>

#include <openssl/bytestring.h>
#include <openssl/mldsa.h>
#include <openssl/err.h>
#include <openssl/mem.h>

#include "../internal.h"
#include "internal.h"

#include "../fipsmodule/bcm_interface.h"


static void mldsa65_free(EVP_PKEY *pkey) {
  OPENSSL_free(pkey->pkey);
  pkey->pkey = NULL;
}

static int mldsa65_set_priv_raw(EVP_PKEY *pkey, const uint8_t *in, size_t len) {
  if (len != 32) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);
    return 0;
  }

  MLDSA65_KEY *key =
      reinterpret_cast<MLDSA65_KEY *>(OPENSSL_malloc(sizeof(MLDSA65_KEY)));
  if (key == NULL) {
    return 0;
  }

  OPENSSL_memcpy(key->seed, in, len);

  if (!MLDSA65_private_key_from_seed(&key->priv, in, len)
        || !MLDSA65_public_from_private(&key->pub, &key->priv)) {
    OPENSSL_free(key);
    return 0;
  }

  key->has_private = 1;
  mldsa65_free(pkey);
  pkey->pkey = key;
  return 1;
}

static int mldsa65_set_pub_raw(EVP_PKEY *pkey, const uint8_t *in, size_t len) {
  if (len != MLDSA65_PUBLIC_KEY_BYTES) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);
    return 0;
  }

  MLDSA65_KEY *key =
      reinterpret_cast<MLDSA65_KEY *>(OPENSSL_malloc(sizeof(MLDSA65_KEY)));
  if (key == NULL) {
    return 0;
  }

  CBS cbs;
  CBS_init(&cbs, in, len);
  if (!MLDSA65_parse_public_key(&key->pub, &cbs)) {
    OPENSSL_free(key);
    return 0;
  }
  key->has_private = 0;

  mldsa65_free(pkey);
  pkey->pkey = key;
  return 1;
}

static int mldsa65_get_priv_raw(const EVP_PKEY *pkey, uint8_t *out,
                                size_t *out_len) {
  const MLDSA65_KEY *key = reinterpret_cast<const MLDSA65_KEY *>(pkey->pkey);
  if (!key->has_private) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_NOT_A_PRIVATE_KEY);
    return 0;
  }

  if (out == NULL) {
    *out_len = 32;
    return 1;
  }

  if (*out_len < 32) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_BUFFER_TOO_SMALL);
    return 0;
  }

  OPENSSL_memcpy(out, key->seed, 32);
  *out_len = 32;
  return 1;
}

static int mldsa65_get_pub_raw(const EVP_PKEY *pkey, uint8_t *out,
                               size_t *out_len) {
  const MLDSA65_KEY *key = reinterpret_cast<const MLDSA65_KEY *>(pkey->pkey);
  if (out == NULL) {
    *out_len = MLDSA65_PUBLIC_KEY_BYTES;
    return 1;
  }

  if (*out_len < MLDSA65_PUBLIC_KEY_BYTES) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_BUFFER_TOO_SMALL);
    return 0;
  }

  *out_len = MLDSA65_PUBLIC_KEY_BYTES;
  CBB cbb;
  CBB_init_fixed(&cbb, out, MLDSA65_PUBLIC_KEY_BYTES);
  if (!MLDSA65_marshal_public_key(&cbb, &key->pub)) {
    return 0;
  }
  *out_len = MLDSA65_PUBLIC_KEY_BYTES;
  return 1;
}

static int mldsa65_pub_decode(EVP_PKEY *out, CBS *params, CBS *key) {
  if (CBS_len(params) != 0) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);
    return 0;
  }

  return mldsa65_set_pub_raw(out, CBS_data(key), CBS_len(key));
}

static int mldsa65_pub_encode(CBB *out, const EVP_PKEY *pkey) {
  const MLDSA65_KEY *key = reinterpret_cast<const MLDSA65_KEY *>(pkey->pkey);

  CBB spki, algorithm, key_bitstring;
  if (!CBB_add_asn1(out, &spki, CBS_ASN1_SEQUENCE) ||
      !CBB_add_asn1(&spki, &algorithm, CBS_ASN1_SEQUENCE) ||
      !CBB_add_asn1_element(&algorithm, CBS_ASN1_OBJECT, mldsa65_asn1_meth.oid,
                            mldsa65_asn1_meth.oid_len) ||
      !CBB_add_asn1(&spki, &key_bitstring, CBS_ASN1_BITSTRING) ||
      !CBB_add_u8(&key_bitstring, 0 /* padding */) ||
      !MLDSA65_marshal_public_key(&key_bitstring, &key->pub) ||
      !CBB_flush(out)) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_ENCODE_ERROR);
    return 0;
  }

  return 1;
}

static int mldsa65_pub_cmp(const EVP_PKEY *a, const EVP_PKEY *b) {
  const MLDSA65_KEY *a_key = reinterpret_cast<const MLDSA65_KEY *>(a->pkey);
  const MLDSA65_KEY *b_key = reinterpret_cast<const MLDSA65_KEY *>(b->pkey);

  int ret = -2; // "not supported" in case of allocation failure
  CBB cbb_a, cbb_b;
  uint8_t *a_pub = NULL;
  uint8_t *b_pub = NULL;
  a_pub = reinterpret_cast<uint8_t*>(
            OPENSSL_malloc(MLDSA65_PUBLIC_KEY_BYTES));
  b_pub = reinterpret_cast<uint8_t*>(
            OPENSSL_malloc(MLDSA65_PUBLIC_KEY_BYTES));

  if (a_pub == NULL ||
      b_pub == NULL ||
      !CBB_init_fixed(&cbb_a, a_pub, MLDSA65_PUBLIC_KEY_BYTES) ||
      !CBB_init_fixed(&cbb_b, b_pub, MLDSA65_PUBLIC_KEY_BYTES) ||
      !MLDSA65_marshal_public_key(&cbb_a, &a_key->pub) ||
      !MLDSA65_marshal_public_key(&cbb_b, &b_key->pub)) {
    goto err;
  }

  ret = OPENSSL_memcmp(a_pub, b_pub, MLDSA65_PUBLIC_KEY_BYTES) == 0;
err:
  OPENSSL_free(a_pub);
  OPENSSL_free(b_pub);
  return ret;
}

static int mldsa65_priv_decode(EVP_PKEY *out, CBS *params, CBS *key) {
  if (CBS_len(params) != 0) {
    return 0;
  }
  
  CBS seed;
  if (CBS_peek_asn1_tag(key, CBS_ASN1_CONTEXT_SPECIFIC | 0)) {
    // Seed-only encoding.
    if (!CBS_get_asn1(key, &seed, CBS_ASN1_CONTEXT_SPECIFIC | 0) ||
        CBS_len(key) != 0) {
      OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);
      return 0;
    }

    return mldsa65_set_priv_raw(out, CBS_data(&seed), CBS_len(&seed));
  }

  // Either "both" or expanded-only encoding. We support reading seed from
  // the "both" encoding.
  CBS seq, expanded;
  if (!CBS_get_asn1(key, &seq, CBS_ASN1_SEQUENCE) ||
      CBS_len(key) != 0 ||
      !CBS_get_asn1(&seq, &seed, CBS_ASN1_OCTETSTRING) ||
      !CBS_get_asn1(&seq, &expanded, CBS_ASN1_OCTETSTRING) ||
      CBS_len(&seq) != 0) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);
    return 0;
  }

  if (!mldsa65_set_priv_raw(out, CBS_data(&seed), CBS_len(&seed))) {
    return 0;
  }

  const MLDSA65_KEY *pkey = reinterpret_cast<const MLDSA65_KEY *>(out->pkey);

  // Finally we check whether the provided expanded private key matches
  // the expanded private key from the seed.
  bssl::ScopedCBB cbb;
  uint8_t *expanded2;
  size_t expanded2_len;
  if (!CBB_init(cbb.get(), BCM_MLDSA65_PRIVATE_KEY_BYTES) ||
      BCM_mldsa65_marshal_private_key(cbb.get(), reinterpret_cast<
              const BCM_mldsa65_private_key*>(&pkey->priv))
                  != bcm_status::approved ||
      !CBB_finish(cbb.get(), &expanded2, &expanded2_len)) {
    return 0;
  }

  if (CBS_len(&expanded) != expanded2_len ||
      OPENSSL_memcmp(CBS_data(&expanded), expanded2, expanded2_len) != 0) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);
    return 0;
  }

  return 1;
}

static int mldsa65_priv_encode(CBB *out, const EVP_PKEY *pkey) {
  const MLDSA65_KEY *key = reinterpret_cast<const MLDSA65_KEY *>(pkey->pkey);
  if (!key->has_private) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_NOT_A_PRIVATE_KEY);
    return 0;
  }

  CBB pkcs8, algorithm, private_key, inner;
  if (!CBB_add_asn1(out, &pkcs8, CBS_ASN1_SEQUENCE) ||
      !CBB_add_asn1_uint64(&pkcs8, 0 /* version */) ||
      !CBB_add_asn1(&pkcs8, &algorithm, CBS_ASN1_SEQUENCE) ||
      !CBB_add_asn1_element(&algorithm, CBS_ASN1_OBJECT, mldsa65_asn1_meth.oid,
                            mldsa65_asn1_meth.oid_len) ||
      !CBB_add_asn1(&pkcs8, &private_key, CBS_ASN1_OCTETSTRING) ||
      !CBB_add_asn1(&private_key, &inner, CBS_ASN1_CONTEXT_SPECIFIC | 0) ||
      !CBB_add_bytes(&inner, key->seed, 32) ||
      !CBB_flush(out)) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_ENCODE_ERROR);
    return 0;
  }

  return 1;
}

static int mldsa65_size(const EVP_PKEY *pkey) {
  return MLDSA65_SIGNATURE_BYTES;
}

// Quoting the OpenSSL docs:
//
//   EVP_PKEY_bits() returns the cryptographic length of the cryptosystem to
//   which  the  key in  pkey  belongs, in bits.  The definition of crypto-
//   graphic length is specific to the key cryptosyste
//
// Guess we can make up anything here then.
static int mldsa65_bits(const EVP_PKEY *pkey) { return 0x65; }

const EVP_PKEY_ASN1_METHOD mldsa65_asn1_meth = {
    EVP_PKEY_MLDSA65,
    {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12},
    9,
    &mldsa65_pkey_meth,
    mldsa65_pub_decode,
    mldsa65_pub_encode,
    mldsa65_pub_cmp,
    mldsa65_priv_decode,
    mldsa65_priv_encode,
    mldsa65_set_priv_raw,
    mldsa65_set_pub_raw,
    mldsa65_get_priv_raw,
    mldsa65_get_pub_raw,
    /*set1_tls_encodedpoint=*/NULL,
    /*get1_tls_encodedpoint=*/NULL,
    /*pkey_opaque=*/NULL,
    mldsa65_size,
    mldsa65_bits,
    /*param_missing=*/NULL,
    /*param_copy=*/NULL,
    /*param_cmp=*/NULL,
    mldsa65_free,
};
