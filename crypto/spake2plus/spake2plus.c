/* Copyright (c) 2024, Apple Inc.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
 * OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
 * CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE. */

#include <openssl/curve25519.h>

#include <assert.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/bytestring.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/spake2plus.h>

#include "../ec_extra/internal.h"
#include "../fipsmodule/bn/internal.h"
#include "../fipsmodule/ec/internal.h"
#include "../internal.h"
#include "./internal.h"

// M =
// 02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f
// seed: 1.2.840.10045.3.1.7 point generation seed (M)
//
// echo 02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f | xxd
// -r -p | xxd -i
static uint8_t M_bytes[] = {
    0x02, 0x88, 0x6e, 0x2f, 0x97, 0xac, 0xe4, 0x6e, 0x55, 0xba, 0x9d,
    0xd7, 0x24, 0x25, 0x79, 0xf2, 0x99, 0x3b, 0x64, 0xe1, 0x6e, 0xf3,
    0xdc, 0xab, 0x95, 0xaf, 0xd4, 0x97, 0x33, 0x3d, 0x8f, 0xa1, 0x2f};

// N =
// 03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49
// seed: 1.2.840.10045.3.1.7 point generation seed (N)
//
// echo 03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49 | xxd
// -r -p | xxd -i
static uint8_t N_bytes[] = {
    0x03, 0xd8, 0xbb, 0xd6, 0xc6, 0x39, 0xc6, 0x29, 0x37, 0xb0, 0x4d,
    0x99, 0x7f, 0x38, 0xc3, 0x77, 0x07, 0x19, 0xc6, 0x29, 0xd7, 0x01,
    0x4d, 0x49, 0xa2, 0x4b, 0x4f, 0x98, 0xba, 0xa1, 0x29, 0x2b, 0x49};

int SPAKE2PLUS_register_ScryptDefault(
    const uint8_t *pw, size_t pw_len, const uint8_t *id_prover,
    size_t id_prover_len, const uint8_t *id_verifier, size_t id_verifier_len,
    uint8_t *out_pw_verifier_w0, size_t out_pw_verifier_w0_len,
    uint8_t *out_pw_verifier_w1, size_t out_pw_verifier_w1_len,
    uint8_t *out_registration_record, size_t *out_registration_record_len) {
  CBB mhf_input, pw_input, id_prover_input, id_verifier_input;
  if (!CBB_init(&mhf_input,
                (size_t)pw_len + 2 + id_prover_len + 2 + id_verifier_len) ||
      !CBB_init(&pw_input, (size_t)pw_len + 2) ||
      !CBB_init(&id_prover_input, (size_t)id_prover_len + 2) ||
      !CBB_init(&id_verifier_input, (size_t)id_verifier_len + 2) ||
      !CBB_add_u16_length_prefixed(&mhf_input, &pw_input) ||
      !CBB_add_bytes(&pw_input, pw, pw_len) ||
      !CBB_add_u16_length_prefixed(&mhf_input, &id_prover_input) ||
      !CBB_add_bytes(&id_prover_input, id_prover, id_prover_len) ||
      !CBB_add_u16_length_prefixed(&mhf_input, &id_verifier_input) ||
      !CBB_add_bytes(&id_verifier_input, id_verifier, id_verifier_len) ||
      !CBB_flush(&mhf_input)) {
    CBB_cleanup(&mhf_input);
    CBB_cleanup(&pw_input);
    CBB_cleanup(&id_prover_input);
    CBB_cleanup(&id_verifier_input);
    return 0;
  }

  // https://neuromancer.sk/std/nist/P-256
  //   sage: p =
  //   0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
  //   ....: K = GF(p)
  //   ....: a =
  //   K(0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc)
  //   ....: b =
  //   K(0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b)
  //   ....: E = EllipticCurve(K, (a, b))
  //   ....: G =
  //   E(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
  //   ....: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
  //   ....:
  //   E.set_order(0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63
  //   ....: 2551 * 0x1)
  //   sage: k = 64
  //   sage: L = (2 * (ceil(log(p)/log(2)) + k)) / 8
  uint8_t key[80];
  int result = EVP_PBE_scrypt(
      (const char *)CBB_data(&mhf_input), CBB_len(&mhf_input), NULL, 0,
      16384 /* N */, 8 /* r */, 1 /* p */, 0 /* max_mem */, key, sizeof(key));
  if (!result) {
    return 0;
  }

  const EC_GROUP *group = EC_group_p256();

  BN_CTX *ctx = BN_CTX_new();
  if (ctx == NULL) {
    return 0;
  }
  BN_CTX_start(ctx);

  BIGNUM w0b;
  BN_init(&w0b);
  if (!BN_bin2bn(key, sizeof(key) / 2, &w0b)) {
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return 0;
  }
  BIGNUM w1b;
  BN_init(&w1b);
  if (!BN_bin2bn(key + (sizeof(key) / 2), sizeof(key) / 2, &w1b)) {
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return 0;
  }

  BIGNUM w0;
  BN_init(&w0);
  BIGNUM w1;
  BN_init(&w1);

  EC_POINT *L = EC_POINT_new(group);
  if (!L) {
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return 0;
  }

  const BIGNUM *order = EC_GROUP_get0_order(group);
  BN_mod(&w0, &w0b, order, ctx);
  BN_mod(&w1, &w1b, order, ctx);

  result = EC_POINT_mul(group, L, &w1, NULL, NULL, ctx);
  if (!result) {
    EC_POINT_free(L);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return 0;
  }

  if (out_pw_verifier_w0_len < BN_num_bytes(&w0)) {
    EC_POINT_free(L);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return 0;
  }
  if (!BN_bn2bin_padded(out_pw_verifier_w0, out_pw_verifier_w0_len, &w0)) {
    EC_POINT_free(L);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return 0;
  }

  if (out_pw_verifier_w1_len < BN_num_bytes(&w1)) {
    EC_POINT_free(L);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return 0;
  }
  if (!BN_bn2bin_padded(out_pw_verifier_w1, out_pw_verifier_w1_len, &w1)) {
    EC_POINT_free(L);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return 0;
  }

  int written = EC_POINT_point2oct(group, L, POINT_CONVERSION_UNCOMPRESSED,
                                   out_registration_record,
                                   *out_registration_record_len, ctx);
  if (!written) {
    EC_POINT_free(L);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return 0;
  }
  *out_registration_record_len = written;

  EC_POINT_free(L);
  BN_CTX_end(ctx);
  BN_CTX_free(ctx);
  return 1;
}

SPAKE2PLUS_CTX *SPAKE2PLUS_CTX_new_context(
    enum spake2plus_role_t role, const uint8_t *context, size_t context_len,
    const uint8_t *id_prover, size_t id_prover_len, const uint8_t *id_verifier,
    size_t id_verifier_len, const uint8_t *pw_verifier_w0,
    size_t pw_verifier_w0_len, const uint8_t *pw_verifier_w1,
    size_t pw_verifier_w1_len, const uint8_t *registration_record,
    size_t registration_record_len, BIGNUM *x, BIGNUM *y) {
  if (role == spake2plus_role_prover &&
      (pw_verifier_w0 == NULL || pw_verifier_w1 == NULL ||
       registration_record != NULL || y != NULL)) {
    return NULL;
  } else if (role == spake2plus_role_verifier &&
             (pw_verifier_w0 == NULL || registration_record == NULL ||
              pw_verifier_w1 != NULL || x != NULL)) {
    return NULL;
  }

  SPAKE2PLUS_CTX *ctx = OPENSSL_zalloc(sizeof(SPAKE2PLUS_CTX));
  if (ctx == NULL) {
    return NULL;
  }

  ctx->role = role;
  CBS context_cbs, prover_name_cbs, verifier_name_cbs;
  CBS_init(&context_cbs, context, context_len);
  CBS_init(&prover_name_cbs, id_prover, id_prover_len);
  CBS_init(&verifier_name_cbs, id_verifier, id_verifier_len);
  if (!CBS_stow(&context_cbs, &ctx->context, &ctx->context_len) ||
      !CBS_stow(&prover_name_cbs, &ctx->id_prover, &ctx->id_prover_len) ||
      !CBS_stow(&verifier_name_cbs, &ctx->id_verifier, &ctx->id_verifier_len)) {
    SPAKE2PLUS_CTX_free(ctx);
    return NULL;
  }

  if (pw_verifier_w0) {
    BN_init(&ctx->w0);
    if (!BN_bin2bn(pw_verifier_w0, pw_verifier_w0_len, &ctx->w0)) {
      SPAKE2PLUS_CTX_free(ctx);
      return NULL;
    }
  }

  if (pw_verifier_w1) {
    BN_init(&ctx->w1);
    if (!BN_bin2bn(pw_verifier_w1, pw_verifier_w1_len, &ctx->w1)) {
      SPAKE2PLUS_CTX_free(ctx);
      return NULL;
    }
  }

  const EC_GROUP *group = EC_group_p256();
  BN_CTX *bn_ctx = BN_CTX_new();
  if (bn_ctx == NULL) {
    SPAKE2PLUS_CTX_free(ctx);
    return NULL;
  }
  BN_CTX_start(bn_ctx);

  if (registration_record) {
    ctx->L = EC_POINT_new(group);
    if (!EC_POINT_oct2point(group, ctx->L, registration_record,
                            registration_record_len, bn_ctx)) {
      SPAKE2PLUS_CTX_free(ctx);
      BN_CTX_end(bn_ctx);
      BN_CTX_free(bn_ctx);
      return NULL;
    }
  }

  if (x) {
    BN_init(&ctx->x);
    if (!BN_copy(&ctx->x, x)) {
      SPAKE2PLUS_CTX_free(ctx);
      BN_CTX_end(bn_ctx);
      BN_CTX_free(bn_ctx);
      return NULL;
    }
  } else if (role == spake2plus_role_prover) {
    BN_init(&ctx->x);
    if (!BN_rand_range_ex(&ctx->x, 1, EC_GROUP_get0_order(group))) {
      SPAKE2PLUS_CTX_free(ctx);
      BN_CTX_end(bn_ctx);
      BN_CTX_free(bn_ctx);
      return NULL;
    }
  }

  if (y) {
    BN_init(&ctx->y);
    if (!BN_copy(&ctx->y, y)) {
      SPAKE2PLUS_CTX_free(ctx);
      BN_CTX_end(bn_ctx);
      BN_CTX_free(bn_ctx);
      return NULL;
    }
  } else if (role == spake2plus_role_verifier) {
    BN_init(&ctx->y);
    if (!BN_rand_range_ex(&ctx->y, 1, EC_GROUP_get0_order(group))) {
      SPAKE2PLUS_CTX_free(ctx);
      BN_CTX_end(bn_ctx);
      BN_CTX_free(bn_ctx);
      return NULL;
    }
  }

  BN_CTX_end(bn_ctx);
  BN_CTX_free(bn_ctx);
  ctx->state = spake2_state_init;

  return ctx;
}

SPAKE2PLUS_CTX *SPAKE2PLUS_CTX_new_prover(
    const uint8_t *context, size_t context_len, const uint8_t *id_prover,
    size_t id_prover_len, const uint8_t *id_verifier, size_t id_verifier_len,
    const uint8_t *pw_verifier_w0, size_t pw_verifier_w0_len,
    const uint8_t *pw_verifier_w1, size_t pw_verifier_w1_len) {
  return SPAKE2PLUS_CTX_new_context(
      spake2plus_role_prover, context, context_len, id_prover, id_prover_len,
      id_verifier, id_verifier_len, pw_verifier_w0, pw_verifier_w0_len,
      pw_verifier_w1, pw_verifier_w1_len, NULL, 0, NULL, NULL);
}

SPAKE2PLUS_CTX *SPAKE2PLUS_CTX_new_verifier(
    const uint8_t *context, size_t context_len, const uint8_t *id_prover,
    size_t id_prover_len, const uint8_t *id_verifier, size_t id_verifier_len,
    const uint8_t *pw_verifier_w0, size_t pw_verifier_w0_len,
    const uint8_t *registration_record, size_t registration_record_len) {
  return SPAKE2PLUS_CTX_new_context(
      spake2plus_role_verifier, context, context_len, id_prover, id_prover_len,
      id_verifier, id_verifier_len, pw_verifier_w0, pw_verifier_w0_len, NULL, 0,
      registration_record, registration_record_len, NULL, NULL);
}

void SPAKE2PLUS_CTX_free(SPAKE2PLUS_CTX *ctx) {
  if (ctx == NULL) {
    return;
  }

  OPENSSL_free(ctx->context);
  OPENSSL_free(ctx->id_prover);
  OPENSSL_free(ctx->id_verifier);
  EC_POINT_free(ctx->L);
  EC_POINT_free(ctx->X);
  EC_POINT_free(ctx->Y);
  EC_POINT_free(ctx->Z);
  EC_POINT_free(ctx->V);
  OPENSSL_free(ctx);
}

int SPAKE2PLUS_generate_prover_share(SPAKE2PLUS_CTX *ctx, uint8_t *out,
                                     size_t *out_len, size_t max_out_len) {
  if (ctx->role != spake2plus_role_prover || ctx->state != spake2_state_init) {
    return 0;
  }

  BN_CTX *bn_ctx = BN_CTX_new();
  if (bn_ctx == NULL) {
    return 0;
  }
  BN_CTX_start(bn_ctx);

  const EC_GROUP *group = EC_group_p256();
  EC_POINT *l = EC_POINT_new(group);
  if (!l) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    return 0;
  }
  EC_POINT *r = EC_POINT_new(group);
  if (!r) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    return 0;
  }

  if (!EC_POINT_mul(group, l, &ctx->x, NULL, NULL, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    return 0;
  }

  EC_POINT *M = EC_POINT_new(group);
  if (!EC_POINT_oct2point(group, M, M_bytes, sizeof(M_bytes), bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    return 0;
  }

  if (!EC_POINT_mul(group, r, NULL, M, &ctx->w0, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    return 0;
  }

  ctx->X = EC_POINT_new(group);
  if (!EC_POINT_add(group, ctx->X, l, r, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    return 0;
  }

  int written = EC_POINT_point2oct(group, ctx->X, POINT_CONVERSION_UNCOMPRESSED,
                                   out, max_out_len, bn_ctx);
  if (!written) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    return 0;
  }
  *out_len = written;

  OPENSSL_memcpy(ctx->share, out, written);
  ctx->share_len = written;
  ctx->state = spake2_state_share_generated;

  BN_CTX_end(bn_ctx);
  BN_CTX_free(bn_ctx);
  EC_POINT_free(l);
  EC_POINT_free(r);
  EC_POINT_free(M);

  return 1;
}

static void update_with_length_prefix(SHA256_CTX *sha, const uint8_t *data,
                                      const size_t len) {
  uint8_t len_le[8];
  size_t l = len;
  unsigned i;

  for (i = 0; i < 8; i++) {
    len_le[i] = l & 0xff;
    l >>= 8;
  }

  SHA256_Update(sha, len_le, sizeof(len_le));
  SHA256_Update(sha, data, len);
}

static int compute_transcript_and_confirmation_messages(
    SPAKE2PLUS_CTX *ctx, const uint8_t *share_p, size_t share_p_len,
    const uint8_t *share_v, size_t share_v_len, EC_POINT *Z, EC_POINT *V,
    uint8_t *out_confirm_P, size_t *out_confirm_P_len, uint8_t *out_confirm_V,
    size_t *out_confirm_V_len, uint8_t *out_secret, size_t *out_secret_len) {
  const EC_GROUP *group = EC_group_p256();

  BN_CTX *bn_ctx = BN_CTX_new();
  if (bn_ctx == NULL) {
    return 0;
  }
  BN_CTX_start(bn_ctx);

  uint8_t Z_enc[SPAKE2PLUS_MAX_SHARE_SIZE];
  int Z_enc_len =
      EC_POINT_point2oct(group, ctx->Z, POINT_CONVERSION_UNCOMPRESSED, Z_enc,
                         sizeof(Z_enc), bn_ctx);
  if (!Z_enc_len) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    return 0;
  }
  uint8_t V_enc[SPAKE2PLUS_MAX_SHARE_SIZE];
  int V_enc_len =
      EC_POINT_point2oct(group, ctx->V, POINT_CONVERSION_UNCOMPRESSED, V_enc,
                         sizeof(V_enc), bn_ctx);
  if (!V_enc_len) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    return 0;
  }
  uint8_t w0_enc[SPAKE2PLUS_MAX_VERIFIER_SIZE];
  if (!BN_bn2bin_padded(w0_enc, BN_num_bytes(&ctx->w0), &ctx->w0)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    return 0;
  }

  EC_POINT *M = EC_POINT_new(group);
  if (!EC_POINT_oct2point(group, M, M_bytes, sizeof(M_bytes), bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    return 0;
  }

  EC_POINT *N = EC_POINT_new(group);
  if (!EC_POINT_oct2point(group, N, N_bytes, sizeof(N_bytes), bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(M);
    return 0;
  }

  uint8_t M_enc[SPAKE2PLUS_MAX_SHARE_SIZE];
  int M_enc_len = EC_POINT_point2oct(group, M, POINT_CONVERSION_UNCOMPRESSED,
                                     M_enc, sizeof(M_enc), bn_ctx);
  if (!M_enc_len) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }
  uint8_t N_enc[SPAKE2PLUS_MAX_SHARE_SIZE];
  int N_enc_len = EC_POINT_point2oct(group, N, POINT_CONVERSION_UNCOMPRESSED,
                                     N_enc, sizeof(N_enc), bn_ctx);
  if (!N_enc_len) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }

  SHA256_CTX sha;
  SHA256_Init(&sha);
  update_with_length_prefix(&sha, ctx->context, ctx->context_len);
  update_with_length_prefix(&sha, ctx->id_prover, ctx->id_prover_len);
  update_with_length_prefix(&sha, ctx->id_verifier, ctx->id_verifier_len);
  update_with_length_prefix(&sha, M_enc, M_enc_len);
  update_with_length_prefix(&sha, N_enc, N_enc_len);
  update_with_length_prefix(&sha, share_p, share_p_len);
  update_with_length_prefix(&sha, share_v, share_v_len);
  update_with_length_prefix(&sha, Z_enc, Z_enc_len);
  update_with_length_prefix(&sha, V_enc, V_enc_len);
  update_with_length_prefix(&sha, w0_enc, BN_num_bytes(&ctx->w0));
  uint8_t K_main[SHA256_DIGEST_LENGTH];
  SHA256_Final(K_main, &sha);

  uint8_t keys[SPAKE2PLUS_MAX_KEY_SIZE * 2];
  const char *confirmation_str = "ConfirmationKeys";
  if (!HKDF(keys, sizeof(keys), EVP_sha256(), K_main, sizeof(K_main), NULL, 0,
            (const uint8_t *)confirmation_str, strlen(confirmation_str))) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }

  uint8_t shared_secret[SPAKE2PLUS_MAX_KEY_SIZE];
  const char *secret_info_str = "SharedKey";
  if (!HKDF(shared_secret, sizeof(shared_secret), EVP_sha256(), K_main,
            sizeof(K_main), NULL, 0, (const uint8_t *)secret_info_str,
            strlen(secret_info_str))) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }

  uint8_t prover_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  unsigned int prover_confirm_len = sizeof(prover_confirm);
  if (HMAC(EVP_sha256(), keys, SPAKE2PLUS_MAX_KEY_SIZE, share_v, share_v_len,
           prover_confirm, &prover_confirm_len) == NULL) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }

  uint8_t verifier_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  unsigned int verifier_confirm_len = sizeof(verifier_confirm);
  if (HMAC(EVP_sha256(), keys + SPAKE2PLUS_MAX_KEY_SIZE,
           SPAKE2PLUS_MAX_KEY_SIZE, share_p, share_p_len, verifier_confirm,
           &verifier_confirm_len) == NULL) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }

  OPENSSL_memcpy(out_confirm_P, prover_confirm, prover_confirm_len);
  *out_confirm_P_len = prover_confirm_len;
  OPENSSL_memcpy(out_confirm_V, verifier_confirm, verifier_confirm_len);
  *out_confirm_V_len = verifier_confirm_len;
  OPENSSL_memcpy(out_secret, shared_secret, sizeof(shared_secret));
  *out_secret_len = sizeof(shared_secret);

  BN_CTX_end(bn_ctx);
  BN_CTX_free(bn_ctx);
  EC_POINT_free(M);
  EC_POINT_free(N);

  return 1;
}

int SPAKE2PLUS_process_prover_share(
    SPAKE2PLUS_CTX *ctx, const uint8_t *share, size_t share_len,
    uint8_t *out_share, size_t *out_share_len, size_t max_out_share_len,
    uint8_t *out_confirm, size_t *out_confirm_len, size_t max_out_confirm_len,
    uint8_t *out_secret, size_t *out_secret_len, size_t max_out_secret_len) {
  if (ctx->role != spake2plus_role_verifier ||
      ctx->state != spake2_state_init ||
      share_len != SPAKE2PLUS_MAX_SHARE_SIZE) {
    return 0;
  }

  BN_CTX *bn_ctx = BN_CTX_new();
  if (bn_ctx == NULL) {
    return 0;
  }
  BN_CTX_start(bn_ctx);

  const EC_GROUP *group = EC_group_p256();
  EC_POINT *l = EC_POINT_new(group);
  if (!l) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    return 0;
  }
  EC_POINT *r = EC_POINT_new(group);
  if (!r) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    return 0;
  }

  if (!EC_POINT_mul(group, l, &ctx->y, NULL, NULL, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    return 0;
  }

  EC_POINT *M = EC_POINT_new(group);
  if (!EC_POINT_oct2point(group, M, M_bytes, sizeof(M_bytes), bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    return 0;
  }

  EC_POINT *N = EC_POINT_new(group);
  if (!EC_POINT_oct2point(group, N, N_bytes, sizeof(N_bytes), bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    return 0;
  }

  if (!EC_POINT_mul(group, r, NULL, N, &ctx->w0, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }

  ctx->Y = EC_POINT_new(group);
  if (!EC_POINT_add(group, ctx->Y, l, r, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }

  int written = EC_POINT_point2oct(group, ctx->Y, POINT_CONVERSION_UNCOMPRESSED,
                                   out_share, max_out_share_len, bn_ctx);
  if (!written) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }
  *out_share_len = written;

  ctx->X = EC_POINT_new(group);
  if (!EC_POINT_oct2point(group, ctx->X, share, share_len, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }

  EC_POINT *r2 = EC_POINT_new(group);
  if (!EC_POINT_mul(group, r2, NULL, M, &ctx->w0, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    return 0;
  }
  if (!EC_POINT_invert(group, r2, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    EC_POINT_free(r2);
    return 0;
  }
  EC_POINT *T = EC_POINT_new(group);
  if (!T) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    EC_POINT_free(r2);
  }
  ctx->Z = EC_POINT_new(group);
  if (!ctx->Z) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    EC_POINT_free(r2);
    EC_POINT_free(T);
  }

  if (!EC_POINT_add(group, T, ctx->X, r2, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    EC_POINT_free(r2);
    EC_POINT_free(T);
    return 0;
  }
  if (!EC_POINT_mul(group, ctx->Z, NULL, T, &ctx->y, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    EC_POINT_free(r2);
    EC_POINT_free(T);
    return 0;
  }

  ctx->V = EC_POINT_new(group);
  if (!EC_POINT_mul(group, ctx->V, NULL, ctx->L, &ctx->y, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    EC_POINT_free(r2);
    EC_POINT_free(T);
    return 0;
  }

  uint8_t prover_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  size_t prover_confirm_len = sizeof(prover_confirm);
  uint8_t verifier_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  size_t verifier_confirm_len = sizeof(verifier_confirm);
  uint8_t shared_secret[SPAKE2PLUS_MAX_KEY_SIZE];
  size_t shared_secret_len = sizeof(shared_secret);
  if (!compute_transcript_and_confirmation_messages(
          ctx, share, share_len, out_share, *out_share_len, ctx->Z, ctx->V,
          prover_confirm, &prover_confirm_len, verifier_confirm,
          &verifier_confirm_len, shared_secret, &shared_secret_len)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(l);
    EC_POINT_free(r);
    EC_POINT_free(M);
    EC_POINT_free(N);
    EC_POINT_free(r2);
    EC_POINT_free(T);
    return 0;
  }

  size_t len = max_out_confirm_len < verifier_confirm_len
                   ? max_out_confirm_len
                   : verifier_confirm_len;
  OPENSSL_memcpy(out_confirm, verifier_confirm, len);
  *out_confirm_len = len;

  OPENSSL_memcpy(ctx->confirm, prover_confirm, prover_confirm_len);
  ctx->confirm_len = prover_confirm_len;

  len = max_out_secret_len < sizeof(shared_secret) ? max_out_secret_len
                                                   : sizeof(shared_secret);
  OPENSSL_memcpy(out_secret, shared_secret, len);
  *out_secret_len = len;

  ctx->state = spake2_state_key_generated;

  BN_CTX_end(bn_ctx);
  BN_CTX_free(bn_ctx);
  EC_POINT_free(l);
  EC_POINT_free(r);
  EC_POINT_free(M);
  EC_POINT_free(N);
  EC_POINT_free(r2);
  EC_POINT_free(T);

  return 1;
}

int SPAKE2PLUS_compute_prover_confirmation(
    SPAKE2PLUS_CTX *ctx, const uint8_t *share, size_t share_len,
    const uint8_t *confirm, size_t confirm_len, uint8_t *out_confirm,
    size_t *out_confirm_len, size_t max_out_confirm_len, uint8_t *out_secret,
    size_t *out_secret_len, size_t max_out_secret_len) {
  if (ctx->role != spake2plus_role_prover ||
      ctx->state != spake2_state_share_generated ||
      share_len != SPAKE2PLUS_MAX_SHARE_SIZE ||
      confirm_len != SPAKE2PLUS_MAX_CONFIRM_SIZE) {
    return 0;
  }

  const EC_GROUP *group = EC_group_p256();
  BN_CTX *bn_ctx = BN_CTX_new();
  if (bn_ctx == NULL) {
    return 0;
  }
  BN_CTX_start(bn_ctx);

  ctx->Y = EC_POINT_new(group);
  int result = EC_POINT_oct2point(group, ctx->Y, share, share_len, bn_ctx);
  if (!result) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    return 0;
  }

  EC_POINT *N = EC_POINT_new(group);
  if (!EC_POINT_oct2point(group, N, N_bytes, sizeof(N_bytes), bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    return 0;
  }

  EC_POINT *r = EC_POINT_new(group);
  if (!r) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    return 0;
  }
  if (!EC_POINT_mul(group, r, NULL, N, &ctx->w0, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(r);
    return 0;
  }
  if (!EC_POINT_invert(group, r, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(r);
    return 0;
  }
  EC_POINT *t = EC_POINT_new(group);
  if (!t) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(r);
    return 0;
  }
  if (!EC_POINT_add(group, t, ctx->Y, r, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(r);
    EC_POINT_free(t);
    return 0;
  }

  ctx->Z = EC_POINT_new(group);
  if (!EC_POINT_mul(group, ctx->Z, NULL, t, &ctx->x, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(r);
    EC_POINT_free(t);
    return 0;
  }

  ctx->V = EC_POINT_new(group);
  if (!EC_POINT_mul(group, ctx->V, NULL, t, &ctx->w1, bn_ctx)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(r);
    EC_POINT_free(t);
    return 0;
  }

  uint8_t prover_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  size_t prover_confirm_len = sizeof(prover_confirm);
  uint8_t verifier_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  size_t verifier_confirm_len = sizeof(verifier_confirm);
  uint8_t shared_secret[SPAKE2PLUS_MAX_KEY_SIZE];
  size_t shared_secret_len = sizeof(shared_secret);
  if (!compute_transcript_and_confirmation_messages(
          ctx, ctx->share, ctx->share_len, share, share_len, ctx->Z, ctx->V,
          prover_confirm, &prover_confirm_len, verifier_confirm,
          &verifier_confirm_len, shared_secret, &shared_secret_len)) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(r);
    EC_POINT_free(t);
    return 0;
  }

  if (verifier_confirm_len != confirm_len ||
      OPENSSL_memcmp(verifier_confirm, confirm, verifier_confirm_len) != 0) {
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);
    EC_POINT_free(r);
    EC_POINT_free(t);
    return 0;
  }

  size_t len = max_out_confirm_len < verifier_confirm_len
                   ? max_out_confirm_len
                   : verifier_confirm_len;
  OPENSSL_memcpy(out_confirm, prover_confirm, len);
  *out_confirm_len = len;

  len = max_out_secret_len < sizeof(shared_secret) ? max_out_secret_len
                                                   : sizeof(shared_secret);
  OPENSSL_memcpy(out_secret, shared_secret, len);
  *out_secret_len = len;

  ctx->state = spake2_state_key_generated;

  BN_CTX_end(bn_ctx);
  BN_CTX_free(bn_ctx);
  EC_POINT_free(r);
  EC_POINT_free(t);

  return 1;
}

int SPAKE2PLUS_verify_prover_confirmation(SPAKE2PLUS_CTX *ctx,
                                          const uint8_t *confirm,
                                          size_t confirm_len) {
  if (ctx->role != spake2plus_role_verifier ||
      ctx->state != spake2_state_key_generated ||
      confirm_len != SPAKE2PLUS_MAX_CONFIRM_SIZE) {
    return 0;
  }

  if (ctx->confirm_len != confirm_len ||
      OPENSSL_memcmp(ctx->confirm, confirm, confirm_len) != 0) {
    return 0;
  }

  return 1;
}
