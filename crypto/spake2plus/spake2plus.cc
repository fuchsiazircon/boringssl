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

static const uint8_t kDefaultAdditionalData[32] = {0};

// https://www.rfc-editor.org/rfc/rfc9383.html#appendix-B
// M =
// 02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f
// seed: 1.2.840.10045.3.1.7 point generation seed (M)
//
// echo 02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f | xxd
// -r -p | xxd -i
//
// static uint8_t M_bytes[] = {
//    0x02, 0x88, 0x6e, 0x2f, 0x97, 0xac, 0xe4, 0x6e, 0x55, 0xba, 0x9d,
//    0xd7, 0x24, 0x25, 0x79, 0xf2, 0x99, 0x3b, 0x64, 0xe1, 0x6e, 0xf3,
//    0xdc, 0xab, 0x95, 0xaf, 0xd4, 0x97, 0x33, 0x3d, 0x8f, 0xa1, 0x2f};
//
// Then hexdump uncompressed versions.
//

static const uint8_t kM_bytes[] = {
    0x04, 0x88, 0x6e, 0x2f, 0x97, 0xac, 0xe4, 0x6e, 0x55, 0xba, 0x9d,
    0xd7, 0x24, 0x25, 0x79, 0xf2, 0x99, 0x3b, 0x64, 0xe1, 0x6e, 0xf3,
    0xdc, 0xab, 0x95, 0xaf, 0xd4, 0x97, 0x33, 0x3d, 0x8f, 0xa1, 0x2f,
    0x5f, 0xf3, 0x55, 0x16, 0x3e, 0x43, 0xce, 0x22, 0x4e, 0x0b, 0x0e,
    0x65, 0xff, 0x02, 0xac, 0x8e, 0x5c, 0x7b, 0xe0, 0x94, 0x19, 0xc7,
    0x85, 0xe0, 0xca, 0x54, 0x7d, 0x55, 0xa1, 0x2e, 0x2d, 0x20};

// https://www.rfc-editor.org/rfc/rfc9383.html#appendix-B
// N =
// 03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49
// seed: 1.2.840.10045.3.1.7 point generation seed (N)
//
// echo 03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49 | xxd
// -r -p | xxd -i
//
// static uint8_t N_bytes[] = {
//    0x03, 0xd8, 0xbb, 0xd6, 0xc6, 0x39, 0xc6, 0x29, 0x37, 0xb0, 0x4d,
//    0x99, 0x7f, 0x38, 0xc3, 0x77, 0x07, 0x19, 0xc6, 0x29, 0xd7, 0x01,
//    0x4d, 0x49, 0xa2, 0x4b, 0x4f, 0x98, 0xba, 0xa1, 0x29, 0x2b, 0x49};
// }
//
// Then hexdump uncompressd versions.
//

static const uint8_t kN_bytes[] = {
    0x04, 0xd8, 0xbb, 0xd6, 0xc6, 0x39, 0xc6, 0x29, 0x37, 0xb0, 0x4d,
    0x99, 0x7f, 0x38, 0xc3, 0x77, 0x07, 0x19, 0xc6, 0x29, 0xd7, 0x01,
    0x4d, 0x49, 0xa2, 0x4b, 0x4f, 0x98, 0xba, 0xa1, 0x29, 0x2b, 0x49,
    0x07, 0xd6, 0x0a, 0xa6, 0xbf, 0xad, 0xe4, 0x50, 0x08, 0xa6, 0x36,
    0x33, 0x7f, 0x51, 0x68, 0xc6, 0x4d, 0x9b, 0xd3, 0x60, 0x34, 0x80,
    0x8c, 0xd5, 0x64, 0x49, 0x0b, 0x1e, 0x65, 0x6e, 0xdb, 0xe7};

static int ec_scalar_to_sized_buffer(const EC_GROUP *group, EC_SCALAR *s,
                                     uint8_t *out_buf, size_t out_len) {
  uint8_t tmp_buf[EC_MAX_BYTES];
  size_t out_bytes;

  ec_scalar_to_bytes(group, tmp_buf, &out_bytes, s);
  if (out_bytes != out_len) {
    return 0;
  }
  OPENSSL_memcpy(out_buf, tmp_buf, out_bytes);
  return 1;
}

int SPAKE2PLUS_register(
    const uint8_t *pw, size_t pw_len, const uint8_t *id_prover,
    size_t id_prover_len, const uint8_t *id_verifier, size_t id_verifier_len,
    uint8_t out_pw_representative_w0[SPAKE2PLUS_VERIFIER_SIZE],
    uint8_t out_pw_representative_w1[SPAKE2PLUS_VERIFIER_SIZE],
    uint8_t out_registration_record[SPAKE2PLUS_REGISTRATION_RECORD_SIZE]) {
  EC_SCALAR w0, w1;

  // Offline registration format from:
  // https://www.rfc-editor.org/rfc/rfc9383.html#section-3.2
  CBB mhf_input, child;
  CBB_zero(&mhf_input);
  if (!CBB_init(&mhf_input, pw_len + id_prover_len + id_verifier_len) ||  //
      !CBB_add_u16_length_prefixed(&mhf_input, &child) ||                 //
      !CBB_add_bytes(&child, pw, pw_len) ||                               //
      !CBB_flush(&mhf_input) ||                                           //
      !CBB_add_u16_length_prefixed(&mhf_input, &child) ||                 //
      !CBB_add_bytes(&child, id_prover, id_prover_len) ||                 //
      !CBB_flush(&mhf_input) ||                                           //
      !CBB_add_u16_length_prefixed(&mhf_input, &child) ||                 //
      !CBB_add_bytes(&child, id_verifier, id_verifier_len) ||             //
      !CBB_flush(&mhf_input)) {
    CBB_cleanup(&mhf_input);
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
  uint8_t key[SPAKE2PLUS_PBKDF_OUTPUT_SIZE];
  int result =
      EVP_PBE_scrypt((const char *)CBB_data(&mhf_input), CBB_len(&mhf_input),
                     nullptr, 0, 16384 /* N */, 8 /* r */, 1 /* p */,
                     0 /* max_mem */, key, SPAKE2PLUS_PBKDF_OUTPUT_SIZE);
  CBB_cleanup(&mhf_input);
  if (!result) {
    return 0;
  }

  const EC_GROUP *group = EC_group_p256();
  BN_ULONG w0_words[SPAKE2PLUS_PW_REPRESENTATIVE_WORDS];
  bn_big_endian_to_words(w0_words, SPAKE2PLUS_PW_REPRESENTATIVE_WORDS, key,
                         SPAKE2PLUS_PW_REPRESENTATIVE_SIZE);
  ec_scalar_reduce(group, &w0, w0_words, SPAKE2PLUS_PW_REPRESENTATIVE_WORDS);

  BN_ULONG w1_words[SPAKE2PLUS_PW_REPRESENTATIVE_WORDS];
  bn_big_endian_to_words(w1_words, SPAKE2PLUS_PW_REPRESENTATIVE_WORDS,
                         key + SPAKE2PLUS_PW_REPRESENTATIVE_SIZE,
                         SPAKE2PLUS_PW_REPRESENTATIVE_SIZE);
  ec_scalar_reduce(group, &w1, w1_words, SPAKE2PLUS_PW_REPRESENTATIVE_WORDS);

  EC_JACOBIAN L_j;
  EC_AFFINE L;
  if (!ec_scalar_to_sized_buffer(group, &w0, out_pw_representative_w0,
                                 SPAKE2PLUS_VERIFIER_SIZE) ||  //
      !ec_scalar_to_sized_buffer(group, &w1, out_pw_representative_w1,
                                 SPAKE2PLUS_VERIFIER_SIZE) ||  //
      !ec_point_mul_scalar_base(group, &L_j, &w1) ||           //
      !ec_jacobian_to_affine(group, &L, &L_j) ||               //
      !ec_point_to_bytes(group, &L, POINT_CONVERSION_UNCOMPRESSED,
                         out_registration_record,
                         SPAKE2PLUS_REGISTRATION_RECORD_SIZE)) {
    return 0;
  }

  return 1;
}

SPAKE2PLUS_CTX *SPAKE2PLUS_CTX_new_context(
    enum spake2plus_role_t role, const uint8_t *context, size_t context_len,
    const uint8_t *id_prover, size_t id_prover_len, const uint8_t *id_verifier,
    size_t id_verifier_len, const uint8_t *pw_representative_w0,
    size_t pw_representative_w0_len, const uint8_t *pw_representative_w1,
    size_t pw_representative_w1_len, const uint8_t *registration_record,
    size_t registration_record_len, BIGNUM *x, BIGNUM *y) {
  SPAKE2PLUS_CTX *ctx = nullptr;
  const EC_GROUP *group = EC_group_p256();
  if (role == spake2plus_role_prover &&    //
      (pw_representative_w0 == nullptr ||  //
       pw_representative_w1 == nullptr ||  //
       registration_record != nullptr ||   //
       y != nullptr)) {
    goto err;
  } else if (role == spake2plus_role_verifier &&
             (pw_representative_w0 == nullptr ||  //
              pw_representative_w1 != nullptr ||  //
              registration_record == nullptr ||   //
              x != nullptr)) {
    goto err;
  }

  if (!(ctx = reinterpret_cast<SPAKE2PLUS_CTX *>(
            OPENSSL_zalloc(sizeof(SPAKE2PLUS_CTX))))) {
    goto err;
  }

  ctx->role = role;
  BSSL_CHECK(
      ec_point_from_uncompressed(group, &ctx->M, kM_bytes, sizeof(kM_bytes)));
  BSSL_CHECK(
      ec_point_from_uncompressed(group, &ctx->N, kN_bytes, sizeof(kN_bytes)));

  CBS context_cbs, prover_name_cbs, verifier_name_cbs;
  CBS_init(&context_cbs, context, context_len);
  CBS_init(&prover_name_cbs, id_prover, id_prover_len);
  CBS_init(&verifier_name_cbs, id_verifier, id_verifier_len);
  if (!CBS_stow(&context_cbs, &ctx->context, &ctx->context_len) ||
      !CBS_stow(&prover_name_cbs, &ctx->id_prover, &ctx->id_prover_len) ||
      !CBS_stow(&verifier_name_cbs, &ctx->id_verifier, &ctx->id_verifier_len)) {
    goto err;
  }

  if ((pw_representative_w0 != nullptr &&
       !ec_scalar_from_bytes(group, &ctx->w0, pw_representative_w0,
                             pw_representative_w0_len)) ||  //
      (pw_representative_w1 != nullptr &&
       !ec_scalar_from_bytes(group, &ctx->w1, pw_representative_w1,
                             pw_representative_w1_len)) ||  //
      (registration_record != nullptr &&
       !ec_point_from_uncompressed(group, &ctx->L, registration_record,
                                   registration_record_len)) ||     //
      (x != nullptr && !ec_bignum_to_scalar(group, &ctx->x, x)) ||  //
      (x == nullptr && !ec_random_nonzero_scalar(group, &ctx->x,
                                                 kDefaultAdditionalData)) ||  //
      (y != nullptr && !ec_bignum_to_scalar(group, &ctx->y, y)) ||            //
      (y == nullptr &&
       !ec_random_nonzero_scalar(group, &ctx->y, kDefaultAdditionalData))) {
    goto err;
  }

  ctx->state = spake2plus_state_init;
  return ctx;

err:
  SPAKE2PLUS_CTX_free(ctx);
  return nullptr;
}

SPAKE2PLUS_CTX *SPAKE2PLUS_CTX_new_prover(
    const uint8_t *context, size_t context_len, const uint8_t *id_prover,
    size_t id_prover_len, const uint8_t *id_verifier, size_t id_verifier_len,
    const uint8_t *pw_representative_w0, size_t pw_representative_w0_len,
    const uint8_t *pw_representative_w1, size_t pw_representative_w1_len) {
  return SPAKE2PLUS_CTX_new_context(
      spake2plus_role_prover, context, context_len, id_prover, id_prover_len,
      id_verifier, id_verifier_len, pw_representative_w0,
      pw_representative_w0_len, pw_representative_w1, pw_representative_w1_len,
      nullptr, 0, nullptr, nullptr);
}

SPAKE2PLUS_CTX *SPAKE2PLUS_CTX_new_verifier(
    const uint8_t *context, size_t context_len, const uint8_t *id_prover,
    size_t id_prover_len, const uint8_t *id_verifier, size_t id_verifier_len,
    const uint8_t *pw_representative_w0, size_t pw_representative_w0_len,
    const uint8_t *registration_record, size_t registration_record_len) {
  return SPAKE2PLUS_CTX_new_context(
      spake2plus_role_verifier, context, context_len, id_prover, id_prover_len,
      id_verifier, id_verifier_len, pw_representative_w0,
      pw_representative_w0_len, nullptr, 0, registration_record,
      registration_record_len, nullptr, nullptr);
}

void SPAKE2PLUS_CTX_free(SPAKE2PLUS_CTX *ctx) {
  if (ctx == nullptr) {
    return;
  }

  OPENSSL_free(ctx->context);
  OPENSSL_free(ctx->id_prover);
  OPENSSL_free(ctx->id_verifier);
  OPENSSL_free(ctx);
}


// https://www.rfc-editor.org/rfc/rfc9383.html#section-3.3
int SPAKE2PLUS_generate_prover_share(SPAKE2PLUS_CTX *ctx, uint8_t *out,
                                     size_t *out_len, size_t max_out_len) {
  if (ctx->role != spake2plus_role_prover ||
      ctx->state != spake2plus_state_init) {
    return 0;
  }

  const EC_GROUP *group = EC_group_p256();
  EC_JACOBIAN l;
  if (!ec_point_mul_scalar_base(group, &l, &ctx->x)) {
    return 0;
  }

  EC_JACOBIAN M_j;
  ec_affine_to_jacobian(group, &M_j, &ctx->M);

  EC_JACOBIAN r;
  if (!ec_point_mul_scalar(group, &r, &M_j, &ctx->w0)) {
    return 0;
  }

  EC_JACOBIAN X_j;
  group->meth->add(group, &X_j, &l, &r);
  if (!ec_jacobian_to_affine(group, &ctx->X, &X_j)) {
    return 0;
  }

  size_t written = ec_point_to_bytes(
      group, &ctx->X, POINT_CONVERSION_UNCOMPRESSED, out, max_out_len);
  if (!written) {
    return 0;
  }

  *out_len = written;
  OPENSSL_memcpy(ctx->share, out, written);
  ctx->share_len = written;
  ctx->state = spake2plus_state_share_generated;

  return 1;
}

static void update_with_length_prefix(SHA256_CTX *sha, const uint8_t *data,
                                      const size_t len) {
  uint8_t len_le[8];
  CRYPTO_store_u64_le(len_le, (uint64_t)len);
  SHA256_Update(sha, len_le, sizeof(len_le));
  SHA256_Update(sha, data, len);
}

static int compute_transcript_and_confirmation_messages(
    SPAKE2PLUS_CTX *ctx, const uint8_t *share_p, size_t share_p_len,
    const uint8_t *share_v, size_t share_v_len, uint8_t *out_confirm_P,
    size_t *out_confirm_P_len, uint8_t *out_confirm_V,
    size_t *out_confirm_V_len, uint8_t *out_secret, size_t *out_secret_len) {
  const EC_GROUP *group = EC_group_p256();

  uint8_t V_enc[SPAKE2PLUS_MAX_SHARE_SIZE];
  uint8_t Z_enc[SPAKE2PLUS_MAX_SHARE_SIZE];
  size_t Z_enc_len, V_enc_len;
  if (!(Z_enc_len =
            ec_point_to_bytes(group, &ctx->Z, POINT_CONVERSION_UNCOMPRESSED,
                              Z_enc, sizeof(Z_enc))) ||  //
      (!(V_enc_len =
             ec_point_to_bytes(group, &ctx->V, POINT_CONVERSION_UNCOMPRESSED,
                               V_enc, sizeof(V_enc))))) {
    return 0;
  }

  uint8_t w0_enc[SPAKE2PLUS_VERIFIER_SIZE];
  if (!ec_scalar_to_sized_buffer(group, &ctx->w0, w0_enc,
                                 SPAKE2PLUS_VERIFIER_SIZE)) {
    return 0;
  }

  uint8_t K_main[SHA256_DIGEST_LENGTH];
  SHA256_CTX sha;
  SHA256_Init(&sha);
  update_with_length_prefix(&sha, ctx->context, ctx->context_len);
  update_with_length_prefix(&sha, ctx->id_prover, ctx->id_prover_len);
  update_with_length_prefix(&sha, ctx->id_verifier, ctx->id_verifier_len);
  update_with_length_prefix(&sha, kM_bytes, sizeof(kM_bytes));
  update_with_length_prefix(&sha, kN_bytes, sizeof(kN_bytes));
  update_with_length_prefix(&sha, share_p, share_p_len);
  update_with_length_prefix(&sha, share_v, share_v_len);
  update_with_length_prefix(&sha, Z_enc, Z_enc_len);
  update_with_length_prefix(&sha, V_enc, V_enc_len);
  update_with_length_prefix(&sha, w0_enc, SPAKE2PLUS_VERIFIER_SIZE);
  SHA256_Final(K_main, &sha);

  const char confirmation_str[] = "ConfirmationKeys";
  uint8_t keys[SPAKE2PLUS_MAX_KEY_SIZE * 2];
  if (!HKDF(keys, sizeof(keys), EVP_sha256(), K_main, sizeof(K_main), nullptr,
            0, (const uint8_t *)confirmation_str, strlen(confirmation_str))) {
    return 0;
  }

  const char secret_info_str[] = "SharedKey";
  uint8_t shared_secret[SPAKE2PLUS_MAX_KEY_SIZE];
  if (!HKDF(shared_secret, sizeof(shared_secret), EVP_sha256(), K_main,
            sizeof(K_main), nullptr, 0, (const uint8_t *)secret_info_str,
            strlen(secret_info_str))) {
    return 0;
  }

  uint8_t prover_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  unsigned int prover_confirm_len;
  prover_confirm_len = sizeof(prover_confirm);
  if (HMAC(EVP_sha256(), keys, SPAKE2PLUS_MAX_KEY_SIZE, share_v, share_v_len,
           prover_confirm, &prover_confirm_len) == nullptr) {
    return 0;
  }

  uint8_t verifier_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  unsigned int verifier_confirm_len;
  verifier_confirm_len = sizeof(verifier_confirm);
  if (HMAC(EVP_sha256(), keys + SPAKE2PLUS_MAX_KEY_SIZE,
           SPAKE2PLUS_MAX_KEY_SIZE, share_p, share_p_len, verifier_confirm,
           &verifier_confirm_len) == nullptr) {
    return 0;
  }

  OPENSSL_memcpy(out_confirm_P, prover_confirm, prover_confirm_len);
  *out_confirm_P_len = prover_confirm_len;
  OPENSSL_memcpy(out_confirm_V, verifier_confirm, verifier_confirm_len);
  *out_confirm_V_len = verifier_confirm_len;
  OPENSSL_memcpy(out_secret, shared_secret, sizeof(shared_secret));
  *out_secret_len = sizeof(shared_secret);

  return 1;
}

// https://www.rfc-editor.org/rfc/rfc9383.html#section-3.3
int SPAKE2PLUS_process_prover_share(
    SPAKE2PLUS_CTX *ctx, const uint8_t *share, size_t share_len,
    uint8_t *out_share, size_t *out_share_len, size_t max_out_share_len,
    uint8_t *out_confirm, size_t *out_confirm_len, size_t max_out_confirm_len,
    uint8_t *out_secret, size_t *out_secret_len, size_t max_out_secret_len) {
  if (ctx->role != spake2plus_role_verifier ||
      ctx->state != spake2plus_state_init ||
      share_len != SPAKE2PLUS_MAX_SHARE_SIZE) {
    return 0;
  }
  const EC_GROUP *group = EC_group_p256();
  EC_JACOBIAN l, r, M_j, N_j;
  ec_affine_to_jacobian(group, &M_j, &ctx->M);
  ec_affine_to_jacobian(group, &N_j, &ctx->N);
  if (!ec_point_mul_scalar_base(group, &l, &ctx->y) ||
      !ec_point_mul_scalar(group, &r, &N_j, &ctx->w0)) {
    return 0;
  }

  EC_JACOBIAN Y_j;
  group->meth->add(group, &Y_j, &l, &r);
  if (!ec_jacobian_to_affine(group, &ctx->Y, &Y_j)) {
    return 0;
  }

  size_t written =
      ec_point_to_bytes(group, &ctx->Y, POINT_CONVERSION_UNCOMPRESSED,
                        out_share, max_out_share_len);
  if (!written) {
    return 0;
  }
  *out_share_len = written;

  if (!ec_point_from_uncompressed(group, &ctx->X, share, share_len)) {
    return 0;
  }

  EC_JACOBIAN r2;
  if (!ec_point_mul_scalar(group, &r2, &M_j, &ctx->w0)) {
    return 0;
  }

  ec_felem_neg(group, &r2.Y, &r2.Y);

  EC_JACOBIAN X_j, T;
  ec_affine_to_jacobian(group, &X_j, &ctx->X);
  group->meth->add(group, &T, &X_j, &r2);

  EC_JACOBIAN tmp;
  if (!ec_point_mul_scalar(group, &tmp, &T, &ctx->y) ||  //
      !ec_jacobian_to_affine(group, &ctx->Z, &tmp)) {
    return 0;
  }

  EC_JACOBIAN L_j;
  ec_affine_to_jacobian(group, &L_j, &ctx->L);
  if (!ec_point_mul_scalar(group, &tmp, &L_j, &ctx->y) ||  //
      !ec_jacobian_to_affine(group, &ctx->V, &tmp)) {
    return 0;
  }

  uint8_t prover_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  uint8_t verifier_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  uint8_t shared_secret[SPAKE2PLUS_MAX_KEY_SIZE];
  size_t prover_confirm_len = sizeof(prover_confirm);
  size_t verifier_confirm_len = sizeof(verifier_confirm);
  size_t shared_secret_len = sizeof(shared_secret);
  if (!compute_transcript_and_confirmation_messages(
          ctx, share, share_len, out_share, *out_share_len, prover_confirm,
          &prover_confirm_len, verifier_confirm, &verifier_confirm_len,
          shared_secret, &shared_secret_len)) {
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

  ctx->state = spake2plus_state_key_generated;

  return 1;
}

int SPAKE2PLUS_compute_prover_confirmation(
    SPAKE2PLUS_CTX *ctx, const uint8_t *share, size_t share_len,
    const uint8_t *confirm, size_t confirm_len, uint8_t *out_confirm,
    size_t *out_confirm_len, size_t max_out_confirm_len, uint8_t *out_secret,
    size_t *out_secret_len, size_t max_out_secret_len) {
  if (ctx->role != spake2plus_role_prover ||
      ctx->state != spake2plus_state_share_generated ||
      share_len != SPAKE2PLUS_MAX_SHARE_SIZE ||
      confirm_len != SPAKE2PLUS_MAX_CONFIRM_SIZE) {
    return 0;
  }
  const EC_GROUP *group = EC_group_p256();

  if (!ec_point_from_uncompressed(group, &ctx->Y, share, share_len)) {
    return 0;
  }

  EC_JACOBIAN N_j;
  ec_affine_to_jacobian(group, &N_j, &ctx->N);

  EC_JACOBIAN r;
  if (!ec_point_mul_scalar(group, &r, &N_j, &ctx->w0)) {
    return 0;
  }

  ec_felem_neg(group, &r.Y, &r.Y);

  EC_JACOBIAN Y_j;
  ec_affine_to_jacobian(group, &Y_j, &ctx->Y);

  EC_JACOBIAN t;
  group->meth->add(group, &t, &Y_j, &r);

  EC_JACOBIAN tmp;
  if (!ec_point_mul_scalar(group, &tmp, &t, &ctx->x) ||   //
      !ec_jacobian_to_affine(group, &ctx->Z, &tmp) ||     //
      !ec_point_mul_scalar(group, &tmp, &t, &ctx->w1) ||  //
      !ec_jacobian_to_affine(group, &ctx->V, &tmp)) {
    return 0;
  }

  uint8_t prover_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  size_t prover_confirm_len = sizeof(prover_confirm);
  uint8_t verifier_confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  size_t verifier_confirm_len = sizeof(verifier_confirm);
  uint8_t shared_secret[SPAKE2PLUS_MAX_KEY_SIZE];
  size_t shared_secret_len = sizeof(shared_secret);
  if (!compute_transcript_and_confirmation_messages(
          ctx, ctx->share, ctx->share_len, share, share_len, prover_confirm,
          &prover_confirm_len, verifier_confirm, &verifier_confirm_len,
          shared_secret, &shared_secret_len) ||  //
      verifier_confirm_len != confirm_len ||     //
      CRYPTO_memcmp(verifier_confirm, confirm, verifier_confirm_len) != 0) {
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

  ctx->state = spake2plus_state_key_generated;

  return 1;
}

int SPAKE2PLUS_verify_prover_confirmation(SPAKE2PLUS_CTX *ctx,
                                          const uint8_t *confirm,
                                          size_t confirm_len) {
  if (ctx->role != spake2plus_role_verifier ||
      ctx->state != spake2plus_state_key_generated ||
      confirm_len != SPAKE2PLUS_MAX_CONFIRM_SIZE) {
    return 0;
  }

  if (ctx->confirm_len != confirm_len ||
      CRYPTO_memcmp(ctx->confirm, confirm, confirm_len) != 0) {
    return 0;
  }

  return 1;
}
