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

#ifndef OPENSSL_HEADER_SPAKE2PLUS_INTERNAL_H
#define OPENSSL_HEADER_SPAKE2PLUS_INTERNAL_H

#if defined(__cplusplus)
extern "C" {
#endif  // defined(__cplusplus)

enum spake2plus_role_t {
  spake2plus_role_prover,
  spake2plus_role_verifier,
};

enum spake2plus_state_t {
  spake2_state_init = 0,
  spake2_state_share_generated,
  spake2_state_confirm_generated,
  spake2_state_key_generated
};

struct spake2plus_ctx_st {
  uint8_t *context;
  size_t context_len;
  uint8_t *id_prover;
  size_t id_prover_len;
  uint8_t *id_verifier;
  size_t id_verifier_len;
  enum spake2plus_role_t role;
  enum spake2plus_state_t state;

  // Offline registration information
  BIGNUM w0;
  BIGNUM w1;
  EC_POINT *L;

  // Online internal state
  BIGNUM x;
  BIGNUM y;
  EC_POINT *X;
  EC_POINT *Y;
  EC_POINT *Z;
  EC_POINT *V;

  // Protocol messages and output values
  uint8_t share[SPAKE2PLUS_MAX_SHARE_SIZE];
  size_t share_len;
  uint8_t confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  size_t confirm_len;
  uint8_t secret[SPAKE2PLUS_MAX_KEY_SIZE];
  size_t secret_len;
};

// Internal constructor exposed for test vectors
OPENSSL_EXPORT SPAKE2PLUS_CTX *SPAKE2PLUS_CTX_new_context(
    enum spake2plus_role_t role, const uint8_t *context, size_t context_len,
    const uint8_t *id_prover, size_t id_prover_len, const uint8_t *id_verifier,
    size_t id_verifier_len, const uint8_t *pw_verifier_w0,
    size_t pw_verifier_w0_len, const uint8_t *pw_verifier_w1,
    size_t pw_verifier_w1_len, const uint8_t *registration_record,
    size_t registration_record_len, BIGNUM *x, BIGNUM *y);

#if defined(__cplusplus)
}  // extern C
#endif  // defined(__cplusplus)

#endif  // OPENSSL_HEADER_SPAKE2PLUS_INTERNAL_H
