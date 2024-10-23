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

#include "../fipsmodule/ec/internal.h"

#if defined(__cplusplus)
extern "C" {
#endif

// SPAKE2+.
//
// SPAKE2+ is an augmented password-authenticated key-exchange. It allows
// two parties, a prover and verifier, to derive a strong shared key with no
// risk of disclosing the password, known only to the prover, to the verifier.
// (But note that the verifier can still attempt an offline, brute-force attack
// to recover the password.)
//
// This is an implementation of SPAKE2+ using P-256 as the group, SHA256 as
// the hash function, HKDF-SHA256 as the key derivation function, and
// HMAC-SHA256 as the message authentication code.
//
// See https://datatracker.ietf.org/doc/html/rfc9383

#define SPAKE2PLUS_PW_VERIFIER_SIZE 32
#define SPAKE2PLUS_REGISTRATION_RECORD_SIZE 65

// SPAKE2PLUS_register computes the values needed in the offline registration
// step of the SPAKE2+ protocol. See the following for more details:
// https://datatracker.ietf.org/doc/html/rfc9383#section-3.2
//
// The |pw| argument is the mandatory prover password. The
// |out_pw_verifier_w0|, |out_pw_verifier_w1|, and
// |out_registration_record| arguments are where the password verifiers
// (w0 and w1) and registration record (L) are stored, respectively. The
// verifier is given |out_pw_verifier_w0| and |out_registration_record| in order
// to run the online portion of the protocol.
OPENSSL_EXPORT int SPAKE2PLUS_register(
    uint8_t out_pw_verifier_w0[SPAKE2PLUS_PW_VERIFIER_SIZE],
    uint8_t out_pw_verifier_w1[SPAKE2PLUS_PW_VERIFIER_SIZE],
    uint8_t out_registration_record[SPAKE2PLUS_REGISTRATION_RECORD_SIZE],
    const uint8_t *pw, size_t pw_len, const uint8_t *id_prover,
    size_t id_prover_len, const uint8_t *id_verifier, size_t id_verifier_len);

// SPAKE2PLUS_CTX_new_prover creates a new |SPAKE2_CTX| for a prover (which can
// only be used for a single execution of the protocol).
//
// The |context| argument is an application-specific value meant to constrain
// the protocol execution. The |pw_verifier_w0| and |pw_verifier_w1|
// arguments are password verifier values computed during the offline
// registration phase of the protocol. The |id_prover| and |id_verifier|
// arguments allow optional, opaque names to be bound into the protocol. See the
// following for more information about how these identities may be chosen:
// https://datatracker.ietf.org/doc/html/rfc9383#name-definition-of-spake2
OPENSSL_EXPORT SPAKE2PLUS_CTX *SPAKE2PLUS_CTX_new_prover(
    const uint8_t *context, size_t context_len, const uint8_t *id_prover,
    size_t id_prover_len, const uint8_t *id_verifier, size_t id_verifier_len,
    const uint8_t *pw_verifier_w0, size_t pw_verifier_w0_len,
    const uint8_t *pw_verifier_w1, size_t pw_verifier_w1_len);

// SPAKE2PLUS_CTX_new_verifier creates a new |SPAKE2_CTX| for a verifier (which
// can only be used for a single execution of the protocol).
//
// The |context| argument is an application-specific value meant to constrain
// the protocol execution. The |pw_verifier_w0| and |registration_record|
// arguments are required, and are computed by the prover via
// |SPAKE2PLUS_register|. Only the prover can produce
// |pw_verifier_w0| and |registration_record|, as they require knowledge
// of the password. The prover must securely transmit this to the verifier
// out-of-band. The |id_prover| and |id_verifier| arguments allow optional,
// opaque names to be bound into the protocol. See the following for more
// information about how these identities may be chosen:
// https://datatracker.ietf.org/doc/html/rfc9383#name-definition-of-spake2
OPENSSL_EXPORT SPAKE2PLUS_CTX *SPAKE2PLUS_CTX_new_verifier(
    const uint8_t *context, size_t context_len, const uint8_t *id_prover,
    size_t id_prover_len, const uint8_t *id_verifier, size_t id_verifier_len,
    const uint8_t *pw_verifier_w0, size_t pw_verifier_w0_len,
    const uint8_t *registration_record, size_t registration_record_len);

// SPAKE2PLUS_CTX_free frees |ctx| and all the resources that it has allocated.
OPENSSL_EXPORT void SPAKE2PLUS_CTX_free(SPAKE2PLUS_CTX *ctx);

// SPAKE2PLUS_MAX_SHARE_SIZE is the maximum size of a SPAKE2+ key share.
#define SPAKE2PLUS_MAX_SHARE_SIZE 65

// SPAKE2PLUS_MAX_CONFIRM_SIZE is the maximum size of a SPAKE2+ key confirmation
// message.
#define SPAKE2PLUS_MAX_CONFIRM_SIZE 32

// SPAKE2PLUS_generate_prover_share computes a SPAKE2+ share given
// |SPAKE2PLUS_CTX|, writes it to |out| and sets |*out_len| to the number of
// bytes written.
//
// At most |max_out_len| bytes are written to |out| and, in order to ensure
// success, |max_out_len| should be at least |SPAKE2PLUS_MAX_SHARE_SIZE| bytes.
//
// This function can only be called once for a given |SPAKE2PLUS_CTX|.
// This function can only be called on the prover.
//
// It returns one on success and zero on error.
OPENSSL_EXPORT int SPAKE2PLUS_generate_prover_share(SPAKE2PLUS_CTX *ctx,
                                                    uint8_t *out,
                                                    size_t *out_len,
                                                    size_t max_out_len);

// SPAKE2PLUS_process_prover_share computes a SPAKE2+ share given
// |SPAKE2PLUS_CTX| and an input share |share|, writes it to |out_share| and
// sets |*out_share_len| to the number of bytes written. It also computes the
// key confirmation message, writes it to |out_confirm|, and sets
// |*out_confirm_len| to the number of bytes written. Finally, it computes the
// shared secret, writes it to |out_secret|, and sets
// |*out_secret_len| to the number of bytes written.
//
// At most |max_out_share_len|, |max_out_confirm_len|, and |max_out_secret_len|
// bytes are written to |out_share|, |out_confirm|, and |out_secret| and, in
// order to ensure success, |max_out_share_len|, |max_out_confirm_len|, and
// |max_out_secret_len| should be at least |SPAKE2PLUS_MAX_SHARE_SIZE|,
// |SPAKE2PLUS_MAX_CONFIRM_SIZE|, and |SPAKE2PLUS_MAX_KEY_SIZE| bytes,
// respectively.
//
// This function can only be called once for a given |SPAKE2PLUS_CTX|.
// This function can only be called on the verifier.
//
// It returns one on success and zero on error.
OPENSSL_EXPORT int SPAKE2PLUS_process_prover_share(
    SPAKE2PLUS_CTX *ctx, uint8_t *out_share, size_t *out_share_len,
    size_t max_out_share_len, uint8_t *out_confirm, size_t *out_confirm_len,
    size_t max_out_confirm_len, uint8_t *out_secret, size_t *out_secret_len,
    size_t max_out_secret_len, const uint8_t *share, size_t share_len);

// SPAKE2PLUS_compute_prover_confirmation computes a SPAKE2+ key confirmation
// message given |SPAKE2PLUS_CTX|, writes it to |out| and sets |*out_len| to the
// number of bytes written. This function is only permitted on the prover.
//
// At most |max_out_confirm_len| bytes are written to |out_confirm| and, in
// order to ensure success, |max_out_confirm_len| should be at least
// |SPAKE2PLUS_MAX_CONFIRM_SIZE| bytes.
//
// At most |max_out_secret_len| bytes of shared secret are written to
// |out_secret| and |*out_secret_len| is set to the number of bytes actually
// written.
//
// This function can only be called once for a given |SPAKE2PLUS_CTX|.
// This function can only be called on the prover.
//
// It returns one on success and zero on error.
OPENSSL_EXPORT int SPAKE2PLUS_compute_prover_confirmation(
    SPAKE2PLUS_CTX *ctx, uint8_t *out_confirm, size_t *out_confirm_len,
    size_t max_out_confirm_len, uint8_t *out_secret, size_t *out_secret_len,
    size_t max_out_secret_len, const uint8_t *share, size_t share_len,
    const uint8_t *verifier_confirm, size_t verifier_confirm_len);

// SPAKE2PLUS_MAX_KEY_SIZE is the maximum amount of key material that SPAKE2+
// will produce.
#define SPAKE2PLUS_MAX_KEY_SIZE 32

// SPAKE2PLUS_verify_prover_confirmation verifies a SPAKE2+ key confirmation
// message |prover_confirm| given |SPAKE2PLUS_CTX|. If successful, it outputs
// the session key to |out|. This function is only permitted on the verifier.
//
// This function can only be called once for a given |SPAKE2PLUS_CTX|.
// This function can only be called on the verifier.
//
// It returns one on success and zero on error.
OPENSSL_EXPORT int SPAKE2PLUS_verify_prover_confirmation(
    SPAKE2PLUS_CTX *ctx, const uint8_t *prover_confirm,
    size_t prover_confirm_len);


enum spake2plus_role_t {
  spake2plus_role_prover,
  spake2plus_role_verifier,
};

enum spake2plus_state_t {
  spake2plus_state_init = 0,
  spake2plus_state_share_generated,
  spake2plus_state_confirm_generated,
  spake2plus_state_key_generated,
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
  // P256 M and N
  EC_AFFINE M;
  EC_AFFINE N;

  // Offline registration information
  EC_SCALAR w0;
  EC_SCALAR w1;
  EC_AFFINE L;

  // Online internal state
  EC_SCALAR x;
  EC_SCALAR y;
  EC_AFFINE X;
  EC_AFFINE Y;
  EC_AFFINE Z;
  EC_AFFINE V;

  // Protocol messages and output values
  uint8_t share[SPAKE2PLUS_MAX_SHARE_SIZE];
  size_t share_len;
  uint8_t confirm[SPAKE2PLUS_MAX_CONFIRM_SIZE];
  size_t confirm_len;
  uint8_t secret[SPAKE2PLUS_MAX_KEY_SIZE];
  size_t secret_len;
};

// RFC 9343 Section 3.2
#define SPAKE2PLUS_PBKDF_OUTPUT_SIZE 80
#define SPAKE2PLUS_PBKDF_OUTPUT_WORDS (SPAKE2PLUS_PBKDF_OUTPUT_SIZE / BN_BYTES)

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

extern "C++" {

BSSL_NAMESPACE_BEGIN

BORINGSSL_MAKE_DELETER(SPAKE2PLUS_CTX, SPAKE2PLUS_CTX_free)

BSSL_NAMESPACE_END

}  // extern C++

#endif

#endif  // OPENSSL_HEADER_SPAKE2PLUS_INTERNAL_H
