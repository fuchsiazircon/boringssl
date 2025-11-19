// Copyright 2014 The BoringSSL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <openssl/aead.h>

#include <optional>

#include <assert.h>
#include <string.h>

#include <openssl/cipher.h>
#include <openssl/err.h>
#include <openssl/mem.h>

#include "../../internal.h"
#include "internal.h"

// Macro to emulate iovec APIs where ciphers lack them. This emulation is slow,
// as it copies the entire plaintext and ciphertext.
//
// TODO(crbug.com/383343306): Remove this emulation mechanism once all ciphers
// support the openv or openv_detached API.
#define EVP_AEAD_EMULATE_IOVEC_APIS_IF_NEEDED

// Macro to generate early coverage for iovec APIs. Requires
// |EVP_AEAD_EMULATE_IOVEC_APIS_IF_NEEDED|.
//
// TODO(crbug.com/383343306): Inline this once all ciphers support the openv or
// openv_detached API.
#define EVP_AEAD_ROUTE_ALL_AEAD_THROUGH_IOVEC_APIS

size_t EVP_AEAD_key_length(const EVP_AEAD *aead) { return aead->key_len; }

size_t EVP_AEAD_nonce_length(const EVP_AEAD *aead) { return aead->nonce_len; }

size_t EVP_AEAD_max_overhead(const EVP_AEAD *aead) { return aead->overhead; }

size_t EVP_AEAD_max_tag_len(const EVP_AEAD *aead) { return aead->max_tag_len; }

void EVP_AEAD_CTX_zero(EVP_AEAD_CTX *ctx) {
  OPENSSL_memset(ctx, 0, sizeof(EVP_AEAD_CTX));
}

EVP_AEAD_CTX *EVP_AEAD_CTX_new(const EVP_AEAD *aead, const uint8_t *key,
                               size_t key_len, size_t tag_len) {
  EVP_AEAD_CTX *ctx =
      reinterpret_cast<EVP_AEAD_CTX *>(OPENSSL_malloc(sizeof(EVP_AEAD_CTX)));
  if (!ctx) {
    return nullptr;
  }
  EVP_AEAD_CTX_zero(ctx);

  if (EVP_AEAD_CTX_init(ctx, aead, key, key_len, tag_len, nullptr)) {
    return ctx;
  }

  EVP_AEAD_CTX_free(ctx);
  return nullptr;
}

void EVP_AEAD_CTX_free(EVP_AEAD_CTX *ctx) {
  if (ctx == nullptr) {
    return;
  }
  EVP_AEAD_CTX_cleanup(ctx);
  OPENSSL_free(ctx);
}

int EVP_AEAD_CTX_init(EVP_AEAD_CTX *ctx, const EVP_AEAD *aead,
                      const uint8_t *key, size_t key_len, size_t tag_len,
                      ENGINE *impl) {
  if (!aead->init) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_NO_DIRECTION_SET);
    ctx->aead = nullptr;
    return 0;
  }
  return EVP_AEAD_CTX_init_with_direction(ctx, aead, key, key_len, tag_len,
                                          evp_aead_open);
}

int EVP_AEAD_CTX_init_with_direction(EVP_AEAD_CTX *ctx, const EVP_AEAD *aead,
                                     const uint8_t *key, size_t key_len,
                                     size_t tag_len,
                                     enum evp_aead_direction_t dir) {
  if (key_len != aead->key_len) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_UNSUPPORTED_KEY_SIZE);
    ctx->aead = nullptr;
    return 0;
  }

  ctx->aead = aead;

  int ok;
  if (aead->init) {
    ok = aead->init(ctx, key, key_len, tag_len);
  } else {
    ok = aead->init_with_direction(ctx, key, key_len, tag_len, dir);
  }

  if (!ok) {
    ctx->aead = nullptr;
  }

  return ok;
}

void EVP_AEAD_CTX_cleanup(EVP_AEAD_CTX *ctx) {
  if (ctx->aead == nullptr) {
    return;
  }
  ctx->aead->cleanup(ctx);
  ctx->aead = nullptr;
}

#ifndef EVP_AEAD_ROUTE_ALL_AEAD_THROUGH_IOVEC_APIS
// check_alias returns 1 if |out| is compatible with |in| and 0 otherwise. If
// |in| and |out| alias, we require that |in| == |out|.
static int check_alias(const uint8_t *in, size_t in_len, const uint8_t *out,
                       size_t out_len) {
  if (!buffers_alias(in, in_len, out, out_len)) {
    return 1;
  }

  return in == out;
}
#endif

int EVP_AEAD_CTX_seal(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t *out_len,
                      size_t max_out_len, const uint8_t *nonce,
                      size_t nonce_len, const uint8_t *in, size_t in_len,
                      const uint8_t *ad, size_t ad_len) {
#ifndef EVP_AEAD_ROUTE_ALL_AEAD_THROUGH_IOVEC_APIS
  if (!ctx->aead->seal_scatter) {
#endif
    CRYPTO_IOVEC iovec[1];
    iovec[0].in = in;
    iovec[0].out = out;
    iovec[0].len = in_len;
    CRYPTO_IVEC aadvec[1];
    aadvec[0].in = ad;
    aadvec[0].len = ad_len;
    if (!EVP_AEAD_CTX_sealv(ctx, iovec, 1, out + in_len, out_len,
                            max_out_len - in_len, nonce, nonce_len, aadvec,
                            1)) {
      *out_len = 0;
      return 0;
    }
    *out_len += in_len;
    return 1;
#ifndef EVP_AEAD_ROUTE_ALL_AEAD_THROUGH_IOVEC_APIS
  }

  if (in_len + ctx->aead->overhead < in_len /* overflow */) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_TOO_LARGE);
    goto error;
  }

  if (max_out_len < in_len) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BUFFER_TOO_SMALL);
    goto error;
  }

  if (!check_alias(in, in_len, out, max_out_len)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_OUTPUT_ALIASES_INPUT);
    goto error;
  }

  size_t out_tag_len;
  if (ctx->aead->seal_scatter(ctx, out, out + in_len, &out_tag_len,
                              max_out_len - in_len, nonce, nonce_len, in,
                              in_len, nullptr, 0, ad, ad_len)) {
    *out_len = in_len + out_tag_len;
    return 1;
  }

error:
  // In the event of an error, clear the output buffer so that a caller
  // that doesn't check the return value doesn't send raw data.
  OPENSSL_memset(out, 0, max_out_len);
  *out_len = 0;
  return 0;
#endif
}

int EVP_AEAD_CTX_seal_scatter(const EVP_AEAD_CTX *ctx, uint8_t *out,
                              uint8_t *out_tag, size_t *out_tag_len,
                              size_t max_out_tag_len, const uint8_t *nonce,
                              size_t nonce_len, const uint8_t *in,
                              size_t in_len, const uint8_t *extra_in,
                              size_t extra_in_len, const uint8_t *ad,
                              size_t ad_len) {
#ifndef EVP_AEAD_ROUTE_ALL_AEAD_THROUGH_IOVEC_APIS
  if (!ctx->aead->seal_scatter) {
#endif
    CRYPTO_IOVEC iovec[2];
    iovec[0].in = in;
    iovec[0].out = out;
    iovec[0].len = in_len;
    iovec[1].in = extra_in;
    iovec[1].out = out_tag;
    iovec[1].len = extra_in_len;
    CRYPTO_IVEC aadvec[1];
    aadvec[0].in = ad;
    aadvec[0].len = ad_len;
    if (!EVP_AEAD_CTX_sealv(ctx, iovec, extra_in_len ? 2 : 1,
                            out_tag + extra_in_len, out_tag_len,
                            max_out_tag_len - extra_in_len, nonce, nonce_len,
                            aadvec, 1)) {
      *out_tag_len = 0;
      return 0;
    }
    *out_tag_len += extra_in_len;
    return 1;
#ifndef EVP_AEAD_ROUTE_ALL_AEAD_THROUGH_IOVEC_APIS
  }

  // |in| and |out| may alias exactly, |out_tag| may not alias.
  if (!check_alias(in, in_len, out, in_len) ||
      buffers_alias(out, in_len, out_tag, max_out_tag_len) ||
      buffers_alias(in, in_len, out_tag, max_out_tag_len)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_OUTPUT_ALIASES_INPUT);
    goto error;
  }

  if (!ctx->aead->seal_scatter_supports_extra_in && extra_in_len) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_INVALID_OPERATION);
    goto error;
  }

  if (ctx->aead->seal_scatter(ctx, out, out_tag, out_tag_len, max_out_tag_len,
                              nonce, nonce_len, in, in_len, extra_in,
                              extra_in_len, ad, ad_len)) {
    return 1;
  }

error:
  // In the event of an error, clear the output buffer so that a caller
  // that doesn't check the return value doesn't send raw data.
  OPENSSL_memset(out, 0, in_len);
  OPENSSL_memset(out_tag, 0, max_out_tag_len);
  *out_tag_len = 0;
  return 0;
#endif
}

static bool check_iovec_internal_alias(const CRYPTO_IOVEC iovec[],
                                       size_t num_iovec) {
  for (size_t i = 0; i < num_iovec; ++i) {
    // Same index check.
    if (iovec[i].in != iovec[i].out &&
        buffers_alias(iovec[i].in, iovec[i].len, iovec[i].out, iovec[i].len)) {
      return false;
    }
    // Different index check.
    for (size_t j = i + 1; j < num_iovec; ++j) {
      if (buffers_alias(iovec[i].in, iovec[i].len,  //
                        iovec[j].in, iovec[j].len)) {
        return false;
      }
      if (buffers_alias(iovec[i].in, iovec[i].len,  //
                        iovec[j].out, iovec[j].len)) {
        return false;
      }
      if (buffers_alias(iovec[i].out, iovec[i].len,  //
                        iovec[j].in, iovec[j].len)) {
        return false;
      }
      if (buffers_alias(iovec[i].out, iovec[i].len,  //
                        iovec[j].out, iovec[j].len)) {
        return false;
      }
    }
  }
  return true;
}

static bool check_ivec_buf_alias(const CRYPTO_IVEC ivec[], size_t num_ivec,
                                 const uint8_t *buf, size_t buf_len) {
  for (size_t i = 0; i < num_ivec; ++i) {
    if (buffers_alias(ivec[i].in, ivec[i].len, buf, buf_len)) {
      return false;
    }
  }
  return true;
}

static bool check_iovec_out_ivec_alias(const CRYPTO_IOVEC iovec[],
                                       size_t num_iovec,
                                       const CRYPTO_IVEC ivec[],
                                       size_t num_ivec) {
  for (size_t i = 0; i < num_iovec; ++i) {
    if (!check_ivec_buf_alias(ivec, num_ivec, iovec[i].out, iovec[i].len)) {
      return false;
    }
  }
  return true;
}

static bool check_iovec_buf_alias(const CRYPTO_IOVEC iovec[], size_t num_iovec,
                                  const uint8_t *buf, size_t buf_len) {
  for (size_t i = 0; i < num_iovec; ++i) {
    if (buffers_alias(iovec[i].in, iovec[i].len, buf, buf_len)) {
      return false;
    }
    if (buffers_alias(iovec[i].out, iovec[i].len, buf, buf_len)) {
      return false;
    }
  }
  return true;
}

static bool check_iovec_out_buf_alias(const CRYPTO_IOVEC iovec[],
                                      size_t num_iovec, const uint8_t *buf,
                                      size_t buf_len) {
  for (size_t i = 0; i < num_iovec; ++i) {
    if (buffers_alias(iovec[i].out, iovec[i].len, buf, buf_len)) {
      return false;
    }
  }
  return true;
}

static bool check_iovec_alias(const CRYPTO_IOVEC iovec[], size_t num_iovec,
                              const CRYPTO_IVEC ivec[], size_t num_ivec,
                              const uint8_t *out, size_t out_len,
                              const uint8_t *in1, size_t in1_len,
                              const uint8_t *in2, size_t in2_len) {
  // iovec <-> iovec.
  if (!check_iovec_internal_alias(iovec, num_iovec)) {
    return false;
  }
  // iovec.out <-> ivec.
  if (!check_iovec_out_ivec_alias(iovec, num_iovec, ivec, num_ivec)) {
    return false;
  }
  // iovec <-> out.
  if (!check_iovec_buf_alias(iovec, num_iovec, out, out_len)) {
    return false;
  }
  // iovec.out <-> in1.
  if (!check_iovec_out_buf_alias(iovec, num_iovec, in1, in1_len)) {
    return false;
  }
  // iovec.out <-> in2.
  if (!check_iovec_out_buf_alias(iovec, num_iovec, in2, in2_len)) {
    return false;
  }
  // ivec <-> out.
  if (!check_ivec_buf_alias(ivec, num_ivec, out, out_len)) {
    return false;
  }
  // out <-> in1.
  if (buffers_alias(out, out_len, in1, in1_len)) {
    return false;
  }
  // out <-> in2.
  if (buffers_alias(out, out_len, in2, in2_len)) {
    return false;
  }
  return true;
}

static void clear_iovec(const CRYPTO_IOVEC iovec[], size_t num_iovec) {
  for (size_t i = 0; i < num_iovec; ++i) {
    OPENSSL_memset(iovec[i].out, 0, iovec[i].len);
  }
}

#ifdef EVP_AEAD_EMULATE_IOVEC_APIS_IF_NEEDED
template <class IVEC>
static int flatten_ivec(const IVEC iovec[], size_t num_iovec, uint8_t **outbuf,
                        size_t *outbuf_len) {
  *outbuf_len = bssl::IVEC_Length(iovec, num_iovec);
  uint8_t *p = *outbuf =
      reinterpret_cast<uint8_t *>(OPENSSL_malloc(*outbuf_len));
  if (p == nullptr) {
    return 0;
  }
  for (size_t i = 0; i < num_iovec; ++i) {
    OPENSSL_memcpy(p, iovec[i].in, iovec[i].len);
    p += iovec[i].len;
  }
  return 1;
}

static void separate_into_iovec(const CRYPTO_IOVEC iovec[], size_t num_iovec,
                                uint8_t *out, size_t out_len) {
  for (size_t i = 0; i < num_iovec && out_len > 0; ++i) {
    size_t len = std::min(out_len, iovec[i].len);
    OPENSSL_memcpy(iovec[i].out, out, len);
    out += len;
    out_len -= len;
  }
}
#endif

int EVP_AEAD_CTX_sealv(const EVP_AEAD_CTX *ctx, const CRYPTO_IOVEC iovec[],
                       size_t num_iovec, uint8_t *out_tag, size_t *out_tag_len,
                       size_t max_out_tag_len, const uint8_t *nonce,
                       size_t nonce_len, const CRYPTO_IVEC aadvec[],
                       size_t num_aadvec) {
  if (!bssl::IVEC_IsValid(iovec, num_iovec) ||
      !bssl::IVEC_IsValid(aadvec, num_aadvec)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_TOO_LARGE);
    goto error;
  }

  // |in| and |out| may alias exactly, |out_tag| and |nonce| may not alias.
  if (!check_iovec_alias(iovec, num_iovec, aadvec, num_aadvec, out_tag,
                         max_out_tag_len, nonce, nonce_len, nullptr, 0)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_OUTPUT_ALIASES_INPUT);
    goto error;
  }

  if (!ctx->aead->sealv) {
#ifdef EVP_AEAD_EMULATE_IOVEC_APIS_IF_NEEDED
    uint8_t *in;
    size_t in_len;
    if (!flatten_ivec(iovec, num_iovec, &in, &in_len)) {
      goto error;
    }
    uint8_t *aad;
    size_t aad_len;
    if (!flatten_ivec(aadvec, num_aadvec, &aad, &aad_len)) {
      OPENSSL_free(in);
      goto error;
    }
    uint8_t *out = reinterpret_cast<uint8_t *>(OPENSSL_malloc(in_len));
    int ret = ctx->aead->seal_scatter(ctx, out, out_tag, out_tag_len,
                                      max_out_tag_len, nonce, nonce_len, in,
                                      in_len, nullptr, 0, aad, aad_len);
    OPENSSL_free(aad);
    OPENSSL_free(in);
    if (ret) {
      separate_into_iovec(iovec, num_iovec, out, in_len);
      OPENSSL_free(out);
      return 1;
    }
    OPENSSL_free(out);
    goto error;
#else
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_CTRL_NOT_IMPLEMENTED);
    goto error;
#endif
  }

  if (ctx->aead->sealv(ctx, iovec, num_iovec, out_tag, out_tag_len,
                       max_out_tag_len, nonce, nonce_len, aadvec, num_aadvec)) {
    return 1;
  }

error:
  // In the event of an error, clear the output buffer so that a caller
  // that doesn't check the return value doesn't send raw data.
  clear_iovec(iovec, num_iovec);
  OPENSSL_memset(out_tag, 0, max_out_tag_len);
  *out_tag_len = 0;
  return 0;
}

int EVP_AEAD_CTX_open(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t *out_len,
                      size_t max_out_len, const uint8_t *nonce,
                      size_t nonce_len, const uint8_t *in, size_t in_len,
                      const uint8_t *ad, size_t ad_len) {
#ifndef EVP_AEAD_ROUTE_ALL_AEAD_THROUGH_IOVEC_APIS
  if (!ctx->aead->open && !ctx->aead->open_gather) {
#endif
    if (ctx->tag_len && false) {
      // If the tag length is known, no need to bother with an overflow buffer.
      if (in_len < ctx->tag_len) {
        OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
        goto error;
      }
      size_t plaintext_len = in_len - ctx->tag_len;
      if (max_out_len < plaintext_len) {
        OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BUFFER_TOO_SMALL);
        goto error;
      }

      CRYPTO_IOVEC iovec[1];
      iovec[0].in = in;
      iovec[0].out = out;
      iovec[0].len = plaintext_len;
      CRYPTO_IVEC aadvec[1];
      aadvec[0].in = ad;
      aadvec[0].len = ad_len;
      if (!EVP_AEAD_CTX_openv_detached(ctx, iovec, 1, nonce, nonce_len,
                                       in + plaintext_len, ctx->tag_len, aadvec,
                                       1)) {
        *out_len = 0;
        return 0;
      }
      *out_len = plaintext_len;
      return 1;
    } else {
      CRYPTO_IOVEC iovec[2];
      int num_iovec;
      iovec[0].in = in;
      iovec[0].out = out;
      uint8_t *overflow_buf = nullptr;
      if (max_out_len >= in_len || in == out) {
        iovec[0].len = in_len;
        num_iovec = 1;
      } else {
        // This happens only if out is a separate buffer from in, and is
        // shorter.
        overflow_buf =
            reinterpret_cast<uint8_t *>(OPENSSL_malloc(in_len - max_out_len));
        iovec[0].len = max_out_len;
        iovec[1].in = in + max_out_len;
        iovec[1].out = overflow_buf;
        iovec[1].len = in_len - max_out_len;
        num_iovec = 2;
      }
      CRYPTO_IVEC aadvec[1];
      aadvec[0].in = ad;
      aadvec[0].len = ad_len;
      if (!EVP_AEAD_CTX_openv(ctx, iovec, num_iovec, out_len, nonce, nonce_len,
                              aadvec, 1)) {
        OPENSSL_free(overflow_buf);
        return 0;
      }
      OPENSSL_free(overflow_buf);
      return 1;
    }
#ifndef EVP_AEAD_ROUTE_ALL_AEAD_THROUGH_IOVEC_APIS
  }

  if (!check_alias(in, in_len, out, max_out_len)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_OUTPUT_ALIASES_INPUT);
    goto error;
  }

  if (ctx->aead->open) {
    if (!ctx->aead->open(ctx, out, out_len, max_out_len, nonce, nonce_len, in,
                         in_len, ad, ad_len)) {
      goto error;
    }
    return 1;
  }

  // AEADs that use the default implementation of open() must set |tag_len| at
  // initialization time.
  assert(ctx->tag_len);

  if (in_len < ctx->tag_len) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
    goto error;
  }

  {
    size_t plaintext_len = in_len - ctx->tag_len;
    if (max_out_len < plaintext_len) {
      OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BUFFER_TOO_SMALL);
      goto error;
    }
    if (ctx->aead->open_gather(ctx, out, nonce, nonce_len, in, plaintext_len,
                               in + plaintext_len, ctx->tag_len, ad, ad_len)) {
      *out_len = plaintext_len;
      return 1;
    }
  }
#endif

error:
  // In the event of an error, clear the output buffer so that a caller
  // that doesn't check the return value doesn't try and process bad
  // data.
  OPENSSL_memset(out, 0, max_out_len);
  *out_len = 0;
  return 0;
}

int EVP_AEAD_CTX_open_gather(const EVP_AEAD_CTX *ctx, uint8_t *out,
                             const uint8_t *nonce, size_t nonce_len,
                             const uint8_t *in, size_t in_len,
                             const uint8_t *in_tag, size_t in_tag_len,
                             const uint8_t *ad, size_t ad_len) {
#ifndef EVP_AEAD_ROUTE_ALL_AEAD_THROUGH_IOVEC_APIS
  if (!ctx->aead->open_gather) {
#endif
    CRYPTO_IOVEC iovec[1];
    iovec[0].in = in;
    iovec[0].out = out;
    iovec[0].len = in_len;
    CRYPTO_IVEC aadvec[1];
    aadvec[0].in = ad;
    aadvec[0].len = ad_len;
    return EVP_AEAD_CTX_openv_detached(ctx, iovec, 1, nonce, nonce_len, in_tag,
                                       in_tag_len, aadvec, 1);
#ifndef EVP_AEAD_ROUTE_ALL_AEAD_THROUGH_IOVEC_APIS
  }

  if (!check_alias(in, in_len, out, in_len)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_OUTPUT_ALIASES_INPUT);
    goto error;
  }

  if (!ctx->aead->open_gather) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_CTRL_NOT_IMPLEMENTED);
    goto error;
  }

  if (ctx->aead->open_gather(ctx, out, nonce, nonce_len, in, in_len, in_tag,
                             in_tag_len, ad, ad_len)) {
    return 1;
  }

error:
  // In the event of an error, clear the output buffer so that a caller
  // that doesn't check the return value doesn't try and process bad
  // data.
  OPENSSL_memset(out, 0, in_len);
  return 0;
#endif
}

int EVP_AEAD_CTX_openv(const EVP_AEAD_CTX *ctx, const CRYPTO_IOVEC iovec[],
                       size_t num_iovec, size_t *iovec_out_len,
                       const uint8_t *nonce, size_t nonce_len,
                       const CRYPTO_IVEC aadvec[], size_t num_aadvec) {
  if (!bssl::IVEC_IsValid(iovec, num_iovec) ||
      !bssl::IVEC_IsValid(aadvec, num_aadvec)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_TOO_LARGE);
    goto error;
  }

  // |in| and |out| may alias exactly, |in_tag| and |nonce| may not alias.
  if (!check_iovec_alias(iovec, num_iovec, aadvec, num_aadvec, nullptr, 0,
                         nonce, nonce_len, nullptr, 0)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_OUTPUT_ALIASES_INPUT);
    goto error;
  }

  if (!ctx->aead->openv) {
#ifdef EVP_AEAD_EMULATE_IOVEC_APIS_IF_NEEDED
    if (ctx->aead->open) {
      uint8_t *in;
      size_t in_len;
      if (!flatten_ivec(iovec, num_iovec, &in, &in_len)) {
        goto error;
      }

      uint8_t *aad;
      size_t aad_len;
      if (!flatten_ivec(aadvec, num_aadvec, &aad, &aad_len)) {
        OPENSSL_free(in);
        goto error;
      }

      uint8_t *out = reinterpret_cast<uint8_t *>(OPENSSL_malloc(in_len));

      int ret = ctx->aead->open(ctx, out, iovec_out_len, in_len, nonce,
                                nonce_len, in, in_len, aad, aad_len);
      OPENSSL_free(aad);
      OPENSSL_free(in);
      if (ret) {
        separate_into_iovec(iovec, num_iovec, out, *iovec_out_len);
        OPENSSL_free(out);
        return 1;
      }
      OPENSSL_free(out);
      goto error;
    }
#endif

    if (ctx->tag_len) {
      // At fixed tag length, can emulate using openv_detached or even
      // open_gather.
      if (ctx->aead->openv_detached) {
        // Try with a detached tag.
        size_t total = bssl::IVEC_Length(iovec, num_iovec);
        if (total < ctx->tag_len) {
          // Total data is smaller than the tag? That's WRONG. Can't have
          // negative ciphertext length.
          OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
          goto error;
        }
        *iovec_out_len = total - ctx->tag_len;

        CRYPTO_IOVEC detached_iovec[CRYPTO_IOVEC_MAX];
        OPENSSL_memcpy(detached_iovec, iovec, sizeof(*iovec) * num_iovec);
        BSSL_CHECK(
            bssl::IVEC_Shrink(detached_iovec, num_iovec, *iovec_out_len));

        uint8_t tagbuf[EVP_AEAD_MAX_OVERHEAD];
        bssl::Span<const uint8_t> tag =
            bssl::IVEC_CopyToOrGet(iovec, num_iovec, *iovec_out_len,
                                   bssl::Span(tagbuf).first(ctx->tag_len));

        if (ctx->aead->openv_detached(ctx, detached_iovec, num_iovec, nonce,
                                      nonce_len, tag.data(), tag.size(), aadvec,
                                      num_aadvec)) {
          return 1;
        }
        goto error;
      }

#ifdef EVP_AEAD_EMULATE_IOVEC_APIS_IF_NEEDED
      if (ctx->aead->open_gather) {
        uint8_t *in;
        size_t in_len;
        if (!flatten_ivec(iovec, num_iovec, &in, &in_len)) {
          goto error;
        }
        if (in_len < ctx->tag_len) {
          // Total data is smaller than the tag? That's WRONG. Can't have
          // negative ciphertext length.
          OPENSSL_free(in);
          OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
          goto error;
        }
        *iovec_out_len = in_len - ctx->tag_len;

        uint8_t *aad;
        size_t aad_len;
        if (!flatten_ivec(aadvec, num_aadvec, &aad, &aad_len)) {
          OPENSSL_free(in);
          goto error;
        }

        uint8_t *out = reinterpret_cast<uint8_t *>(OPENSSL_malloc(in_len));
        if (out == nullptr) {
          OPENSSL_free(aad);
          OPENSSL_free(in);
          goto error;
        }

        int ret = ctx->aead->open_gather(ctx, out, nonce, nonce_len, in,
                                         *iovec_out_len, in + *iovec_out_len,
                                         ctx->tag_len, aad, aad_len);
        OPENSSL_free(aad);
        OPENSSL_free(in);
        if (ret) {
          separate_into_iovec(iovec, num_iovec, out, *iovec_out_len);
          OPENSSL_free(out);
          return 1;
        }
        OPENSSL_free(out);
        goto error;
      }
#endif
    }

    // Otherwise fail.
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_CTRL_NOT_IMPLEMENTED);
    goto error;
  }

  if (ctx->aead->openv(ctx, iovec, num_iovec, iovec_out_len, nonce, nonce_len,
                       aadvec, num_aadvec)) {
    return 1;
  }

error:
  // In the event of an error, clear the output buffer so that a caller
  // that doesn't check the return value doesn't try and process bad
  // data.
  clear_iovec(iovec, num_iovec);
  *iovec_out_len = 0;
  return 0;
}

int EVP_AEAD_CTX_openv_detached(const EVP_AEAD_CTX *ctx,
                                const CRYPTO_IOVEC iovec[], size_t num_iovec,
                                const uint8_t *nonce, size_t nonce_len,
                                const uint8_t *in_tag, size_t in_tag_len,
                                const CRYPTO_IVEC aadvec[], size_t num_aadvec) {
  if (!bssl::IVEC_IsValid(iovec, num_iovec) ||
      !bssl::IVEC_IsValid(aadvec, num_aadvec)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_TOO_LARGE);
    goto error;
  }
  if (in_tag_len > EVP_AEAD_MAX_OPEN_OVERHEAD) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_UNSUPPORTED_TAG_SIZE);
    goto error;
  }

  // |in| and |out| may alias exactly, |in_tag| and |nonce| may not alias.
  if (!check_iovec_alias(iovec, num_iovec, aadvec, num_aadvec, nullptr, 0,
                         nonce, nonce_len, in_tag, in_tag_len)) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_OUTPUT_ALIASES_INPUT);
    goto error;
  }

  if (!ctx->aead->openv_detached) {
#ifdef EVP_AEAD_EMULATE_IOVEC_APIS_IF_NEEDED
    if (ctx->aead->open_gather) {
      uint8_t *in;
      size_t in_len;
      if (!flatten_ivec(iovec, num_iovec, &in, &in_len)) {
        goto error;
      }
      uint8_t *aad;
      size_t aad_len;
      if (!flatten_ivec(aadvec, num_aadvec, &aad, &aad_len)) {
        OPENSSL_free(in);
        goto error;
      }
      uint8_t *out = reinterpret_cast<uint8_t *>(OPENSSL_malloc(in_len));
      int ret = ctx->aead->open_gather(ctx, out, nonce, nonce_len, in, in_len,
                                       in_tag, in_tag_len, aad, aad_len);
      OPENSSL_free(aad);
      OPENSSL_free(in);
      if (ret) {
        separate_into_iovec(iovec, num_iovec, out, in_len);
        OPENSSL_free(out);
        return 1;
      }
      OPENSSL_free(out);
      goto error;
    }

    if (ctx->aead->open) {
      // Emulation using open is possible _if_ the tag exactly matches the
      // correct length. Let's try that.
      size_t num_attached_iovec = num_iovec + 1;
      CRYPTO_IOVEC attached_iovec[CRYPTO_IOVEC_MAX + 1];
      OPENSSL_memcpy(attached_iovec, iovec, sizeof(*iovec) * num_iovec);
      attached_iovec[num_iovec].in = in_tag;
      attached_iovec[num_iovec].len = in_tag_len;
      uint8_t *in;
      size_t in_len;
      if (!flatten_ivec(attached_iovec, num_attached_iovec, &in, &in_len)) {
        goto error;
      }
      uint8_t *aad;
      size_t aad_len;
      if (!flatten_ivec(aadvec, num_aadvec, &aad, &aad_len)) {
        OPENSSL_free(in);
        goto error;
      }
      uint8_t *out = reinterpret_cast<uint8_t *>(OPENSSL_malloc(in_len));
      size_t want_plaintext_len = in_len - in_tag_len;
      size_t got_plaintext_len;
      int ret = ctx->aead->open(ctx, out, &got_plaintext_len, in_len ,
                                nonce, nonce_len, in, in_len, aad, aad_len);
      OPENSSL_free(aad);
      OPENSSL_free(in);
      if (ret) {
        if (got_plaintext_len != want_plaintext_len) {
          // Tag length was apparently not correct.
          OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
          goto error;
        }
        separate_into_iovec(iovec, num_iovec, out, want_plaintext_len);
        OPENSSL_free(out);
        return 1;
      }
      OPENSSL_free(out);
      goto error;
    }
#endif

    if (ctx->aead->openv) {
      // Emulation using openv is possible _if_ the tag exactly matches the
      // correct length. Let's try that.
      size_t num_attached_iovec = num_iovec + 1;
      CRYPTO_IOVEC attached_iovec[CRYPTO_IOVEC_MAX + 1];
      OPENSSL_memcpy(attached_iovec, iovec, sizeof(*iovec) * num_iovec);
      uint8_t overflow_buf[EVP_AEAD_MAX_OPEN_OVERHEAD];
      attached_iovec[num_iovec].in = in_tag;
      attached_iovec[num_iovec].out = overflow_buf;
      attached_iovec[num_iovec].len = in_tag_len;
      size_t want_plaintext_len = bssl::IVEC_Length(iovec, num_iovec);
      size_t got_plaintext_len;
      if (ctx->aead->openv(ctx, attached_iovec, num_attached_iovec,
                           &got_plaintext_len, nonce, nonce_len, aadvec,
                           num_aadvec)) {
        if (got_plaintext_len != want_plaintext_len) {
          // Tag length was apparently not correct.
          OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
          goto error;
        }
        return 1;
      }
      goto error;
    }

    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_CTRL_NOT_IMPLEMENTED);
    goto error;
  }

  if (ctx->aead->openv_detached(ctx, iovec, num_iovec, nonce, nonce_len, in_tag,
                                in_tag_len, aadvec, num_aadvec)) {
    return 1;
  }

error:
  // In the event of an error, clear the output buffer so that a caller
  // that doesn't check the return value doesn't try and process bad
  // data.
  clear_iovec(iovec, num_iovec);
  return 0;
}

const EVP_AEAD *EVP_AEAD_CTX_aead(const EVP_AEAD_CTX *ctx) { return ctx->aead; }

int EVP_AEAD_CTX_get_iv(const EVP_AEAD_CTX *ctx, const uint8_t **out_iv,
                        size_t *out_len) {
  if (ctx->aead->get_iv == nullptr) {
    OPENSSL_PUT_ERROR(CIPHER, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    return 0;
  }

  return ctx->aead->get_iv(ctx, out_iv, out_len);
}

int EVP_AEAD_CTX_tag_len(const EVP_AEAD_CTX *ctx, size_t *out_tag_len,
                         const size_t in_len, const size_t extra_in_len) {
  assert(ctx->aead->seal_scatter_supports_extra_in || !extra_in_len);

  if (ctx->aead->tag_len) {
    *out_tag_len = ctx->aead->tag_len(ctx, in_len, extra_in_len);
    return 1;
  }

  if (extra_in_len + ctx->tag_len < extra_in_len) {
    OPENSSL_PUT_ERROR(CIPHER, ERR_R_OVERFLOW);
    *out_tag_len = 0;
    return 0;
  }
  *out_tag_len = extra_in_len + ctx->tag_len;
  return 1;
}
