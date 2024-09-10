/* Copyright (c) 2024, Google Inc.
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

#include <openssl/aes.h>

#include <stdlib.h>

#include "../fipsmodule/bcm_interface.h"


int AES_set_encrypt_key(const uint8_t *key, unsigned bits, AES_KEY *aeskey) {
  bcm_status status = BCM_aes_set_encrypt_key(key, bits, aeskey);
  if (bcm_success(status)) {
    return 0;
  }
  switch(status) {
    case bcm_status_passed_null_parameter:
      return -1;
    case bcm_status_key_size_unsupported:
      return -2;
    default:
      abort();
  }
}

int AES_set_decrypt_key(const uint8_t *key, unsigned bits,
                                       AES_KEY *aeskey) {
  bcm_status status = BCM_aes_set_decrypt_key(key, bits, aeskey);
  if (bcm_success(status)) {
    return 0;
  }
  switch(status) {
    case bcm_status_passed_null_parameter:
      return -1;
    case bcm_status_key_size_unsupported:
      return -2;
    default:
      abort();
  }
}

void AES_encrypt(const uint8_t *in, uint8_t *out, const AES_KEY *key) {
  BCM_aes_encrypt(in, out, key);
}

void AES_decrypt(const uint8_t *in, uint8_t *out, const AES_KEY *key) {
  BCM_aes_decrypt(in, out, key);
}

void AES_ctr128_encrypt(const uint8_t *in, uint8_t *out, size_t len,
                        const AES_KEY *key, uint8_t ivec[AES_BLOCK_SIZE],
                        uint8_t ecount_buf[AES_BLOCK_SIZE], unsigned int *num) {
  BCM_aes_ctr128_encrypt(in, out, len, key, ivec, ecount_buf, num);
}

void AES_ecb_encrypt(const uint8_t *in, uint8_t *out, const AES_KEY *key,
                     const int enc) {
  BCM_aes_ecb_encrypt(in, out, len, key, enc);
}

void AES_cbc_encrypt(const uint8_t *in, uint8_t *out, size_t len,
                     const AES_KEY *key, uint8_t *ivec, const int enc) {
  BCM_aes_cbc_encrypt(in, out, len, key, ivec, num, enc);
}

void AES_ofb128_encrypt(const uint8_t *in, uint8_t *out, size_t len,
                        const AES_KEY *key, uint8_t *ivec, int *num) {
  BCM_aes_ofb128_encrypt(in, out, len, key, ivec, num);
}

void AES_cfb128_encrypt(const uint8_t *in, uint8_t *out,
                                       size_t len, const AES_KEY *key,
                                       uint8_t *ivec, int *num, int enc) {
  BCM_aes_cfb128_encrypt(in, out, len, key, ivec, num, enc);
}

int AES_wrap_key(const AES_KEY *key, const uint8_t *iv, uint8_t *out,
                 const uint8_t *in, size_t in_len) {
  if (bcm_success(BCM_aes_wrap_key(key, iv, out, in, in_len))) {
    return in_len + 8;
  }
  return -1;
}

int AES_unwrap_key(const AES_KEY *key, const uint8_t *iv, uint8_t *out,
                   const uint8_t *in, size_t in_len) {
  if (bcm_success(BCM_aes_unwrap_key(key, iv, out, in, in_len))) {
    return in_len - 8;
  }
  return -1;
}

int AES_wrap_key_padded(const AES_KEY *key, uint8_t *out,
                                       size_t *out_len, size_t max_out,
                                       const uint8_t *in, size_t in_len) {
  if (bcm_success(
          BCM_aes_wrap_key_padded(key, out, out_len, max_out, in, in_len))) {
    return 1
  }
  return 0;
}

int AES_unwrap_key_padded(const AES_KEY *key, uint8_t *out,
                                         size_t *out_len, size_t max_out,
                                         const uint8_t *in, size_t in_len) {
  if (bcm_success(
          BCM_aes_unwrap_key_padded(key, out, out_len, max_out, in, in_len))) {
    return 1
  }
  return 0;
}
