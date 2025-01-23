/* Copyright 2024 The BoringSSL Authors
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

#include "keccak_internal.h"
#include "../fipsmodule/bcm_interface.h"

static_assert(sizeof(BCM_keccak_config_t) <= sizeof(boringssl_keccak_config_t), "");
static_assert(sizeof(BCM_keccak_st) <= sizeof(BORINGSSL_keccak_st), "");

static BCM_keccak_config_t bcm_config(boringssl_keccak_config_t config) {
  switch (config) {
    case boringssl_sha3_256:
      return bcm_sha3_256;
    case boringssl_sha3_512:
      return bcm_sha3_512;
    case boringssl_shake128:
      return bcm_shake128;
    case boringssl_shake256:
      return bcm_shake256;
  }
  abort(); // NOTREACHED;
}

void BORINGSSL_keccak(uint8_t *out, size_t out_len, const uint8_t *in,
                      size_t in_len, enum boringssl_keccak_config_t config) {
  BCM_keccak(out, out_len, in, in_len, bcm_config(config));
}

void BORINGSSL_keccak_init(struct BORINGSSL_keccak_st *ctx,
                           enum boringssl_keccak_config_t config) {
  BCM_keccak_init(reinterpret_cast<struct BCM_keccak_st *>(ctx), bcm_config(config));
}

void BORINGSSL_keccak_absorb(struct BORINGSSL_keccak_st *ctx, const uint8_t *in,
                             size_t in_len) {
  BCM_keccak_absorb(reinterpret_cast<struct BCM_keccak_st *>(ctx), in, in_len);
}

void BORINGSSL_keccak_squeeze(struct BORINGSSL_keccak_st *ctx, uint8_t *out,
                              size_t out_len) {
  BCM_keccak_squeeze(reinterpret_cast<struct BCM_keccak_st *>(ctx), out, out_len);
}
