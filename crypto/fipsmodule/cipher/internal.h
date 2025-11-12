// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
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

#ifndef OPENSSL_HEADER_CRYPTO_FIPSMODULE_CIPHER_INTERNAL_H
#define OPENSSL_HEADER_CRYPTO_FIPSMODULE_CIPHER_INTERNAL_H

#include <openssl/base.h>

#include <openssl/aead.h>
#include <openssl/aes.h>

#include "../../internal.h"
#include "../aes/internal.h"

#if defined(__cplusplus)
#include <algorithm>
#include <functional>

#include <openssl/span.h>

extern "C" {
#endif


// EVP_CIPH_MODE_MASK contains the bits of |flags| that represent the mode.
#define EVP_CIPH_MODE_MASK 0x3f

// EVP_AEAD represents a specific AEAD algorithm.
struct evp_aead_st {
  uint8_t key_len;
  uint8_t nonce_len;
  uint8_t overhead;
  uint8_t max_tag_len;
  int seal_scatter_supports_extra_in;

  // init initialises an |EVP_AEAD_CTX|. If this call returns zero then
  // |cleanup| will not be called for that context.
  int (*init)(EVP_AEAD_CTX *, const uint8_t *key, size_t key_len,
              size_t tag_len);
  int (*init_with_direction)(EVP_AEAD_CTX *, const uint8_t *key, size_t key_len,
                             size_t tag_len, enum evp_aead_direction_t dir);
  void (*cleanup)(EVP_AEAD_CTX *);

  int (*open)(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t *out_len,
              size_t max_out_len, const uint8_t *nonce, size_t nonce_len,
              const uint8_t *in, size_t in_len, const uint8_t *ad,
              size_t ad_len);

  int (*seal_scatter)(const EVP_AEAD_CTX *ctx, uint8_t *out, uint8_t *out_tag,
                      size_t *out_tag_len, size_t max_out_tag_len,
                      const uint8_t *nonce, size_t nonce_len, const uint8_t *in,
                      size_t in_len, const uint8_t *extra_in,
                      size_t extra_in_len, const uint8_t *ad, size_t ad_len);

  int (*open_gather)(const EVP_AEAD_CTX *ctx, uint8_t *out,
                     const uint8_t *nonce, size_t nonce_len, const uint8_t *in,
                     size_t in_len, const uint8_t *in_tag, size_t in_tag_len,
                     const uint8_t *ad, size_t ad_len);

  int (*sealv)(const EVP_AEAD_CTX *ctx, const CRYPTO_IOVEC *iovec,
               size_t num_iovec, uint8_t *out_tag, size_t *out_tag_len,
               size_t max_out_tag_len, const uint8_t *nonce, size_t nonce_len,
               const CRYPTO_IVEC *aadvec, size_t num_aadvec);

  int (*openv)(const EVP_AEAD_CTX *ctx, const CRYPTO_IOVEC *iovec,
               size_t num_iovec, const uint8_t *nonce, size_t nonce_len,
               const uint8_t *in_tag, size_t in_tag_len,
               const CRYPTO_IVEC *aadvec, size_t num_aadvec);

  int (*get_iv)(const EVP_AEAD_CTX *ctx, const uint8_t **out_iv,
                size_t *out_len);

  size_t (*tag_len)(const EVP_AEAD_CTX *ctx, size_t in_Len,
                    size_t extra_in_len);
};

struct evp_cipher_st {
  // type contains a NID identifying the cipher. (e.g. NID_aes_128_gcm.)
  int nid;

  // block_size contains the block size, in bytes, of the cipher, or 1 for a
  // stream cipher.
  unsigned block_size;

  // key_len contains the key size, in bytes, for the cipher. If the cipher
  // takes a variable key size then this contains the default size.
  unsigned key_len;

  // iv_len contains the IV size, in bytes, or zero if inapplicable.
  unsigned iv_len;

  // ctx_size contains the size, in bytes, of the per-key context for this
  // cipher.
  unsigned ctx_size;

  // flags contains the OR of a number of flags. See |EVP_CIPH_*|.
  uint32_t flags;

  int (*init)(EVP_CIPHER_CTX *ctx, const uint8_t *key, const uint8_t *iv,
              int enc);

  // cipher encrypts/decrypts |in|, write output to |out|. Writes exactly |len|
  // bytes, which must be a multiple of the |block_size|.
  //
  // For ciphers where encryption and decryption operations differ, |init|
  // shall set an internal state for this.
  //
  // Returns 1 on success, or 0 on error.
  int (*cipher_update)(EVP_CIPHER_CTX *ctx, uint8_t *out, const uint8_t *in,
                       size_t len);

  // cipher_final finalizes the cipher, performing possible final
  // authentication checks.
  //
  // Only used for |EVP_CIPH_FLAG_CUSTOM_CIPHER| ciphers.
  //
  // Returns 1 on success, or 0 on error. When decrypting, if an error is
  // returned, the decrypted data must not be used.
  int (*cipher_final)(EVP_CIPHER_CTX *ctx);

  // update_aad adds |in| (of length |inl|) to the authenticated data for the
  // encryption operation.
  //
  // Only used for |EVP_CIPH_FLAG_CUSTOM_CIPHER| ciphers.
  //
  // Returns 1 on success, or 0 on error.
  int (*update_aad)(EVP_CIPHER_CTX *ctx, const uint8_t *in, size_t inl);

  // cleanup, if non-NULL, releases memory associated with the context. It is
  // called if |EVP_CTRL_INIT| succeeds. Note that |init| may not have been
  // called at this point.
  void (*cleanup)(EVP_CIPHER_CTX *);

  int (*ctrl)(EVP_CIPHER_CTX *, int type, int arg, void *ptr);
};

#if defined(__cplusplus)
}  // extern C
#endif

#if defined(__cplusplus)
template <class IOVEC>
inline size_t CRYPTO_IOVEC_Length(const IOVEC *iovec, size_t num_iovec) {
  size_t total = 0;
  for (size_t i = 0; i < num_iovec; ++i) {
    total += iovec[i].len;
  }
  return total;
}

// CRYPTO_CopyToPrefix copies a span of bytes from |from| into |to|. It aborts
// if there is not enough space.
//
// TODO(crbug.com/404286922): Can we simplify this in a C++20 world (e.g.
// std::ranges::copy)? Must preserve range checking on the destination span.
inline void CRYPTO_CopyToPrefix(bssl::Span<const uint8_t> from,
                                bssl::Span<uint8_t> to) {
  OPENSSL_memcpy(to.first(from.size()).data(), from.data(), from.size());
}

// Helpers for implementing AEAD using block ciphers. Runs |f| on each section
// of whole blocks, potentially assembling data together before calling and
// splitting back up afterwards. The last call to |f| can be partial.
template <
    size_t BlockSize, bool ZeroPad = false, bool ReadIn = true,
    bool ReadOut = false, bool WriteOut = true,
    typename /* int(const uint8_t *in, uint8_t *out, size_t len) */ FWhole,
    typename /* int(const uint8_t *in, uint8_t *out, size_t len) */
    FPartialFinal>
inline int CRYPTO_IOVEC_ForEachBlockRange(const CRYPTO_IOVEC *iovec,
                                          size_t num_iovec, FWhole f_whole,
                                          FPartialFinal f_partial_final) {
  uint8_t assemblebuf[BlockSize];
  bssl::Span<uint8_t> assemblespan(assemblebuf);
  uint8_t dissectbuf[BlockSize];
  bssl::Span<uint8_t> dissectspan(dissectbuf);
  for (size_t i = 0; i < num_iovec; ++i) {
    bssl::Span ispan(iovec[i].in, iovec[i].len);
    bssl::Span ospan(iovec[i].out, iovec[i].len);
    if (assemblespan.size() != BlockSize) {
      // Try filling the assemble buffer.
      size_t fill = std::min(assemblespan.size(), ispan.size());
      if (ReadIn) {
        CRYPTO_CopyToPrefix(ispan.first(fill), assemblespan);
      }
      if (ReadOut) {
        CRYPTO_CopyToPrefix(ospan.first(fill), dissectspan);
      }
      ispan = ispan.subspan(fill);
      ospan = ospan.subspan(fill);
      assemblespan = assemblespan.subspan(fill);
      dissectspan = dissectspan.subspan(fill);
      // Got a whole block? Process it and clear.
      if (assemblespan.empty()) {
        if (!f_whole(ReadIn ? assemblebuf : nullptr,
                     (ReadOut || WriteOut) ? dissectbuf : nullptr, BlockSize)) {
          return 0;
        }
        if (WriteOut) {
          // Distribute data from dissectbuf!
          // For this we have to walk _backwards_ from (i, fill) by BlockSize
          // bytes...
          bssl::Span<uint8_t> outspan(dissectbuf);
          size_t j = i;
          bssl::Span<uint8_t> jspan(iovec[j].out, fill);
          for (;;) {
            size_t to_copy = std::min(outspan.size(), jspan.size());
            CRYPTO_CopyToPrefix(outspan.last(to_copy), jspan.last(to_copy));
            outspan = outspan.first(outspan.size() - to_copy);
            if (outspan.empty()) {
              break;
            }
            // Otherwise jspan has been fully emptied.
            --j;
            jspan = bssl::Span(iovec[j].out, iovec[j].len);
          }
        }
        assemblespan = assemblebuf;
        dissectspan = dissectbuf;
      } else {
        // Otherwise, continue as we did not have enough data for a whole block.
        continue;
      }
    }
    // Process whole blocks.
    size_t partial_block_bytes = ispan.size() % BlockSize;
    size_t whole_block_bytes = ispan.size() - partial_block_bytes;
    if (whole_block_bytes != 0) {
      if (!f_whole(ReadIn ? ispan.data() : nullptr,
                   (ReadOut || WriteOut) ? ospan.data() : nullptr,
                   whole_block_bytes)) {
        return 0;
      }
      ispan = ispan.subspan(whole_block_bytes);
      ospan = ospan.subspan(whole_block_bytes);
    }
    // Fill the assemble buffer.
    if (ReadIn) {
      CRYPTO_CopyToPrefix(ispan, assemblespan);
    }
    assemblespan = assemblespan.subspan(partial_block_bytes);
    if (ReadOut) {
      CRYPTO_CopyToPrefix(ospan, dissectspan);
    }
    dissectspan = dissectspan.subspan(partial_block_bytes);
  }
  // Handle final block.
  if (assemblespan.size() != BlockSize) {
    size_t partial_block_bytes = BlockSize - assemblespan.size();
    if (ZeroPad && ReadIn) {
      OPENSSL_memset(assemblespan.data(), 0, assemblespan.size());
    }
    if (ZeroPad && ReadOut) {
      OPENSSL_memset(dissectspan.data(), 0, dissectspan.size());
    }
    if (!f_partial_final(ReadIn ? assemblebuf : nullptr,
                         (ReadOut || WriteOut) ? dissectbuf : nullptr,
                         partial_block_bytes)) {
      return 0;
    }
    if (WriteOut) {
      // Distribute data from dissectbuf!
      // For this we have to walk _backwards_ from (n-1, len) by
      // partial_block_bytes...
      bssl::Span outspan(dissectbuf, partial_block_bytes);
      size_t j = num_iovec - 1;
      bssl::Span jspan(bssl::Span(iovec[j].out, iovec[j].len));
      for (;;) {
        size_t to_copy = std::min(outspan.size(), jspan.size());
        CRYPTO_CopyToPrefix(outspan.last(to_copy), jspan.last(to_copy));
        outspan = outspan.first(outspan.size() - to_copy);
        if (outspan.empty()) {
          break;
        }
        // Otherwise jspan has been fully emptied.
        --j;
        jspan = bssl::Span(iovec[j].out, iovec[j].len);
      }
    }
  }
  return 1;
}

template <size_t BlockSize, bool ZeroPad = false,
          typename /* int(const uint8_t *in, size_t len) */ FWhole,
          typename /* int(const uint8_t *in, size_t len) */ FPartialFinal>
inline int CRYPTO_IVEC_ForEachBlockRange(const CRYPTO_IVEC *ivec,
                                         size_t num_ivec, FWhole f_whole,
                                         FPartialFinal f_partial_final) {
  uint8_t assemblebuf[BlockSize];
  bssl::Span<uint8_t> assemblespan(assemblebuf);
  for (size_t i = 0; i < num_ivec; ++i) {
    bssl::Span ispan(ivec[i].in, ivec[i].len);
    if (assemblespan.size() != BlockSize) {
      // Try filling the assemble buffer.
      size_t fill = std::min(assemblespan.size(), ispan.size());
      CRYPTO_CopyToPrefix(ispan.first(fill), assemblespan);
      ispan = ispan.subspan(fill);
      assemblespan = assemblespan.subspan(fill);
      // Got a whole block? Process it and clear.
      if (assemblespan.empty()) {
        if (!f_whole(assemblebuf, BlockSize)) {
          return 0;
        }
        assemblespan = assemblebuf;
      } else {
        // Otherwise, continue as we did not have enough data for a whole block.
        continue;
      }
    }
    // Process whole blocks.
    size_t partial_block_bytes = ispan.size() % BlockSize;
    size_t whole_block_bytes = ispan.size() - partial_block_bytes;
    if (whole_block_bytes != 0) {
      if (!f_whole(ispan.data(), whole_block_bytes)) {
        return 0;
      }
      ispan = ispan.subspan(whole_block_bytes);
    }
    // Fill the assemble buffer.
    CRYPTO_CopyToPrefix(ispan, assemblespan);
    assemblespan = assemblespan.subspan(partial_block_bytes);
  }
  // Handle final block.
  if (assemblespan.size() != BlockSize) {
    size_t partial_block_bytes = BlockSize - assemblespan.size();
    if (ZeroPad) {
      OPENSSL_memset(assemblespan.data(), 0, assemblespan.size());
    }
    if (!f_partial_final(assemblebuf, partial_block_bytes)) {
      return 0;
    }
  }
  return 1;
}
#endif

#endif  // OPENSSL_HEADER_CRYPTO_FIPSMODULE_CIPHER_INTERNAL_H
