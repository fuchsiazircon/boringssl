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

  int (*openv)(const EVP_AEAD_CTX *ctx, const CRYPTO_IOVEC iovec[],
               size_t num_iovec, size_t *iovec_out_len, const uint8_t *nonce,
               size_t nonce_len, const CRYPTO_IVEC aadvec[], size_t num_aadvec);

  int (*sealv)(const EVP_AEAD_CTX *ctx, const CRYPTO_IOVEC iovec[],
               size_t num_iovec, uint8_t *out_tag, size_t *out_tag_len,
               size_t max_out_tag_len, const uint8_t *nonce, size_t nonce_len,
               const CRYPTO_IVEC aadvec[], size_t num_aadvec);

  int (*openv_detached)(const EVP_AEAD_CTX *ctx, const CRYPTO_IOVEC iovec[],
                        size_t num_iovec, const uint8_t *nonce,
                        size_t nonce_len, const uint8_t *in_tag,
                        size_t in_tag_len, const CRYPTO_IVEC aadvec[],
                        size_t num_aadvec);

  int (*get_iv)(const EVP_AEAD_CTX *ctx, const uint8_t **out_iv,
                size_t *out_len);

  size_t (*tag_len)(const EVP_AEAD_CTX *ctx, size_t in_len,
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
BSSL_NAMESPACE_BEGIN

// CopyToPrefix copies a span of bytes from |from| into |to|. It aborts
// if there is not enough space.
//
// TODO(crbug.com/404286922): Can we simplify this in a C++20 world (e.g.
// std::ranges::copy)? Must preserve range checking on the destination span.
inline void CopyToPrefix(bssl::Span<const uint8_t> from,
                         bssl::Span<uint8_t> to) {
  OPENSSL_memcpy(to.first(from.size()).data(), from.data(), from.size());
}

// IOVEC_ReadOut is a wrapper that can be wrapped around a |CRYPTO_IOVEC *| to
// make it - to the functions here - behave like an |CRYPTO_IVEC *|, except that
// |out| is being read instead of |in|.
//
// Removes the need for various redundant functions.
//
// This can be used on all |IVEC_| functions in this file.
template <class IOVEC>
class IOVEC_ReadOut {
 public:
  explicit IOVEC_ReadOut(IOVEC *iovec) : iovec_(iovec) {}
  IOVEC *iovec() const { return iovec_; }

 private:
  const IOVEC *iovec_;
};
IOVEC_ReadOut(const CRYPTO_IOVEC *iovec) -> IOVEC_ReadOut<const CRYPTO_IOVEC>;
IOVEC_ReadOut(CRYPTO_IOVEC *iovec) -> IOVEC_ReadOut<CRYPTO_IOVEC>;

namespace internal {
// IVEC_ChunkIn returns the |n|th in pointer in |ivec|.
template <class IVEC>
inline const uint8_t *IVEC_ChunkIn(IVEC ivec, int n) {
  return ivec[n].in;
}

// IVEC_ChunkIn can also be used on an |IOVEC_ReadOut| to return the |n|th out
// pointer instead.
template <class IOVEC>
inline const uint8_t *IVEC_ChunkIn(IOVEC_ReadOut<IOVEC> ivec, int n) {
  return ivec.iovec()[n].out;
}

// IVEC_ChunkLength returns the |n|th chunk's length in |ivec|.
template <class IVEC>
inline size_t IVEC_ChunkLength(IVEC ivec, int n) {
  return ivec[n].len;
}

// IVEC_ChunkLength returns the |n|th chunk's length in |ivec|.
template <class IOVEC>
inline size_t IVEC_ChunkLength(IOVEC_ReadOut<IOVEC> ivec, int n) {
  return ivec.iovec()[n].len;
}

// IVEC_SetChunkLength sets the |n|th chunk's length in |ivec|.
template <class IVEC>
inline void IVEC_SetChunkLength(IVEC ivec, int n, size_t len) {
  ivec[n].len = len;
}

// IVEC_SetChunkLength sets the |n|th chunk's length in |ivec|.
template <class IOVEC>
inline void IVEC_SetChunkLength(IOVEC_ReadOut<IOVEC> ivec, int n, size_t len) {
  ivec.iovec()[n].len = len;
}
}  // namespace internal

// IVEC_IsValid returns whether the given |CRYPTO_IVEC| or |CRYPTO_IOVEC| is
// valid for use with public APIs, i.e. does not contain more than |SIZE_MAX|
// bytes and not more than |CRYPTO_IOVEC_MAX| chunks. Note that the `EVP_AEAD`
// methods need to accept an arbitrary number of chunks.
template <class IVEC>
inline bool IVEC_IsValid(IVEC ivec, size_t num_ivec) {
  if (num_ivec > CRYPTO_IOVEC_MAX) {
    return false;
  }
  size_t allowed = SIZE_MAX;
  for (size_t i = 0; i < num_ivec; ++i) {
    size_t len = internal::IVEC_ChunkLength(ivec, i);
    if (len > allowed) {
      return false;
    }
    allowed -= len;
  }
  return true;
}

// IVEC_Length returns the total length in bytes of a given |CRYPTO_IVEC| or
// |CRYPTO_IOVEC|.
template <class IVEC>
inline size_t IVEC_Length(IVEC ivec, size_t num_ivec) {
  size_t total = 0;
  for (size_t i = 0; i < num_ivec; ++i) {
    total += internal::IVEC_ChunkLength(ivec, i);
  }
  return total;
}

// IVEC_Shrink shrinks a given |CRYPTO_IVEC| or |CRYPTO_IOVEC| to the specified
// length by removing bytes from the end.
//
// This is done exclusively by reducing |len| members of the last chunks.
template <class IVEC>
inline bool IVEC_Shrink(IVEC ivec, size_t num_ivec, size_t new_length) {
  size_t remaining = new_length;
  for (size_t i = 0; i < num_ivec; ++i) {
    size_t len = internal::IVEC_ChunkLength(ivec, i);
    size_t new_len = std::min(len, remaining);
    internal::IVEC_SetChunkLength(ivec, i, new_len);

    remaining -= new_len;
  }
  return remaining == 0;
}

// IVEC_GetOrCopyTo takes |out.size()| bytes starting at |start| from the given
// |CRYPTO_IVEC| or |CRYPTO_IOVEC| and returns them.
//
// If the byte range is contained in a single chunk of |ivec|, it will just
// return that span pointing into |ivec|; otherwise, it will copy the bytes
// into |out| and return that.
template <class IVEC>
inline Span<const uint8_t> IVEC_GetOrCopyTo(Span<uint8_t> out, IVEC ivec,
                                            size_t num_ivec, size_t start) {
  size_t pos = 0;
  for (size_t i = 0; i < num_ivec; ++i) {
    size_t len = internal::IVEC_ChunkLength(ivec, i);
    size_t startpos_here = pos > start ? 0 : start - pos;
    size_t startpos_out = pos > start ? pos - start : 0;
    if (startpos_here >= len) {
      // It's not in this chunk yet.
      pos += len;
      continue;
    }
    size_t can_copy_from_here = len - startpos_here;
    size_t still_fits_in_out = out.size() - startpos_out;
    const uint8_t *in = internal::IVEC_ChunkIn(ivec, i);
    if (still_fits_in_out <= can_copy_from_here) {
      if (startpos_out == 0) {
        // This is both the first and the last chunk! No need to copy then.
        return Span(in + startpos_here, still_fits_in_out);
      }
      OPENSSL_memcpy(out.data() + startpos_out, in + startpos_here,
                     still_fits_in_out);
      return out;  // Thus still_fits_in_out will never be negative.
    }
    OPENSSL_memcpy(out.data() + startpos_out, in + startpos_here,
                   can_copy_from_here);
    pos += len;
  }
  // Can only get here if the requested area is out of range.
  abort();
}

// IVEC_ForEachBlockRange iterates over the |ivec| as follows:
//
// - |f_whole| gets called on whole blocks crossing |ivec| chunk boundaries, or
//   ranges of whole blocks that are entirely in chunks.
// - |f_partial| gets called on the remaining bytes (1 to |BlockSize-1|) if
//   necessary
// - Both functions receive an |in| pointer that either points into |ivec| or
//   into a chunk assembly buffer and a |len| which indicates the number of
//   bytes from |in| that can be accessed. If the function returns |0|,
//   iteration stops.
// - If |WriteOut| is set, |f_whole| and |f_partial| receive an extra |out|
//   argument to which they can write output. This output will be placed into
//   the |ivec|'s |out| members either during or after the call. If iteration
//   was stopped, the contents of |out| are indeterminate.
// - If |ZeroPad| is set, when |f_partial| is called, remaining unused bytes of
//   |in| will be zeroed.
// - The return value is 1 if iteration was not stopped by the callbacks.
template <
    size_t BlockSize, bool WriteOut = false, bool ZeroPad = false,
    typename IVEC,
    typename /* int(const uint8_t *in, [uint8_t *out,] size_t len) */ FWhole,
    typename /* int(const uint8_t *in, [uint8_t *out,] size_t len) */
    FPartialFinal>
inline int IVEC_ForEachBlockRange(IVEC ivec, size_t num_ivec, FWhole f_whole,
                                  FPartialFinal f_partial_final) {
  alignas(std::min(BlockSize, alignof(std::max_align_t)))
      uint8_t assemblebuf[BlockSize];
  bssl::Span<uint8_t> assemblespan(assemblebuf);
  for (size_t i = 0; i < num_ivec; ++i) {
    bssl::Span ispan(internal::IVEC_ChunkIn(ivec, i),
                     internal::IVEC_ChunkLength(ivec, i));
    bssl::Span<uint8_t> ospan;
    if constexpr (WriteOut) {
      ospan = bssl::Span(ivec[i].out, ivec[i].len);
    }
    if (assemblespan.size() != BlockSize) {
      // Try filling the assemble buffer.
      size_t fill = std::min(assemblespan.size(), ispan.size());
      CopyToPrefix(ispan.first(fill), assemblespan);
      ispan = ispan.subspan(fill);
      if constexpr (WriteOut) {
        ospan = ospan.subspan(fill);
      }
      assemblespan = assemblespan.subspan(fill);
      // Got a whole block? Process it and clear.
      if (assemblespan.empty()) {
        if constexpr (WriteOut) {
          alignas(std::min(BlockSize, alignof(std::max_align_t)))
              uint8_t dissectbuf[BlockSize];
          if (!f_whole(assemblebuf, dissectbuf, BlockSize)) {
            return 0;
          }
          // Distribute data from dissectbuf!
          // For this we have to walk _backwards_ from (i, fill) by BlockSize
          // bytes...
          bssl::Span<uint8_t> dissectspan(dissectbuf);
          size_t j = i;
          bssl::Span<uint8_t> jspan(ivec[j].out, fill);
          for (;;) {
            size_t to_copy = std::min(dissectspan.size(), jspan.size());
            CopyToPrefix(dissectspan.last(to_copy), jspan.last(to_copy));
            dissectspan = dissectspan.first(dissectspan.size() - to_copy);
            if (dissectspan.empty()) {
              break;
            }
            // Otherwise jspan has been fully emptied.
            --j;
            jspan = bssl::Span(ivec[j].out, ivec[j].len);
          }
        } else {
          if (!f_whole(assemblebuf, BlockSize)) {
            return 0;
          }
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
      if constexpr (WriteOut) {
        if (!f_whole(ispan.data(), ospan.data(), whole_block_bytes)) {
          return 0;
        }
      } else {
        if (!f_whole(ispan.data(), whole_block_bytes)) {
          return 0;
        }
      }
      ispan = ispan.subspan(whole_block_bytes);
      if constexpr (WriteOut) {
        ospan = ospan.subspan(whole_block_bytes);
      }
    }
    // Fill the assemble buffer.
    CopyToPrefix(ispan, assemblespan);
    assemblespan = assemblespan.subspan(partial_block_bytes);
  }
  // Handle final block.
  if (assemblespan.size() != BlockSize) {
    size_t partial_block_bytes = BlockSize - assemblespan.size();
    if constexpr (ZeroPad) {
      OPENSSL_memset(assemblespan.data(), 0, assemblespan.size());
    }
    if constexpr (WriteOut) {
      alignas(std::min(BlockSize, alignof(std::max_align_t)))
          uint8_t dissectbuf[BlockSize];
      if (!f_partial_final(assemblebuf, dissectbuf, partial_block_bytes)) {
        return 0;
      }
      // Distribute data from dissectbuf!
      // For this we have to walk _backwards_ from (n-1, len) by
      // partial_block_bytes...
      bssl::Span dissectspan(dissectbuf, partial_block_bytes);
      size_t j = num_ivec - 1;
      bssl::Span jspan(bssl::Span(ivec[j].out, ivec[j].len));
      for (;;) {
        size_t to_copy = std::min(dissectspan.size(), jspan.size());
        CopyToPrefix(dissectspan.last(to_copy), jspan.last(to_copy));
        dissectspan = dissectspan.first(dissectspan.size() - to_copy);
        if (dissectspan.empty()) {
          break;
        }
        // Otherwise jspan has been fully emptied.
        --j;
        jspan = bssl::Span(ivec[j].out, ivec[j].len);
      }
    } else {
      if (!f_partial_final(assemblebuf, partial_block_bytes)) {
        return 0;
      }
    }
  }
  return 1;
}

// IVEC_ForEachBlockRange_Dynamic is simply |IVEC_ForEachBlockRange| with a
// runtime dispatch on the block size.
template <
    bool WriteOut = false, bool ZeroPad = false, typename IVEC,
    typename /* int(const uint8_t *in, uint8_t *out, size_t len) */ FWhole,
    typename /* int(const uint8_t *in, uint8_t *out, size_t len) */
    FPartialFinal>
inline int IVEC_ForEachBlockRange_Dynamic(size_t block_size, IVEC ivec,
                                          size_t num_iovec, FWhole f_whole,
                                          FPartialFinal f_partial_final) {
  switch (block_size) {
    case 8:
      return IVEC_ForEachBlockRange<8, WriteOut, ZeroPad>(
          ivec, num_iovec, f_whole, f_partial_final);
      break;
    case 16:
      return IVEC_ForEachBlockRange<16, WriteOut, ZeroPad>(
          ivec, num_iovec, f_whole, f_partial_final);
      break;
    default:
      return 0;
  }
}

BSSL_NAMESPACE_END
#endif

#endif  // OPENSSL_HEADER_CRYPTO_FIPSMODULE_CIPHER_INTERNAL_H
