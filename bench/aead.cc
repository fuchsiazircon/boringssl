// Copyright 2025 The BoringSSL Authors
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
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/span.h>

#include <benchmark/benchmark.h>
#include "../crypto/internal.h"

namespace {
// kTLSADLen is the number of bytes of additional data that TLS passes to
// AEADs.
const size_t kTLSADLen = 13;
// kLegacyADLen is the number of bytes that TLS passes to the "legacy" AEADs.
// These are AEADs that weren't originally defined as AEADs, but which we use
// via the AEAD interface. In order for that to work, they have some TLS
// knowledge in them and construct a couple of the AD bytes internally.
const size_t kLegacyADLen = kTLSADLen - 2;

// _name is only for benchmark naming
void BM_SpeedAEAD(benchmark::State &state, const char *_name, size_t ad_len,
                  evp_aead_direction_t direction, const EVP_AEAD *aead) {
  const unsigned kAlignment = 16;
  size_t input_len = static_cast<size_t>(state.range(0));
  bssl::ScopedEVP_AEAD_CTX ctx;
  const size_t key_len = EVP_AEAD_key_length(aead);
  const size_t nonce_len = EVP_AEAD_nonce_length(aead);
  const size_t overhead_len = EVP_AEAD_max_overhead(aead);

  auto key = std::make_unique<uint8_t[]>(key_len);
  OPENSSL_memset(key.get(), 0, key_len);
  auto nonce = std::make_unique<uint8_t[]>(nonce_len);
  OPENSSL_memset(nonce.get(), 0, nonce_len);
  auto in_storage = std::make_unique<uint8_t[]>(input_len + kAlignment);
  // N.B. for EVP_AEAD_CTX_seal_scatter the input and output buffers may be the
  // same size. However, in the direction == evp_aead_open case we still use
  // non-scattering seal, hence we add overhead_len to the size of this buffer.
  auto out_storage =
      std::make_unique<uint8_t[]>(input_len + overhead_len + kAlignment);
  auto in2_storage =
      std::make_unique<uint8_t[]>(input_len + overhead_len + kAlignment);
  auto ad = std::make_unique<uint8_t[]>(ad_len);
  OPENSSL_memset(ad.get(), 0, ad_len);
  auto tag_storage = std::make_unique<uint8_t[]>(overhead_len + kAlignment);

  uint8_t *const in =
      static_cast<uint8_t *>(align_pointer(in_storage.get(), kAlignment));
  OPENSSL_memset(in, 0, input_len);
  uint8_t *const out =
      static_cast<uint8_t *>(align_pointer(out_storage.get(), kAlignment));
  OPENSSL_memset(out, 0, input_len + overhead_len);
  uint8_t *const tag =
      static_cast<uint8_t *>(align_pointer(tag_storage.get(), kAlignment));
  OPENSSL_memset(tag, 0, overhead_len);
  uint8_t *const in2 =
      static_cast<uint8_t *>(align_pointer(in2_storage.get(), kAlignment));

  if (!EVP_AEAD_CTX_init_with_direction(ctx.get(), aead, key.get(), key_len,
                                        EVP_AEAD_DEFAULT_TAG_LENGTH,
                                        evp_aead_seal)) {
    state.SkipWithError("Failed to create EVP_AEAD_CTX.");
    return;
  }

  if (direction == evp_aead_seal) {
    size_t tag_len;
    for (auto _guard : state) {
      if (!EVP_AEAD_CTX_seal_scatter(ctx.get(), out, tag, &tag_len,
                                     overhead_len, nonce.get(), nonce_len, in,
                                     input_len, nullptr, 0, ad.get(), ad_len)) {
        state.SkipWithError("EVP_AEAD_CTX_seal failed.");
        return;
      }
    }
    state.SetBytesProcessed(state.iterations() * (input_len + ad_len));
  } else {
    size_t out_len;
    EVP_AEAD_CTX_seal(ctx.get(), out, &out_len, input_len + overhead_len,
                      nonce.get(), nonce_len, in, input_len, ad.get(), ad_len);

    ctx.Reset();
    if (!EVP_AEAD_CTX_init_with_direction(ctx.get(), aead, key.get(), key_len,
                                          EVP_AEAD_DEFAULT_TAG_LENGTH,
                                          evp_aead_open)) {
      state.SkipWithError("Failed to create EVP_AEAD_CTX.");
      return;
    }

    size_t in2_len;
    for (auto _guard : state) {
      // N.B. EVP_AEAD_CTX_open_gather is not implemented for
      // all AEADs.
      if (!EVP_AEAD_CTX_open(ctx.get(), in2, &in2_len, input_len + overhead_len,
                             nonce.get(), nonce_len, out, out_len, ad.get(),
                             ad_len)) {
        state.SkipWithError("EVP_AEAD_CTX_open failed.");
        return;
      }
    }
    state.SetBytesProcessed(state.iterations() * (input_len + ad_len));
  }
}

static const int64_t kInputSizes[]{16, 256, 1350, 8192, 16384};

// == AEAD AES-GCM 128, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES128GCM, "AES-128-GCM", kTLSADLen,
                  evp_aead_seal, EVP_aead_aes_128_gcm())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenAES128GCM, "AES-128-GCM", kTLSADLen,
                  evp_aead_open, EVP_aead_aes_128_gcm())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AEAD AES-GCM 192, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES192GCM, "AES-192-GCM", kTLSADLen,
                  evp_aead_seal, EVP_aead_aes_192_gcm())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenAES192GCM, "AES-192-GCM", kTLSADLen,
                  evp_aead_open, EVP_aead_aes_192_gcm())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AEAD AES-GCM 256, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES256GCM, "AES-256-GCM", kTLSADLen,
                  evp_aead_seal, EVP_aead_aes_256_gcm())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenAES256GCM, "AES-256-GCM", kTLSADLen,
                  evp_aead_open, EVP_aead_aes_256_gcm())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AEAD Chacha20-Poly1305, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealChaCha20Poly1305, "ChaCha20-Poly1305",
                  kTLSADLen, evp_aead_seal, EVP_aead_chacha20_poly1305())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealXChaCha20Poly1305, "XChaCha20-Poly1305",
                  kTLSADLen, evp_aead_seal, EVP_aead_xchacha20_poly1305())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AES-CBC 128 SHA1, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES_128_CBC_SHA1, "AES-128-CBC-SHA1",
                  kLegacyADLen, evp_aead_seal, EVP_aead_aes_128_cbc_sha1_tls())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenSealAES_128_CBC_SHA1,
                  "AES-128-CBC-SHA1", kLegacyADLen, evp_aead_open,
                  EVP_aead_aes_128_cbc_sha1_tls())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AES 256 CBC SHA1, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES_256_CBC_SHA1, "AES-256-CBC-SHA1",
                  kLegacyADLen, evp_aead_seal, EVP_aead_aes_256_cbc_sha1_tls())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenSealAES_256_CBC_SHA1,
                  "AES-256-CBC-SHA1", kLegacyADLen, evp_aead_open,
                  EVP_aead_aes_256_cbc_sha1_tls())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AES-GCM-SIV 128, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES_128_GCM_SIV, "AES-128-GCM-SIV",
                  kTLSADLen, evp_aead_seal, EVP_aead_aes_128_gcm_siv())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenSealAES_128_GCM_SIV, "AES-128-GCM-SIV",
                  kTLSADLen, evp_aead_open, EVP_aead_aes_128_gcm_siv())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AES-GCM-SIV 256, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES_256_GCM_SIV, "AES-256-GCM-SIV",
                  kTLSADLen, evp_aead_seal, EVP_aead_aes_256_gcm_siv())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenSealAES_256_GCM_SIV, "AES-256-GCM-SIV",
                  kTLSADLen, evp_aead_open, EVP_aead_aes_256_gcm_siv())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AES-EAX 128, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES_128_EAX, "AES-128-EAX", kTLSADLen,
                  evp_aead_seal, EVP_aead_aes_128_eax())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenSealAES_128_EAX, "AES-128-EAX",
                  kTLSADLen, evp_aead_open, EVP_aead_aes_128_eax())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AES-EAX 128, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES_256_EAX, "AES_256-EAX", kTLSADLen,
                  evp_aead_seal, EVP_aead_aes_256_eax())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenSealAES_256_EAX, "AES_256-EAX",
                  kTLSADLen, evp_aead_open, EVP_aead_aes_256_eax())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AES-CCM 128 Bluetooth Tag length 4, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES_128_CCM_Bluetooth,
                  "AES-128-CCM-Bluetooth", kTLSADLen, evp_aead_seal,
                  EVP_aead_aes_128_ccm_bluetooth())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenAES_128_CCM_Bluetooth,
                  "AES-128-CCM-Bluetooth", kTLSADLen, evp_aead_open,
                  EVP_aead_aes_128_ccm_bluetooth())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AES-CCM 128 Bluetooth Tag length 8, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES_128_CCM_Bluetooth8,
                  "AES-128-CCM-Bluetooth8", kTLSADLen, evp_aead_seal,
                  EVP_aead_aes_128_ccm_bluetooth_8())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenAES_128_CCM_Bluetooth8,
                  "AES-128-CCM-Bluetooth8", kTLSADLen, evp_aead_open,
                  EVP_aead_aes_128_ccm_bluetooth_8())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == AES-CCM-Matter 128, Seal and Open ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealAES_128_CCM_Matter,
                  "AES-128-CCM-Matter", kTLSADLen, evp_aead_seal,
                  EVP_aead_aes_128_ccm_matter())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenAES_128_CCM_Matter,
                  "AES-128-CCM-Matter", kTLSADLen, evp_aead_open,
                  EVP_aead_aes_128_ccm_matter())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

// == DES-EDE3-CBC SHA1 ==
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADSealDES_EDE3_CBC_SHA1, "DES-EDE3-CBC-SHA1",
                  kLegacyADLen, evp_aead_seal, EVP_aead_des_ede3_cbc_sha1_tls())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});
BENCHMARK_CAPTURE(BM_SpeedAEAD, AEADOpenSealDES_EDE3_CBC_SHA1,
                  "DES-EDE3-CBC-SHA1", kLegacyADLen, evp_aead_open,
                  EVP_aead_des_ede3_cbc_sha1_tls())
    ->ArgName("InputSize")
    ->ArgsProduct({std::vector<int64_t>(kInputSizes, std::end(kInputSizes))});

}  // namespace
