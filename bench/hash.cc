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

#include <cstddef>
#include <cstdlib>

#include <openssl/base.h>
#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>

#include <benchmark/benchmark.h>

namespace {

std::string ChunkLenSuffix(size_t chunk_len) {
  char buf[32];
  snprintf(buf, sizeof(buf), " (%zu byte%s)", chunk_len,
           chunk_len != 1 ? "s" : "");
  return buf;
}

void BM_SpeedHashChunk(benchmark::State &state, std::string name,
                       const EVP_MD *md) {
  size_t chunk_len = static_cast<size_t>(state.range(0));
  name += ChunkLenSuffix(chunk_len);
  uint8_t input[16384] = {0};
  for (auto s : state) {
    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned int md_len;

    bssl::ScopedEVP_MD_CTX ctx;
    bool result = EVP_DigestInit_ex(ctx.get(), md, NULL /* ENGINE */) &&
                  EVP_DigestUpdate(ctx.get(), input, chunk_len) &&
                  EVP_DigestFinal_ex(ctx.get(), digest, &md_len);
    if (!result) {
      state.SkipWithError("EVP_DigestInit_ex failed.");
    }
  }
}

const std::vector<int64_t> kChunkLengths{16, 256, 1350, 8192, 16384};

BENCHMARK_CAPTURE(BM_SpeedHashChunk, SHA_1, "SHA-1", EVP_sha1())
    ->ArgName("ChunkLengths")
    ->ArgsProduct({kChunkLengths});
BENCHMARK_CAPTURE(BM_SpeedHashChunk, SHA_256, "SHA-256", EVP_sha256())
    ->ArgName("ChunkLengths")
    ->ArgsProduct({kChunkLengths});
BENCHMARK_CAPTURE(BM_SpeedHashChunk, SHA_512, "SHA-512", EVP_sha512())
    ->ArgName("ChunkLengths")
    ->ArgsProduct({kChunkLengths});
BENCHMARK_CAPTURE(BM_SpeedHashChunk, BLAKE2b_256, "BLAKE2b-256",
                  EVP_blake2b256())
    ->ArgName("ChunkLengths")
    ->ArgsProduct({kChunkLengths});

}  // namespace
