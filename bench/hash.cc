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
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>

#include "./const.h"
#include "./internal.h"
#include "benchmark/benchmark.h"
#include "openssl/digest.h"

namespace {

void BM_SpeedHashChunk(benchmark::State &state, std::string name,
                       const EVP_MD *md) {
  size_t chunk_size_selector = state.range(0);
  size_t chunk_len = kChunkLengths[chunk_size_selector];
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
      fprintf(stderr, "EVP_DigestInit_ex failed.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
  }
}

BENCHMARK_CAPTURE(BM_SpeedHashChunk, SHA_1, "SHA-1", EVP_sha1())
    ->DenseRange(0, kChunkLengths.size() - 1);
BENCHMARK_CAPTURE(BM_SpeedHashChunk, SHA_256, "SHA-256", EVP_sha256())
    ->DenseRange(0, kChunkLengths.size() - 1);
BENCHMARK_CAPTURE(BM_SpeedHashChunk, SHA_512, "SHA-512", EVP_sha512())
    ->DenseRange(0, kChunkLengths.size() - 1);
BENCHMARK_CAPTURE(BM_SpeedHashChunk, BLAKE2b_256, "BLAKE2b-256",
                  EVP_blake2b256())
    ->DenseRange(0, kChunkLengths.size() - 1);

}  // namespace
