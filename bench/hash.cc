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

#include <openssl/base.h>
#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>

#include <benchmark/benchmark.h>

#include "./bench.h"

namespace {

void BM_SpeedHash(benchmark::State &state, const EVP_MD *md) {
  size_t chunk_len = static_cast<size_t>(state.range(0));
  uint8_t input[16384] = {0};
  uint8_t digest[EVP_MAX_MD_SIZE];
  for (auto _ : state) {
    unsigned int md_len;

    bssl::ScopedEVP_MD_CTX ctx;
    bool result = EVP_DigestInit_ex(ctx.get(), md, /* ENGINE= */ NULL) &&
                  EVP_DigestUpdate(ctx.get(), input, chunk_len) &&
                  EVP_DigestFinal_ex(ctx.get(), digest, &md_len);
    if (!result) {
      state.SkipWithError("EVP_DigestInit_ex failed.");
      return;
    }
  }
  state.SetBytesProcessed(state.iterations() * sizeof(input));
}

const int64_t kChunkLengths[]{16, 256, 1350, 8192, 16384};

void Register() {
  BENCHMARK_CAPTURE(BM_SpeedHash, SHA_1, EVP_sha1())
      ->ArgName("input size")
      ->ArgsProduct(
          {std::vector<int64_t>(kChunkLengths, std::end(kChunkLengths))})
      ->Apply(bssl::bench::SetThreads);
  BENCHMARK_CAPTURE(BM_SpeedHash, SHA_256, EVP_sha256())
      ->ArgName("input size")
      ->ArgsProduct(
          {std::vector<int64_t>(kChunkLengths, std::end(kChunkLengths))})
      ->Apply(bssl::bench::SetThreads);
  BENCHMARK_CAPTURE(BM_SpeedHash, SHA_512, EVP_sha512())
      ->ArgName("input size")
      ->ArgsProduct(
          {std::vector<int64_t>(kChunkLengths, std::end(kChunkLengths))})
      ->Apply(bssl::bench::SetThreads);
  BENCHMARK_CAPTURE(BM_SpeedHash, BLAKE2b_256, EVP_blake2b256())
      ->ArgName("input size")
      ->ArgsProduct(
          {std::vector<int64_t>(kChunkLengths, std::end(kChunkLengths))})
      ->Apply(bssl::bench::SetThreads);
}
static int RegisterToken = bssl::bench::RegisterBenchmark(Register);

}  // namespace
