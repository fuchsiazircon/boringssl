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
#include <openssl/rand.h>

#include <benchmark/benchmark.h>

#include "./bench.h"

namespace {

constexpr size_t kMaxChunk = 16384;

void BM_SpeedRandom(benchmark::State &state) {
  size_t chunk_len = static_cast<size_t>(state.range(0));
  for (auto _ : state) {
    uint8_t scratch[kMaxChunk];
    RAND_bytes(scratch, chunk_len);
    benchmark::DoNotOptimize(scratch);
  }
  state.SetBytesProcessed(chunk_len * state.iterations());
}

const int64_t kChunkLengths[]{16, 256, 1350, 8192, 16384};

void Register() {
  BENCHMARK(BM_SpeedRandom)
      ->ArgName("ChunkLengths")
      ->ArgsProduct(
          {std::vector<int64_t>(kChunkLengths, std::end(kChunkLengths))})
      ->Apply(bssl::bench::SetThreads);
}

static int RegisterToken = bssl::bench::RegisterBenchmark(Register);

}  // namespace
