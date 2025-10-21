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

#include <cstdint>
#include <cstdlib>

#include <benchmark/benchmark.h>

#include <openssl/base.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/siphash.h>

#include "./bench.h"

namespace {

template <size_t ChunkSize>
void BM_SpeedSipHash(benchmark::State &state) {
  uint64_t key[2] = {0};
  std::vector<uint8_t> input(ChunkSize);
  for (auto s : state) {
    SIPHASH_24(key, input.data(), input.size());
    benchmark::DoNotOptimize(key);
  }
}

void Register() {
  BENCHMARK(BM_SpeedSipHash<16>)->Apply(bssl::bench::SetThreads);
  BENCHMARK(BM_SpeedSipHash<256>)->Apply(bssl::bench::SetThreads);
  BENCHMARK(BM_SpeedSipHash<1350>)->Apply(bssl::bench::SetThreads);
  BENCHMARK(BM_SpeedSipHash<8192>)->Apply(bssl::bench::SetThreads);
  BENCHMARK(BM_SpeedSipHash<16384>)->Apply(bssl::bench::SetThreads);
}
static int RegisterToken = bssl::bench::RegisterBenchmark(Register);

}  // namespace
