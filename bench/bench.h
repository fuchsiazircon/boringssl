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

#ifndef OPENSSL_HEADER_BENCH_BENCH_H
#define OPENSSL_HEADER_BENCH_BENCH_H

#include <vector>

#include <benchmark/benchmark.h>
#include <openssl/base.h>

BSSL_NAMESPACE_BEGIN

namespace bench {

// Override thread count in parallel tests using the `--threads` flag.
// *Note* that benchmarks must be instantiated after the main function.
// Otherwise, it will default to the number of available CPUs.
void SetThreads(benchmark::internal::Benchmark *bench);

std::vector<void (*)()> &GetBenchmarkRegistry();

int RegisterBenchmark(void (*handle)());

}  // namespace bench

BSSL_NAMESPACE_END

#endif  // OPENSSL_HEADER_BENCH_BENCH_H
