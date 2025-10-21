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

#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include <benchmark/benchmark.h>
#include <openssl/base.h>

#include "./bench.h"

BSSL_NAMESPACE_BEGIN

namespace bench {

int NumThreads = 0;
void SetThreads(benchmark::internal::Benchmark *bench) {
  if (NumThreads > 0) {
    bench->Threads(NumThreads);
  } else {
    bench->ThreadPerCpu();
  }
}
std::vector<void (*)()> &GetBenchmarkRegistry() {
  static std::vector<void (*)()> registry;
  return registry;
}
int RegisterBenchmark(void (*handle)()) {
  auto &BsslBenchRegister = GetBenchmarkRegistry();
  BsslBenchRegister.push_back(handle);
  return 0;
}
}  // namespace bench
BSSL_NAMESPACE_END

namespace {
void PrintHelp() {
  fprintf(stdout,
          "Usage: benchmark [--threads <N>]\n\n"
          "Flags:\n"
          "    --threads <N>    sets the thread count in parallel tests\n\n\n"
          "Here follow the Google Benchmark flags.\n\n");
  benchmark::PrintDefaultHelp();
}
}  // namespace

int main(int argc, char **argv) {
  auto &BsslBenchRegister = bssl::bench::GetBenchmarkRegistry();
  benchmark::MaybeReenterWithoutASLR(argc, argv);
  char arg0_default[] = "bench";
  char *argv_default[] = {arg0_default};
  if (argc < 1) {
    argc = 1;
    argv = argv_default;
  }
  benchmark::Initialize(&argc, argv, PrintHelp);
  // Parse our benchmark specific flags
  for (int i = 1; i < argc; ++i) {
    auto arg = argv[i];
    if (std::string_view(arg) == "--threads") {
      if (++i >= argc) {
        std::cerr << argv[0]
                  << ": `--threads` expected an integer argument as the number "
                     "of threads"
                  << std::endl;
        return 1;
      }
      int threads = std::stoi(argv[i]);
      if (threads < 0) {
        std::cerr << argv[0] << ": expected at least 1 thread, got " << threads
                  << std::endl;
        return 1;
      }
      std::cerr << "set threads to " << threads << std::endl;
      bssl::bench::NumThreads = threads;
    } else {
      std::cerr << argv[0] << ": unexpected flag " << arg << std::endl;
      return 1;
    }
  }

  for (auto register_handle : BsslBenchRegister) {
    register_handle();
  }
  BsslBenchRegister.clear();
  benchmark::RunSpecifiedBenchmarks();
  benchmark::Shutdown();
  return 0;
}
