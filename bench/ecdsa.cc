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
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>

#include <benchmark/benchmark.h>

#include "../crypto/internal.h"
#include "./bench.h"

namespace {
void BM_SpeedECDSASign(benchmark::State &state, const EC_GROUP *group) {
  bssl::UniquePtr<EC_KEY> key(EC_KEY_new());
  if (!key || !EC_KEY_set_group(key.get(), group) ||
      !EC_KEY_generate_key(key.get())) {
    state.SkipWithError("keygen failed");
    return;
  }

  static constexpr size_t kMaxSignature = 256;
  if (ECDSA_size(key.get()) > kMaxSignature) {
    state.SkipWithError("key is too large.");
    return;
  }
  uint8_t digest[20];
  OPENSSL_memset(digest, 42, sizeof(digest));

  uint8_t out[kMaxSignature];
  for (auto _ : state) {
    unsigned out_len;
    bool success =
        ECDSA_sign(0, digest, sizeof(digest), out, &out_len, key.get()) == 1;
    if (!success) {
      state.SkipWithError("signing failed.");
      return;
    }
  }
  state.SetBytesProcessed(state.iterations() * sizeof(out));
}


void BM_SpeedECDSAVerify(benchmark::State &state, const EC_GROUP *group) {
  bssl::UniquePtr<EC_KEY> key(EC_KEY_new());
  if (!key || !EC_KEY_set_group(key.get(), group) ||
      !EC_KEY_generate_key(key.get())) {
    state.SkipWithError("keygen failed");
    return;
  }

  static constexpr size_t kMaxSignature = 256;
  if (ECDSA_size(key.get()) > kMaxSignature) {
    state.SkipWithError("key is too large.");
    return;
  }
  uint8_t digest[20];
  OPENSSL_memset(digest, 42, sizeof(digest));

  uint8_t signature[kMaxSignature];
  unsigned sig_len;
  if (!ECDSA_sign(0, digest, sizeof(digest), signature, &sig_len, key.get())) {
    state.SkipWithError("signing failed");
    return;
  }

  for (auto _ : state) {
    bool success = ECDSA_verify(0, digest, sizeof(digest), signature, sig_len,
                                key.get()) == 1;
    if (!success) {
      state.SkipWithError("verification failed.");
      return;
    }
  }
  state.SetBytesProcessed(state.iterations() * sizeof(signature));
}

void Register() {
  // clang-format off
  BENCHMARK_CAPTURE(BM_SpeedECDSASign, ECDSA P-224, EC_group_p224())
    ->Apply(bssl::bench::SetThreads);
  BENCHMARK_CAPTURE(BM_SpeedECDSASign, ECDSA P-256, EC_group_p256())
    ->Apply(bssl::bench::SetThreads);
  BENCHMARK_CAPTURE(BM_SpeedECDSASign, ECDSA P-384, EC_group_p384())
    ->Apply(bssl::bench::SetThreads);
  BENCHMARK_CAPTURE(BM_SpeedECDSASign, ECDSA P-521, EC_group_p521())
    ->Apply(bssl::bench::SetThreads);

  BENCHMARK_CAPTURE(BM_SpeedECDSAVerify, ECDSA P-224, EC_group_p224())
    ->Apply(bssl::bench::SetThreads);
  BENCHMARK_CAPTURE(BM_SpeedECDSAVerify, ECDSA P-256, EC_group_p256())
    ->Apply(bssl::bench::SetThreads);
  BENCHMARK_CAPTURE(BM_SpeedECDSAVerify, ECDSA P-384, EC_group_p384())
    ->Apply(bssl::bench::SetThreads);
  BENCHMARK_CAPTURE(BM_SpeedECDSAVerify, ECDSA P-521, EC_group_p521())
    ->Apply(bssl::bench::SetThreads);
  // clang-format on
}
static int RegisterToken = bssl::bench::RegisterBenchmark(Register);

}  // namespace
