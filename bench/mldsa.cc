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

#include <memory>
#include <string>

#include <benchmark/benchmark.h>

#include <openssl/base.h>
#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mldsa.h>

#include "./bench.h"

namespace {
void BM_SpeedMLDSAKeyGen(benchmark::State &state) {
  auto encoded_public_key =
      std::make_unique<uint8_t[]>(MLDSA65_PUBLIC_KEY_BYTES);
  MLDSA65_private_key priv;
  for (auto _ : state) {
    uint8_t seed[MLDSA_SEED_BYTES];
    if (!MLDSA65_generate_key(encoded_public_key.get(), seed, &priv)) {
      state.SkipWithError("Failure in MLDSA65_generate_key.");
      return;
    }
  }
  state.SetBytesProcessed(state.iterations() * sizeof(priv));
}

void BM_SpeedMLDSASign(benchmark::State &state) {
  auto encoded_public_key =
      std::make_unique<uint8_t[]>(MLDSA65_PUBLIC_KEY_BYTES);
  auto priv = std::make_unique<MLDSA65_private_key>();
  uint8_t seed[MLDSA_SEED_BYTES];
  MLDSA65_generate_key(encoded_public_key.get(), seed, priv.get());
  const std::string message = "Hello world";
  size_t message_len = message.size();
  auto out_encoded_signature =
      std::make_unique<uint8_t[]>(MLDSA65_SIGNATURE_BYTES);
  for (auto _ : state) {
    if (!MLDSA65_sign(out_encoded_signature.get(), priv.get(),
                      reinterpret_cast<const uint8_t *>(message.data()),
                      message_len, nullptr, 0)) {
      state.SkipWithError("Failure in MLDSA65_sign.");
      return;
    }
  }
  state.SetBytesProcessed(state.iterations() *
                          (sizeof(MLDSA65_private_key) + message_len));
}

void BM_SpeedMLDSAParsePubKey(benchmark::State &state) {
  auto encoded_public_key =
      std::make_unique<uint8_t[]>(MLDSA65_PUBLIC_KEY_BYTES);
  auto priv = std::make_unique<MLDSA65_private_key>();
  uint8_t seed[MLDSA_SEED_BYTES];
  MLDSA65_generate_key(encoded_public_key.get(), seed, &*priv);
  MLDSA65_public_key pub;
  for (auto _ : state) {
    CBS cbs;
    CBS_init(&cbs, encoded_public_key.get(), MLDSA65_PUBLIC_KEY_BYTES);
    if (!MLDSA65_parse_public_key(&pub, &cbs)) {
      state.SkipWithError("Failure in MLDSA65_parse_public_key.");
      return;
    }
  }
  state.SetBytesProcessed(state.iterations() * MLDSA65_PUBLIC_KEY_BYTES);
}

void BM_SpeedMLDSAVerify(benchmark::State &state) {
  auto encoded_public_key =
      std::make_unique<uint8_t[]>(MLDSA65_PUBLIC_KEY_BYTES);
  auto priv = std::make_unique<MLDSA65_private_key>();
  uint8_t seed[MLDSA_SEED_BYTES];
  MLDSA65_generate_key(encoded_public_key.get(), seed, &*priv);
  MLDSA65_public_key pub;
  CBS cbs;
  CBS_init(&cbs, encoded_public_key.get(), MLDSA65_PUBLIC_KEY_BYTES);
  MLDSA65_parse_public_key(&pub, &cbs);
  auto out_encoded_signature =
      std::make_unique<uint8_t[]>(MLDSA65_SIGNATURE_BYTES);
  const std::string message = "Hello world";
  size_t message_len = message.size();
  MLDSA65_sign(out_encoded_signature.get(), &*priv,
               reinterpret_cast<const uint8_t *>(message.data()), message_len,
               nullptr, 0);
  for (auto _ : state) {
    if (!MLDSA65_verify(&pub, out_encoded_signature.get(),
                        MLDSA65_SIGNATURE_BYTES,
                        reinterpret_cast<const uint8_t *>(message.data()),
                        message_len, nullptr, 0)) {
      state.SkipWithError("Failed to verify MLDSA signature.");
      return;
    }
  }
  state.SetBytesProcessed(state.iterations() * (MLDSA65_SIGNATURE_BYTES +
                                                sizeof(pub) + message_len));
}

void BM_SpeedMLDSAVerifyBadSignature(benchmark::State &state) {
  auto encoded_public_key =
      std::make_unique<uint8_t[]>(MLDSA65_PUBLIC_KEY_BYTES);
  auto priv = std::make_unique<MLDSA65_private_key>();
  uint8_t seed[MLDSA_SEED_BYTES];
  MLDSA65_generate_key(encoded_public_key.get(), seed, &*priv);
  MLDSA65_public_key pub;
  CBS cbs;
  CBS_init(&cbs, encoded_public_key.get(), MLDSA65_PUBLIC_KEY_BYTES);
  MLDSA65_parse_public_key(&pub, &cbs);
  auto out_encoded_signature =
      std::make_unique<uint8_t[]>(MLDSA65_SIGNATURE_BYTES);
  const std::string message = "Hello world";
  size_t message_len = message.size();
  MLDSA65_sign(out_encoded_signature.get(), &*priv,
               reinterpret_cast<const uint8_t *>(message.data()), message_len,
               nullptr, 0);
  out_encoded_signature[42] ^= 0x42;
  for (auto _ : state) {
    if (MLDSA65_verify(&pub, out_encoded_signature.get(),
                       MLDSA65_SIGNATURE_BYTES,
                       reinterpret_cast<const uint8_t *>(message.data()),
                       message_len, nullptr, 0)) {
      state.SkipWithError("MLDSA signature unexpectedly verified.");
      return;
    }
  }
  state.SetBytesProcessed(
      state.iterations() *
      (sizeof(pub) + MLDSA65_SIGNATURE_BYTES + message_len));
}

void Register() {
  BENCHMARK(BM_SpeedMLDSAKeyGen)
      ->Apply(bssl::bench::SetThreads)
      ->Unit(benchmark::kMicrosecond);
  BENCHMARK(BM_SpeedMLDSASign)
      ->Apply(bssl::bench::SetThreads)
      ->Unit(benchmark::kMicrosecond);
  BENCHMARK(BM_SpeedMLDSAParsePubKey)->Apply(bssl::bench::SetThreads);
  BENCHMARK(BM_SpeedMLDSAVerify)
      ->Apply(bssl::bench::SetThreads)
      ->Unit(benchmark::kMicrosecond);
  BENCHMARK(BM_SpeedMLDSAVerifyBadSignature)->Apply(bssl::bench::SetThreads);
}
static int RegisterToken = bssl::bench::RegisterBenchmark(Register);

}  // namespace
