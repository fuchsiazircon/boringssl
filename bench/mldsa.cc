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
#include <memory>
#include <string>

#include "benchmark/benchmark.h"

#include <openssl/base.h>
#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mldsa.h>

namespace {
void SpeedMLDSAKeyGen(benchmark::State &state) {
  auto encoded_public_key =
      std::make_unique<uint8_t[]>(MLDSA65_PUBLIC_KEY_BYTES);
  MLDSA65_private_key priv;
  for (auto s : state) {
    uint8_t seed[MLDSA_SEED_BYTES];
    if (!MLDSA65_generate_key(encoded_public_key.get(), seed, &priv)) {
      fprintf(stderr, "Failure in MLDSA65_generate_key.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
    benchmark::DoNotOptimize(priv);
  }
}
BENCHMARK(SpeedMLDSAKeyGen)->ThreadRange(1, 16);

void SpeedMLDSASign(benchmark::State &state) {
  auto encoded_public_key =
      std::make_unique<uint8_t[]>(MLDSA65_PUBLIC_KEY_BYTES);
  auto priv = std::make_unique<MLDSA65_private_key>();
  uint8_t seed[MLDSA_SEED_BYTES];
  MLDSA65_generate_key(encoded_public_key.get(), seed, priv.get());
  const std::string message = "Hello world";
  size_t message_len = message.size();
  auto out_encoded_signature =
      std::make_unique<uint8_t[]>(MLDSA65_SIGNATURE_BYTES);
  for (auto s : state) {
    if (!MLDSA65_sign(out_encoded_signature.get(), priv.get(),
                      reinterpret_cast<const uint8_t *>(message.data()),
                      message_len, nullptr, 0)) {
      fprintf(stderr, "Failure in MLDSA65_sign.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
    benchmark::DoNotOptimize(out_encoded_signature[0]);
  }
}
BENCHMARK(SpeedMLDSASign)->ThreadRange(1, 16)->Unit(benchmark::kMicrosecond);

void SpeedMLDSAParsePubKey(benchmark::State &state) {
  auto encoded_public_key =
      std::make_unique<uint8_t[]>(MLDSA65_PUBLIC_KEY_BYTES);
  auto priv = std::make_unique<MLDSA65_private_key>();
  uint8_t seed[MLDSA_SEED_BYTES];
  MLDSA65_generate_key(encoded_public_key.get(), seed, &*priv);
  MLDSA65_public_key pub;
  for (auto s : state) {
    CBS cbs;
    CBS_init(&cbs, encoded_public_key.get(), MLDSA65_PUBLIC_KEY_BYTES);
    if (!MLDSA65_parse_public_key(&pub, &cbs)) {
      fprintf(stderr, "Failure in MLDSA65_parse_public_key.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
    benchmark::DoNotOptimize(pub);
  }
}
BENCHMARK(SpeedMLDSAParsePubKey)->ThreadRange(1, 16);

void SpeedMLDSAVerify(benchmark::State &state) {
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
  for (auto s : state) {
    if (!MLDSA65_verify(&pub, out_encoded_signature.get(),
                        MLDSA65_SIGNATURE_BYTES,
                        reinterpret_cast<const uint8_t *>(message.data()),
                        message_len, nullptr, 0)) {
      fprintf(stderr, "Failed to verify MLDSA signature.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
  }
}
BENCHMARK(SpeedMLDSAVerify)->ThreadRange(1, 16)->Unit(benchmark::kMicrosecond);

void SpeedMLDSAVerifyBadSignature(benchmark::State &state) {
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
  for (auto s : state) {
    if (MLDSA65_verify(&pub, out_encoded_signature.get(),
                       MLDSA65_SIGNATURE_BYTES,
                       reinterpret_cast<const uint8_t *>(message.data()),
                       message_len, nullptr, 0)) {
      fprintf(stderr, "MLDSA signature unexpectedly verified.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
  }
}
BENCHMARK(SpeedMLDSAVerifyBadSignature)->ThreadRange(1, 16);

}  // namespace
