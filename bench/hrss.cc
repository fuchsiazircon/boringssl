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

#include "benchmark/benchmark.h"

#include <openssl/base.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hrss.h>
#include <openssl/rand.h>

namespace {
void SpeedHRSSGenerate(benchmark::State &state) {
  for (auto s : state) {
    struct HRSS_public_key pub;
    struct HRSS_private_key priv;
    uint8_t entropy[HRSS_GENERATE_KEY_BYTES];
    RAND_bytes(entropy, sizeof(entropy));
    if (!HRSS_generate_key(&pub, &priv, entropy)) {
      fprintf(stderr, "Failed to time HRSS_generate_key.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
  }
}
BENCHMARK(SpeedHRSSGenerate)->ThreadRange(1, 16);

void SpeedHRSSEncap(benchmark::State &state) {
  struct HRSS_public_key pub;
  struct HRSS_private_key priv;
  uint8_t key_entropy[HRSS_GENERATE_KEY_BYTES];
  RAND_bytes(key_entropy, sizeof(key_entropy));
  HRSS_generate_key(&pub, &priv, key_entropy);

  for (auto s : state) {
    uint8_t entropy[HRSS_ENCAP_BYTES];
    uint8_t shared_key[HRSS_KEY_BYTES];
    uint8_t ciphertext[HRSS_CIPHERTEXT_BYTES];
    RAND_bytes(entropy, sizeof(entropy));
    if (!HRSS_encap(ciphertext, shared_key, &pub, entropy)) {
      fprintf(stderr, "Failed to HRSS_encap.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
  }
}
BENCHMARK(SpeedHRSSEncap)->ThreadRange(1, 16);

void SpeedHRSSDecap(benchmark::State &state) {
  struct HRSS_public_key pub;
  struct HRSS_private_key priv;
  uint8_t key_entropy[HRSS_GENERATE_KEY_BYTES];
  uint8_t entropy[HRSS_ENCAP_BYTES];
  uint8_t shared_key[HRSS_KEY_BYTES];
  uint8_t ciphertext[HRSS_CIPHERTEXT_BYTES];
  RAND_bytes(key_entropy, sizeof(key_entropy));
  RAND_bytes(entropy, sizeof(entropy));
  HRSS_generate_key(&pub, &priv, key_entropy);
  HRSS_encap(ciphertext, shared_key, &pub, entropy);

  for (auto s : state) {
    uint8_t shared_key2[HRSS_KEY_BYTES];
    if (!HRSS_decap(shared_key2, &priv, ciphertext, sizeof(ciphertext))) {
      fprintf(stderr, "Failed to HRSS_decap.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
  }
}
BENCHMARK(SpeedHRSSDecap)->ThreadRange(1, 16);
}  // namespace
