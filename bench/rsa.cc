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

#include "benchmark/benchmark.h"

#include <openssl/base.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/rsa.h>

#include "./internal.h"

namespace {
struct key_info_t {
  const char *name;
  const uint8_t *key;
  const size_t key_len;
};
const std::array<struct key_info_t, 3> kRSAKeys = {
    (struct key_info_t){"RSA 2048", kDERRSAPrivate2048, kDERRSAPrivate2048Len},
    {"RSA 3072", kDERRSAPrivate3072, kDERRSAPrivate3072Len},
    {"RSA 4096", kDERRSAPrivate4096, kDERRSAPrivate4096Len},
};

bssl::UniquePtr<RSA> GetRSAKey(size_t key_type_selector) {
  const auto &key_info = kRSAKeys[key_type_selector];

  bssl::UniquePtr<RSA> key(
      RSA_private_key_from_bytes(key_info.key, key_info.key_len));
  if (key == nullptr) {
    fprintf(stderr, "Failed to parse %s key.\n", key_info.name);
    ERR_print_errors_fp(stderr);
    abort();
  }
  return key;
}

void BM_SpeedRSASign(benchmark::State &state) {
  size_t key_type_selector = state.range(0);

  constexpr size_t kMaxSignature = 512;
  bssl::UniquePtr<RSA> key = GetRSAKey(key_type_selector);
  if (RSA_size(key.get()) > kMaxSignature) {
    abort();
  }
  const uint8_t fake_sha256_hash[32] = {0};
  for (auto s : state) {
    uint8_t out[kMaxSignature];
    unsigned out_len;
    if (!RSA_sign(NID_sha256, fake_sha256_hash, sizeof(fake_sha256_hash), out,
                  &out_len, key.get())) {
      fprintf(stderr, "RSA_sign failed.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
  }
}

void BM_SpeedRSAVerify(benchmark::State &state) {
  size_t key_type_selector = state.range(0);

  constexpr size_t kMaxSignature = 512;
  bssl::UniquePtr<RSA> key = GetRSAKey(key_type_selector);
  if (RSA_size(key.get()) > kMaxSignature) {
    abort();
  }
  uint8_t sig[kMaxSignature];
  const uint8_t fake_sha256_hash[32] = {0};
  unsigned sig_len;
  if (!RSA_sign(NID_sha256, fake_sha256_hash, sizeof(fake_sha256_hash), sig,
                &sig_len, key.get())) {
    abort();
  }
  for (auto s : state) {
    if (!RSA_verify(NID_sha256, fake_sha256_hash, sizeof(fake_sha256_hash), sig,
                    sig_len, key.get())) {
      fprintf(stderr, "RSA_verify failed.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
  }
}

void BM_SpeedRSAVerifyWithReconstructedKey(benchmark::State &state) {
  size_t key_type_selector = state.range(0);

  constexpr size_t kMaxSignature = 512;
  bssl::UniquePtr<RSA> key = GetRSAKey(key_type_selector);
  if (RSA_size(key.get()) > kMaxSignature) {
    abort();
  }
  uint8_t sig[kMaxSignature];
  const uint8_t fake_sha256_hash[32] = {0};
  unsigned sig_len;
  if (!RSA_sign(NID_sha256, fake_sha256_hash, sizeof(fake_sha256_hash), sig,
                &sig_len, key.get())) {
    abort();
  }
  for (auto s : state) {
    // Usually during RSA verification we have to parse an RSA key
    // from a certificate or similar, in which case we'd need to
    // construct a new RSA key, with a new |BN_MONT_CTX| for the
    // public modulus. If we were to use |key| directly instead, then
    // these costs wouldn't be accounted for.
    bssl::UniquePtr<RSA> verify_key(
        RSA_new_public_key(RSA_get0_n(key.get()), RSA_get0_e(key.get())));
    if (!RSA_verify(NID_sha256, fake_sha256_hash, sizeof(fake_sha256_hash), sig,
                    sig_len, verify_key.get())) {
      fprintf(stderr, "RSA_verify failed.\n");
      ERR_print_errors_fp(stderr);
      abort();
    }
  }
}

BENCHMARK(BM_SpeedRSASign)->DenseRange(0, kRSAKeys.size() - 1);
BENCHMARK(BM_SpeedRSAVerify)->DenseRange(0, kRSAKeys.size() - 1);
BENCHMARK(BM_SpeedRSAVerifyWithReconstructedKey)
    ->DenseRange(0, kRSAKeys.size() - 1);


}  // namespace
