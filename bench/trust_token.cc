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
#include <openssl/curve25519.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "../crypto/trust_token/internal.h"

namespace {

const uint8_t kClientData[] = "\x70TEST CLIENT DATA";
const uint64_t kRedemptionTime = 13374242;

// NOTE: Fixture is not thread-safe.
class TrustTokenFixture : public benchmark::Fixture {
  size_t batchsize;
  const TRUST_TOKEN_METHOD *method;
  bssl::UniquePtr<TRUST_TOKEN_CLIENT> client;
  bssl::UniquePtr<TRUST_TOKEN_ISSUER> issuer;

  uint8_t priv_key[TRUST_TOKEN_MAX_PRIVATE_KEY_SIZE];
  uint8_t pub_key[TRUST_TOKEN_MAX_PUBLIC_KEY_SIZE];

  bssl::UniquePtr<EVP_PKEY> priv;
  bssl::UniquePtr<EVP_PKEY> pub;

  bssl::UniquePtr<uint8_t> free_issue_msg;
  size_t msg_len;
  bssl::UniquePtr<uint8_t> free_issue_resp;
  size_t resp_len;
  bssl::UniquePtr<STACK_OF(TRUST_TOKEN_PRETOKEN)> pretokens;
  size_t key_index;
  bssl::UniquePtr<STACK_OF(TRUST_TOKEN)> tokens;
  size_t redeem_msg_len;
  bssl::UniquePtr<uint8_t> free_redeem_msg;

 protected:
  bool PrepareClientAndIssuer(const TRUST_TOKEN_METHOD *method_,
                              size_t batchsize_, benchmark::State &state) {
    method = method_;
    batchsize = batchsize_;
    client = bssl::UniquePtr<TRUST_TOKEN_CLIENT>(
        TRUST_TOKEN_CLIENT_new(method, batchsize));
    issuer = bssl::UniquePtr<TRUST_TOKEN_ISSUER>(
        TRUST_TOKEN_ISSUER_new(method, batchsize));
    size_t priv_key_len, pub_key_len;
    if (!client || !issuer ||
        !TRUST_TOKEN_generate_key(
            method, priv_key, &priv_key_len, TRUST_TOKEN_MAX_PRIVATE_KEY_SIZE,
            pub_key, &pub_key_len, TRUST_TOKEN_MAX_PUBLIC_KEY_SIZE, 0) ||
        !TRUST_TOKEN_CLIENT_add_key(client.get(), &key_index, pub_key,
                                    pub_key_len) ||
        !TRUST_TOKEN_ISSUER_add_key(issuer.get(), priv_key, priv_key_len)) {
      state.SkipWithError("failed to generate trust token key.");
      return false;
    }

    uint8_t public_key[32], private_key[64];
    ED25519_keypair(public_key, private_key);
    priv = bssl::UniquePtr<EVP_PKEY>(
        EVP_PKEY_from_raw_private_key(EVP_pkey_ed25519(), private_key, 32));
    pub = bssl::UniquePtr<EVP_PKEY>(
        EVP_PKEY_from_raw_public_key(EVP_pkey_ed25519(), public_key, 32));
    if (!priv || !pub) {
      state.SkipWithError("failed to generate trust token SRR key.");
      return false;
    }

    TRUST_TOKEN_CLIENT_set_srr_key(client.get(), pub.get());
    TRUST_TOKEN_ISSUER_set_srr_key(issuer.get(), priv.get());
    uint8_t metadata_key[32];
    RAND_bytes(metadata_key, sizeof(metadata_key));
    if (!TRUST_TOKEN_ISSUER_set_metadata_key(issuer.get(), metadata_key,
                                             sizeof(metadata_key))) {
      state.SkipWithError("failed to generate trust token metadata key.");
      return false;
    }
    return true;
  }

  void SpeedBeginIssue(benchmark::State &state) {
    for (auto s : state) {
      uint8_t *issue_msg = NULL;
      size_t test_msg_len;
      if (!TRUST_TOKEN_CLIENT_begin_issuance(client.get(), &issue_msg,
                                             &test_msg_len, batchsize)) {
        state.SkipWithError("TRUST_TOKEN_CLIENT_begin_issuance failed.");
        return;
      }
      OPENSSL_free(issue_msg);
      // Clear pretokens.
      sk_TRUST_TOKEN_PRETOKEN_pop_free(client->pretokens,
                                       TRUST_TOKEN_PRETOKEN_free);
      client->pretokens = sk_TRUST_TOKEN_PRETOKEN_new_null();
    }
  }

  static TRUST_TOKEN_PRETOKEN *trust_token_pretoken_dup(
      const TRUST_TOKEN_PRETOKEN *in) {
    return static_cast<TRUST_TOKEN_PRETOKEN *>(
        OPENSSL_memdup(in, sizeof(TRUST_TOKEN_PRETOKEN)));
  }
  bool BeginIssue(benchmark::State &state) {
    uint8_t *issue_msg = NULL;
    if (!TRUST_TOKEN_CLIENT_begin_issuance(client.get(), &issue_msg, &msg_len,
                                           batchsize)) {
      state.SkipWithError("TRUST_TOKEN_CLIENT_begin_issuance failed.");
      return false;
    }
    free_issue_msg = bssl::UniquePtr<uint8_t>(issue_msg);
    pretokens = bssl::UniquePtr<STACK_OF(TRUST_TOKEN_PRETOKEN)>(
        sk_TRUST_TOKEN_PRETOKEN_deep_copy(client->pretokens,
                                          trust_token_pretoken_dup,
                                          TRUST_TOKEN_PRETOKEN_free));
    return true;
  }
  void SpeedIssue(benchmark::State &state) {
    uint8_t *issue_resp = NULL;
    size_t test_resp_len, tokens_issued;
    for (auto s : state) {
      if (!TRUST_TOKEN_ISSUER_issue(issuer.get(), &issue_resp, &test_resp_len,
                                    &tokens_issued, &*free_issue_msg, msg_len,
                                    /*public_metadata=*/0,
                                    /*private_metadata=*/0,
                                    /*max_issuance=*/batchsize)) {
        state.SkipWithError("TRUST_TOKEN_ISSUER_issue failed.");
      }
      OPENSSL_free(issue_resp);
    }
  }
  bool Issue(benchmark::State &state) {
    uint8_t *issue_resp = NULL;
    size_t tokens_issued;
    if (!TRUST_TOKEN_ISSUER_issue(issuer.get(), &issue_resp, &resp_len,
                                  &tokens_issued, &*free_issue_msg, msg_len,
                                  /*public_metadata=*/0, /*private_metadata=*/0,
                                  /*max_issuance=*/batchsize)) {
      state.SkipWithError("TRUST_TOKEN_ISSUER_issue failed.");
      return false;
    }
    free_issue_resp = bssl::UniquePtr<uint8_t>(issue_resp);
    return true;
  }
  void SpeedFinishIssue(benchmark::State &state) {
    for (auto s : state) {
      size_t key_index2;
      bssl::UniquePtr<STACK_OF(TRUST_TOKEN)> test_tokens(
          TRUST_TOKEN_CLIENT_finish_issuance(client.get(), &key_index2,
                                             &*free_issue_resp, resp_len));

      // Reset pretokens.
      client->pretokens = sk_TRUST_TOKEN_PRETOKEN_deep_copy(
          pretokens.get(), trust_token_pretoken_dup, TRUST_TOKEN_PRETOKEN_free);
      if (!test_tokens) {
        state.SkipWithError("TRUST_TOKEN_CLIENT_finish_issuance failed.");
      }
    }
  }
  bool FinishIssue(benchmark::State &state) {
    tokens = bssl::UniquePtr<STACK_OF(TRUST_TOKEN)>(
        TRUST_TOKEN_CLIENT_finish_issuance(client.get(), &key_index,
                                           &*free_issue_resp, resp_len));
    if (!tokens || sk_TRUST_TOKEN_num(tokens.get()) < 1) {
      state.SkipWithError("TRUST_TOKEN_CLIENT_finish_issuance failed.");
      return false;
    }
    return true;
  }
  void SpeedBeginRedeem(benchmark::State &state) {
    const TRUST_TOKEN *token = sk_TRUST_TOKEN_value(tokens.get(), 0);
    for (auto s : state) {
      uint8_t *redeem_msg = NULL;
      size_t test_redeem_msg_len;
      if (!TRUST_TOKEN_CLIENT_begin_redemption(
              client.get(), &redeem_msg, &test_redeem_msg_len, token,
              kClientData, sizeof(kClientData) - 1, kRedemptionTime)) {
        state.SkipWithError("TRUST_TOKEN_CLIENT_begin_redemption failed.");
      }
      OPENSSL_free(redeem_msg);
    }
  }
  bool BeginRedeem(benchmark::State &state) {
    const TRUST_TOKEN *token = sk_TRUST_TOKEN_value(tokens.get(), 0);
    uint8_t *redeem_msg = NULL;
    if (!TRUST_TOKEN_CLIENT_begin_redemption(
            client.get(), &redeem_msg, &redeem_msg_len, token, kClientData,
            sizeof(kClientData) - 1, kRedemptionTime)) {
      state.SkipWithError("TRUST_TOKEN_CLIENT_begin_redemption failed.");
      return false;
    }
    free_redeem_msg = bssl::UniquePtr<uint8_t>(redeem_msg);
    return true;
  }
  void SpeedRedeem(benchmark::State &state) {
    for (auto s : state) {
      uint32_t public_value;
      uint8_t private_value;
      TRUST_TOKEN *rtoken;
      uint8_t *client_data = NULL;
      size_t client_data_len;
      if (!TRUST_TOKEN_ISSUER_redeem(issuer.get(), &public_value,
                                     &private_value, &rtoken, &client_data,
                                     &client_data_len, &*free_redeem_msg,
                                     redeem_msg_len)) {
        state.SkipWithError("TRUST_TOKEN_ISSUER_redeem failed.");
      }
      OPENSSL_free(client_data);
      TRUST_TOKEN_free(rtoken);
    }
  }

 public:
  TrustTokenFixture() = default;
};

void SpeedTrustTokenKeyGen(benchmark::State &state,
                           const TRUST_TOKEN_METHOD *method) {
  for (auto s : state) {
    uint8_t priv_key[TRUST_TOKEN_MAX_PRIVATE_KEY_SIZE];
    uint8_t pub_key[TRUST_TOKEN_MAX_PUBLIC_KEY_SIZE];
    size_t priv_key_len, pub_key_len;
    if (!TRUST_TOKEN_generate_key(
            method, priv_key, &priv_key_len, TRUST_TOKEN_MAX_PRIVATE_KEY_SIZE,
            pub_key, &pub_key_len, TRUST_TOKEN_MAX_PUBLIC_KEY_SIZE, 0)) {
      state.SkipWithError("TRUST_TOKEN_generate_key failed.");
    }
  }
}

BENCHMARK_CAPTURE(SpeedTrustTokenKeyGen,
                  SpeedTrustTokenKeyGen TRUST_TOKEN_experiment_v1,
                  TRUST_TOKEN_experiment_v1());
BENCHMARK_CAPTURE(SpeedTrustTokenKeyGen,
                  SpeedTrustTokenKeyGen TRUST_TOKEN_experiment_v2_voprf,
                  TRUST_TOKEN_experiment_v2_voprf());
BENCHMARK_CAPTURE(SpeedTrustTokenKeyGen,
                  SpeedTrustTokenKeyGen TRUST_TOKEN_experiment_v2_pmb,
                  TRUST_TOKEN_experiment_v2_pmb());

#define UPTO_PrepareClientAndIssuer(method, batchsize)       \
  if (!PrepareClientAndIssuer(method(), batchsize, state)) { \
    return;                                                  \
  }
#define SPEED_BeginIssue(method, batchsize)       \
  UPTO_PrepareClientAndIssuer(method, batchsize); \
  SpeedBeginIssue(state)
#define UPTO_BeginIssue(method, batchsize)        \
  UPTO_PrepareClientAndIssuer(method, batchsize); \
  if (!BeginIssue(state)) {                       \
    return;                                       \
  }
#define SPEED_Issue(method, batchsize) \
  UPTO_BeginIssue(method, batchsize);  \
  SpeedIssue(state)
#define UPTO_Issue(method, batchsize) \
  UPTO_BeginIssue(method, batchsize); \
  if (!Issue(state)) {                \
    return;                           \
  }
#define SPEED_FinishIssue(method, batchsize) \
  UPTO_Issue(method, batchsize);             \
  SpeedFinishIssue(state)
#define UPTO_FinishIssue(method, batchsize) \
  UPTO_Issue(method, batchsize);            \
  if (!FinishIssue(state)) {                \
    return;                                 \
  }
#define SPEED_BeginRedeem(method, batchsize) \
  UPTO_FinishIssue(method, batchsize);       \
  SpeedBeginRedeem(state)
#define UPTO_BeginRedeem(method, batchsize) \
  UPTO_FinishIssue(method, batchsize);      \
  if (!BeginRedeem(state)) {                \
    return;                                 \
  }
#define SPEED_Redeem(method, batchsize) \
  UPTO_BeginRedeem(method, batchsize);  \
  SpeedRedeem(state)

#define SPEED(step, method, batchsize)                                  \
  BENCHMARK_DEFINE_F(TrustTokenFixture,                                 \
                     SpeedTrustToken_##method##step##Batch##batchsize)( \
      benchmark::State & state) {                                       \
    SPEED_##step(TRUST_TOKEN_##method, batchsize);                      \
  }                                                                     \
  BENCHMARK_REGISTER_F(TrustTokenFixture,                               \
                       SpeedTrustToken_##method##step##Batch##batchsize);

SPEED(BeginIssue, experiment_v1, 1)
SPEED(BeginIssue, experiment_v1, 10)
SPEED(Issue, experiment_v1, 1)
SPEED(Issue, experiment_v1, 10)
SPEED(FinishIssue, experiment_v1, 1)
SPEED(FinishIssue, experiment_v1, 10)
SPEED(BeginRedeem, experiment_v1, 1)
SPEED(BeginRedeem, experiment_v1, 10)
SPEED(Redeem, experiment_v1, 1)
SPEED(Redeem, experiment_v1, 10)

SPEED(BeginIssue, experiment_v2_pmb, 1)
SPEED(BeginIssue, experiment_v2_pmb, 10)
SPEED(Issue, experiment_v2_pmb, 1)
SPEED(Issue, experiment_v2_pmb, 10)
SPEED(FinishIssue, experiment_v2_pmb, 1)
SPEED(FinishIssue, experiment_v2_pmb, 10)
SPEED(BeginRedeem, experiment_v2_pmb, 1)
SPEED(BeginRedeem, experiment_v2_pmb, 10)
SPEED(Redeem, experiment_v2_pmb, 1)
SPEED(Redeem, experiment_v2_pmb, 10)

SPEED(BeginIssue, experiment_v2_voprf, 1)
SPEED(BeginIssue, experiment_v2_voprf, 10)
SPEED(Issue, experiment_v2_voprf, 1)
SPEED(Issue, experiment_v2_voprf, 10)
SPEED(FinishIssue, experiment_v2_voprf, 1)
SPEED(FinishIssue, experiment_v2_voprf, 10)
SPEED(BeginRedeem, experiment_v2_voprf, 1)
SPEED(BeginRedeem, experiment_v2_voprf, 10)
SPEED(Redeem, experiment_v2_voprf, 1)
SPEED(Redeem, experiment_v2_voprf, 10)

}  // namespace
