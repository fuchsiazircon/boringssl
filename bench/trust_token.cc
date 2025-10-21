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
  void PrepareClientAndIssuer(const TRUST_TOKEN_METHOD *method_,
                              size_t batchsize_) {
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
      fprintf(stderr, "failed to generate trust token key.\n");
      abort();
    }

    uint8_t public_key[32], private_key[64];
    ED25519_keypair(public_key, private_key);
    priv = bssl::UniquePtr<EVP_PKEY>(
        EVP_PKEY_from_raw_private_key(EVP_pkey_ed25519(), private_key, 32));
    pub = bssl::UniquePtr<EVP_PKEY>(
        EVP_PKEY_from_raw_public_key(EVP_pkey_ed25519(), public_key, 32));
    if (!priv || !pub) {
      fprintf(stderr, "failed to generate trust token SRR key.\n");
      abort();
    }

    TRUST_TOKEN_CLIENT_set_srr_key(client.get(), pub.get());
    TRUST_TOKEN_ISSUER_set_srr_key(issuer.get(), priv.get());
    uint8_t metadata_key[32];
    RAND_bytes(metadata_key, sizeof(metadata_key));
    if (!TRUST_TOKEN_ISSUER_set_metadata_key(issuer.get(), metadata_key,
                                             sizeof(metadata_key))) {
      fprintf(stderr, "failed to generate trust token metadata key.\n");
      abort();
    }
  }

  void SpeedBeginIssue(benchmark::State &state) {
    for (auto s : state) {
      uint8_t *issue_msg = NULL;
      size_t test_msg_len;
      if (!TRUST_TOKEN_CLIENT_begin_issuance(client.get(), &issue_msg,
                                             &test_msg_len, batchsize)) {
        fprintf(stderr, "TRUST_TOKEN_CLIENT_begin_issuance failed.\n");
        abort();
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
  void BeginIssue() {
    uint8_t *issue_msg = NULL;
    if (!TRUST_TOKEN_CLIENT_begin_issuance(client.get(), &issue_msg, &msg_len,
                                           batchsize)) {
      fprintf(stderr, "TRUST_TOKEN_CLIENT_begin_issuance failed.\n");
      abort();
    }
    free_issue_msg = bssl::UniquePtr<uint8_t>(issue_msg);
    pretokens = bssl::UniquePtr<STACK_OF(TRUST_TOKEN_PRETOKEN)>(
        sk_TRUST_TOKEN_PRETOKEN_deep_copy(client->pretokens,
                                          trust_token_pretoken_dup,
                                          TRUST_TOKEN_PRETOKEN_free));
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
        fprintf(stderr, "TRUST_TOKEN_ISSUER_issue failed.\n");
        abort();
      }
      OPENSSL_free(issue_resp);
    }
  }
  void Issue() {
    uint8_t *issue_resp = NULL;
    size_t tokens_issued;
    if (!TRUST_TOKEN_ISSUER_issue(issuer.get(), &issue_resp, &resp_len,
                                  &tokens_issued, &*free_issue_msg, msg_len,
                                  /*public_metadata=*/0, /*private_metadata=*/0,
                                  /*max_issuance=*/batchsize)) {
      fprintf(stderr, "TRUST_TOKEN_ISSUER_issue failed.\n");
      abort();
    }
    free_issue_resp = bssl::UniquePtr<uint8_t>(issue_resp);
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
        fprintf(stderr, "TRUST_TOKEN_CLIENT_finish_issuance failed.\n");
        abort();
      }
    }
  }
  void FinishIssue() {
    tokens = bssl::UniquePtr<STACK_OF(TRUST_TOKEN)>(
        TRUST_TOKEN_CLIENT_finish_issuance(client.get(), &key_index,
                                           &*free_issue_resp, resp_len));
    if (!tokens || sk_TRUST_TOKEN_num(tokens.get()) < 1) {
      fprintf(stderr, "TRUST_TOKEN_CLIENT_finish_issuance failed.\n");
      abort();
    }
  }
  void SpeedBeginRedeem(benchmark::State &state) {
    const TRUST_TOKEN *token = sk_TRUST_TOKEN_value(tokens.get(), 0);
    for (auto s : state) {
      uint8_t *redeem_msg = NULL;
      size_t test_redeem_msg_len;
      if (!TRUST_TOKEN_CLIENT_begin_redemption(
              client.get(), &redeem_msg, &test_redeem_msg_len, token,
              kClientData, sizeof(kClientData) - 1, kRedemptionTime)) {
        fprintf(stderr, "TRUST_TOKEN_CLIENT_begin_redemption failed.\n");
        abort();
      }
      OPENSSL_free(redeem_msg);
    }
  }
  void BeginRedeem() {
    const TRUST_TOKEN *token = sk_TRUST_TOKEN_value(tokens.get(), 0);
    uint8_t *redeem_msg = NULL;
    if (!TRUST_TOKEN_CLIENT_begin_redemption(
            client.get(), &redeem_msg, &redeem_msg_len, token, kClientData,
            sizeof(kClientData) - 1, kRedemptionTime)) {
      fprintf(stderr, "TRUST_TOKEN_CLIENT_begin_redemption failed.\n");
      abort();
    }
    free_redeem_msg = bssl::UniquePtr<uint8_t>(redeem_msg);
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
        fprintf(stderr, "TRUST_TOKEN_ISSUER_redeem failed.\n");
        abort();
      }
      OPENSSL_free(client_data);
      TRUST_TOKEN_free(rtoken);
    }
  }

 public:
  TrustTokenFixture() {}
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
      fprintf(stderr, "TRUST_TOKEN_generate_key failed.\n");
      ERR_print_errors_fp(stderr);
      abort();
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

BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenBeginIssueExpV1Batch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v1(), 1);
  SpeedBeginIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenBeginIssueExpV1Batch1);
BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenBeginIssueExpV1Batch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v1(), 10);
  SpeedBeginIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenBeginIssueExpV1Batch10);

BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenBeginIssueExpV2PmbBatch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_pmb(), 1);
  SpeedBeginIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenBeginIssueExpV2PmbBatch1);
BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenBeginIssueExpV2PmbBatch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_pmb(), 10);
  SpeedBeginIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenBeginIssueExpV2PmbBatch10);

BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenBeginIssueExpV2VoprfBatch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_voprf(), 1);
  SpeedBeginIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenBeginIssueExpV2VoprfBatch1);
BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenBeginIssueExpV2VoprfBatch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_voprf(), 10);
  SpeedBeginIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenBeginIssueExpV2VoprfBatch10);

// == Issue ==

BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenIssueExpV1Batch1)(benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v1(), 1);
  BeginIssue();
  SpeedIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenIssueExpV1Batch1);
BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenIssueExpV1Batch10)(benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v1(), 10);
  BeginIssue();
  SpeedIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenIssueExpV1Batch10);

BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenIssueExpV2PmbBatch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_pmb(), 1);
  BeginIssue();
  SpeedIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenIssueExpV2PmbBatch1);
BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenIssueExpV2PmbBatch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_pmb(), 10);
  BeginIssue();
  SpeedIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenIssueExpV2PmbBatch10);

BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenIssueExpV2VoprfBatch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_voprf(), 1);
  BeginIssue();
  SpeedIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenIssueExpV2VoprfBatch1);
BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenIssueExpV2VoprfBatch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_voprf(), 10);
  BeginIssue();
  SpeedIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenIssueExpV2VoprfBatch10);

// == Finish Issue ==

BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenFinishIssueExpV1Batch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v1(), 1);
  BeginIssue();
  Issue();
  SpeedFinishIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenFinishIssueExpV1Batch1);
BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenFinishIssueExpV1Batch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v1(), 10);
  BeginIssue();
  Issue();
  SpeedFinishIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenFinishIssueExpV1Batch10);

BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenFinishIssueExpV2PmbBatch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_pmb(), 1);
  BeginIssue();
  Issue();
  SpeedFinishIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenFinishIssueExpV2PmbBatch1);
BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenFinishIssueExpV2PmbBatch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_pmb(), 10);
  BeginIssue();
  Issue();
  SpeedFinishIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenFinishIssueExpV2PmbBatch10);

BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenFinishIssueExpV2VoprfBatch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_voprf(), 1);
  BeginIssue();
  Issue();
  SpeedFinishIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenFinishIssueExpV2VoprfBatch1);
BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenFinishIssueExpV2VoprfBatch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_voprf(), 10);
  BeginIssue();
  Issue();
  SpeedFinishIssue(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenFinishIssueExpV2VoprfBatch10);

// == Begin Redeem ==

BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenBeginRedeemExpV1Batch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v1(), 1);
  BeginIssue();
  Issue();
  FinishIssue();
  SpeedBeginRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenBeginRedeemExpV1Batch1);
BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenBeginRedeemExpV1Batch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v1(), 10);
  BeginIssue();
  Issue();
  FinishIssue();
  SpeedBeginRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenBeginRedeemExpV1Batch10);

BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenBeginRedeemExpV2PmbBatch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_pmb(), 1);
  BeginIssue();
  Issue();
  FinishIssue();
  SpeedBeginRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenBeginRedeemExpV2PmbBatch1);
BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenBeginRedeemExpV2PmbBatch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_pmb(), 10);
  BeginIssue();
  Issue();
  FinishIssue();
  SpeedBeginRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenBeginRedeemExpV2PmbBatch10);

BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenBeginRedeemExpV2VoprfBatch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_voprf(), 1);
  BeginIssue();
  Issue();
  FinishIssue();
  SpeedBeginRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenBeginRedeemExpV2VoprfBatch1);
BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenBeginRedeemExpV2VoprfBatch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_voprf(), 10);
  BeginIssue();
  Issue();
  FinishIssue();
  SpeedBeginRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture,
                     SpeedTrustTokenBeginRedeemExpV2VoprfBatch10);

// == Redeem ==

BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenRedeemExpV1Batch1)(benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v1(), 1);
  BeginIssue();
  Issue();
  FinishIssue();
  BeginRedeem();
  SpeedRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenRedeemExpV1Batch1);
BENCHMARK_DEFINE_F(TrustTokenFixture,
                   SpeedTrustTokenRedeemExpV1Batch10)(benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v1(), 10);
  BeginIssue();
  Issue();
  FinishIssue();
  BeginRedeem();
  SpeedRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenRedeemExpV1Batch10);

BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenRedeemExpV2PmbBatch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_pmb(), 1);
  BeginIssue();
  Issue();
  FinishIssue();
  BeginRedeem();
  SpeedRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenRedeemExpV2PmbBatch1);
BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenRedeemExpV2PmbBatch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_pmb(), 10);
  BeginIssue();
  Issue();
  FinishIssue();
  BeginRedeem();
  SpeedRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenRedeemExpV2PmbBatch10);

BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenRedeemExpV2VoprfBatch1)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_voprf(), 1);
  BeginIssue();
  Issue();
  FinishIssue();
  BeginRedeem();
  SpeedRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenRedeemExpV2VoprfBatch1);
BENCHMARK_DEFINE_F(TrustTokenFixture, SpeedTrustTokenRedeemExpV2VoprfBatch10)(
    benchmark::State &state) {
  PrepareClientAndIssuer(TRUST_TOKEN_experiment_v2_voprf(), 10);
  BeginIssue();
  Issue();
  FinishIssue();
  BeginRedeem();
  SpeedRedeem(state);
}
BENCHMARK_REGISTER_F(TrustTokenFixture, SpeedTrustTokenRedeemExpV2VoprfBatch10);


}  // namespace
