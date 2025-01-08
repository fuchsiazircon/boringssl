/* Copyright 2024 The BoringSSL Authors
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
 * OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
 * CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE. */

#include <openssl/base.h>

#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <openssl/bn.h>

#include <gtest/gtest.h>

#include "../internal.h"
#include "../test/test_util.h"
#include "./internal.h"


namespace {

std::vector<uint8_t> HexToBytes(const char *str) {
  std::vector<uint8_t> ret;
  if (!DecodeHex(&ret, str)) {
    abort();
  }
  return ret;
}

class RegistrationCache {
 public:
  struct Result {
    std::vector<uint8_t> w0, w1, record;
  };

  const Result &Get(const std::pair<std::string, std::string> &names,
                    const std::string &pw) {
    CacheKey key{names.first, names.second, pw};

    auto it = cache.find(key);
    if (it != cache.end()) {
      return it->second;
    }

    Result output;
    output.w0.resize(SPAKE2PLUS_PW_VERIFIER_SIZE);
    output.w1.resize(SPAKE2PLUS_PW_VERIFIER_SIZE);
    output.record.resize(SPAKE2PLUS_REGISTRATION_RECORD_SIZE);

    if (!SPAKE2PLUS_register(
            output.w0.data(), output.w1.data(), output.record.data(),
            reinterpret_cast<const uint8_t *>(pw.data()), pw.size(),
            reinterpret_cast<const uint8_t *>(names.first.data()),
            names.first.size(),
            reinterpret_cast<const uint8_t *>(names.second.data()),
            names.second.size())) {
      abort();
    }

    return cache.emplace(std::move(key), std::move(output)).first->second;
  }

 private:
  struct CacheKey {
    std::string id_prover, id_verifier, password;

    bool operator==(const CacheKey &other) const {
      return id_prover == other.id_prover && id_verifier == other.id_verifier &&
             password == other.password;
    }
  };

  struct KeyHash {
    std::size_t operator()(const CacheKey &k) const {
      return std::hash<std::string>()(k.id_prover) ^
             std::hash<std::string>()(k.id_verifier) ^
             std::hash<std::string>()(k.password);
    }
  };

  std::unordered_map<CacheKey, Result, KeyHash> cache;
};

RegistrationCache &GlobalRegistrationCache() {
  static RegistrationCache cache;
  return cache;
}

struct SPAKEPLUSRun {
  bool Run() {
    const RegistrationCache::Result &registration =
        GlobalRegistrationCache().Get(prover_names, pw);

    bssl::UniquePtr<SPAKE2PLUS_CTX> prover(SPAKE2PLUS_CTX_new_prover(
        reinterpret_cast<const uint8_t *>(context.data()), context.size(),
        reinterpret_cast<const uint8_t *>(prover_names.first.data()),
        prover_names.first.size(),
        reinterpret_cast<const uint8_t *>(prover_names.second.data()),
        prover_names.second.size(), registration.w0.data(),
        registration.w0.size(), registration.w1.data(),
        registration.w1.size()));

    std::vector<uint8_t> verifier_registration_record = registration.record;
    if (verifier_corrupt_record) {
      verifier_registration_record[verifier_registration_record.size() - 1] ^=
          0xFF;
    }

    bssl::UniquePtr<SPAKE2PLUS_CTX> verifier(SPAKE2PLUS_CTX_new_verifier(
        reinterpret_cast<const uint8_t *>(context.data()), context.size(),
        reinterpret_cast<const uint8_t *>(verifier_names.first.data()),
        verifier_names.first.size(),
        reinterpret_cast<const uint8_t *>(verifier_names.second.data()),
        verifier_names.second.size(), registration.w0.data(),
        registration.w0.size(), verifier_registration_record.data(),
        verifier_registration_record.size()));

    if (!prover || !verifier) {
      return false;
    }

    uint8_t prover_share[SPAKE2PLUS_SHARE_SIZE];
    if (!SPAKE2PLUS_generate_prover_share(prover.get(), prover_share)) {
      return false;
    }

    if (repeat_invocations &&
        SPAKE2PLUS_generate_prover_share(prover.get(), prover_share)) {
      return false;
    }

    if (swap_roles &&
        SPAKE2PLUS_generate_prover_share(verifier.get(), prover_share)) {
      return false;
    }

    if (prover_corrupt_msg_bit >= 0 &&
        static_cast<size_t>(prover_corrupt_msg_bit) <
            8 * sizeof(prover_share)) {
      prover_share[prover_corrupt_msg_bit / 8] ^=
          1 << (prover_corrupt_msg_bit & 7);
    }

    uint8_t verifier_share[SPAKE2PLUS_SHARE_SIZE];
    uint8_t verifier_confirm[SPAKE2PLUS_CONFIRM_SIZE];
    uint8_t verifier_secret[SPAKE2PLUS_SECRET_SIZE];
    if (!SPAKE2PLUS_process_prover_share(verifier.get(), verifier_share,
                                         verifier_confirm, verifier_secret,
                                         prover_share, sizeof(prover_share))) {
      return false;
    }

    if (repeat_invocations &&
        SPAKE2PLUS_process_prover_share(verifier.get(), verifier_share,
                                        verifier_confirm, verifier_secret,
                                        prover_share, sizeof(prover_share))) {
      return false;
    }

    if (swap_roles &&
        SPAKE2PLUS_process_prover_share(prover.get(), verifier_share,
                                        verifier_confirm, verifier_secret,
                                        prover_share, sizeof(prover_share))) {
      return false;
    }

    uint8_t prover_confirm[SPAKE2PLUS_CONFIRM_SIZE];
    uint8_t prover_secret[SPAKE2PLUS_SECRET_SIZE];
    if (!SPAKE2PLUS_compute_prover_confirmation(
            prover.get(), prover_confirm, prover_secret, verifier_share,
            sizeof(verifier_share), verifier_confirm,
            sizeof(verifier_confirm))) {
      return false;
    }

    if (repeat_invocations &&  //
        SPAKE2PLUS_compute_prover_confirmation(
            prover.get(), prover_confirm, prover_secret, verifier_share,
            sizeof(verifier_share), verifier_confirm,
            sizeof(verifier_confirm))) {
      return false;
    }

    if (swap_roles &&  //
        SPAKE2PLUS_compute_prover_confirmation(
            verifier.get(), prover_confirm, prover_secret, verifier_share,
            sizeof(verifier_share), verifier_confirm,
            sizeof(verifier_confirm))) {
      return false;
    }

    if (prover_corrupt_confirm_bit >= 0 &&
        static_cast<size_t>(prover_corrupt_confirm_bit) <
            8 * sizeof(prover_confirm)) {
      prover_confirm[prover_corrupt_confirm_bit / 8] ^=
          1 << (prover_corrupt_confirm_bit & 7);
    }

    if (!SPAKE2PLUS_verify_prover_confirmation(verifier.get(), prover_confirm,
                                               sizeof(prover_confirm))) {
      return false;
    }

    if (swap_roles &&
        SPAKE2PLUS_verify_prover_confirmation(prover.get(), prover_confirm,
                                              sizeof(prover_confirm))) {
      return false;
    }

    static_assert(sizeof(prover_secret) == sizeof(verifier_secret));
    key_matches_ = OPENSSL_memcmp(prover_secret, verifier_secret,
                                  sizeof(prover_secret)) == 0;

    return true;
  }

  bool key_matches() const { return key_matches_; }

  std::string context =
      "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors";
  std::string pw = "password";
  std::pair<std::string, std::string> prover_names = {"client", "server"};
  std::pair<std::string, std::string> verifier_names = {"client", "server"};
  bool verifier_corrupt_record = false;
  bool repeat_invocations = false;
  bool swap_roles = false;
  int prover_corrupt_msg_bit = -1;
  int prover_corrupt_confirm_bit = -1;

 private:
  bool key_matches_ = false;
};

TEST(SPAKEPLUSTest, TestVectors) {
  // https://datatracker.ietf.org/doc/html/rfc9383#appendix-C
  // SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors
  const char *w0_str =
      "bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3";
  const char *w1_str =
      "7e945f34d78785b8a3ef44d0df5a1a97d6b3b460409a345ca7830387a74b1dba";
  const char *L_str =
      "04eb7c9db3d9a9eb1f8adab81b5794c1f13ae3e225efbe91ea487425854c7fc00f00bfed"
      "cbd09b2400142d40a14f2064ef31dfaa903b91d1faea7093d835966efd";
  const char *x_str =
      "d1232c8e8693d02368976c174e2088851b8365d0d79a9eee709c6a05a2fad539";
  const char *share_p_str =
      "04ef3bd051bf78a2234ec0df197f7828060fe9856503579bb1733009042c15c0c1de1277"
      "27f418b5966afadfdd95a6e4591d171056b333dab97a79c7193e341727";
  const char *y_str =
      "717a72348a182085109c8d3917d6c43d59b224dc6a7fc4f0483232fa6516d8b3";
  const char *share_v_str =
      "04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcadea75810fb5cc1ca"
      "7494db39e82ff2f50665255d76173e09986ab46742c798a9a68437b048";
  const char *confirm_p_str =
      "926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527";
  const char *confirm_v_str =
      "9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68";
  const char *secret_str =
      "0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7";
  std::string context =
      "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors";
  std::pair<std::string, std::string> prover_names = {"client", "server"};
  std::pair<std::string, std::string> verifier_names = {"client", "server"};

  uint8_t pw_verifier_w0[SPAKE2PLUS_PW_VERIFIER_SIZE];
  size_t pw_verifier_w0_len = sizeof(pw_verifier_w0);
  uint8_t pw_verifier_w1[SPAKE2PLUS_PW_VERIFIER_SIZE];
  size_t pw_verifier_w1_len = sizeof(pw_verifier_w1);

  BIGNUM *w0 = NULL;
  ASSERT_TRUE(BN_hex2bn(&w0, w0_str));
  ASSERT_TRUE(BN_bn2bin_padded(pw_verifier_w0, pw_verifier_w0_len, w0));
  BN_free(w0);

  BIGNUM *w1 = NULL;
  ASSERT_TRUE(BN_hex2bn(&w1, w1_str));
  ASSERT_TRUE(BN_bn2bin_padded(pw_verifier_w1, pw_verifier_w1_len, w1));
  BN_free(w1);

  std::vector<uint8_t> L = HexToBytes(L_str);
  uint8_t *registration_record = L.data();
  size_t registration_record_len = L.size();

  BIGNUM *x = NULL;
  ASSERT_TRUE(BN_hex2bn(&x, x_str));
  BIGNUM *y = NULL;
  ASSERT_TRUE(BN_hex2bn(&y, y_str));

  bssl::UniquePtr<SPAKE2PLUS_CTX> prover(SPAKE2PLUS_CTX_new_context(
      spake2plus_role_prover, reinterpret_cast<const uint8_t *>(context.data()),
      context.size(),
      reinterpret_cast<const uint8_t *>(prover_names.first.data()),
      prover_names.first.size(),
      reinterpret_cast<const uint8_t *>(prover_names.second.data()),
      prover_names.second.size(), pw_verifier_w0, pw_verifier_w0_len,
      pw_verifier_w1, pw_verifier_w1_len, NULL, 0, x, NULL));

  bssl::UniquePtr<SPAKE2PLUS_CTX> verifier(SPAKE2PLUS_CTX_new_context(
      spake2plus_role_verifier,
      reinterpret_cast<const uint8_t *>(context.data()), context.size(),
      reinterpret_cast<const uint8_t *>(verifier_names.first.data()),
      verifier_names.first.size(),
      reinterpret_cast<const uint8_t *>(verifier_names.second.data()),
      verifier_names.second.size(), pw_verifier_w0, pw_verifier_w0_len, NULL, 0,
      registration_record, registration_record_len, NULL, y));

  BN_free(x);
  BN_free(y);
  ASSERT_TRUE(prover && verifier);

  uint8_t prover_share[SPAKE2PLUS_SHARE_SIZE];
  ASSERT_TRUE(SPAKE2PLUS_generate_prover_share(prover.get(), prover_share));

  std::vector<uint8_t> share_p = HexToBytes(share_p_str);
  ASSERT_TRUE(
      OPENSSL_memcmp(share_p.data(), prover_share, sizeof(prover_share)) == 0);

  uint8_t verifier_share[SPAKE2PLUS_SHARE_SIZE];
  uint8_t verifier_confirm[SPAKE2PLUS_CONFIRM_SIZE];
  uint8_t verifier_secret[SPAKE2PLUS_SECRET_SIZE];
  ASSERT_TRUE(SPAKE2PLUS_process_prover_share(
      verifier.get(), verifier_share, verifier_confirm, verifier_secret,
      prover_share, sizeof(prover_share)));

  std::vector<uint8_t> share_v = HexToBytes(share_v_str);
  ASSERT_TRUE(OPENSSL_memcmp(share_v.data(), verifier_share,
                             sizeof(verifier_share)) == 0);
  std::vector<uint8_t> confirm_v = HexToBytes(confirm_v_str);
  ASSERT_TRUE(OPENSSL_memcmp(confirm_v.data(), verifier_confirm,
                             sizeof(verifier_confirm)) == 0);

  uint8_t prover_confirm[SPAKE2PLUS_CONFIRM_SIZE];
  uint8_t prover_secret[SPAKE2PLUS_SECRET_SIZE];
  ASSERT_TRUE(SPAKE2PLUS_compute_prover_confirmation(
      prover.get(), prover_confirm, prover_secret, verifier_share,
      sizeof(verifier_share), verifier_confirm, sizeof(verifier_confirm)));

  std::vector<uint8_t> confirm_p = HexToBytes(confirm_p_str);
  ASSERT_TRUE(OPENSSL_memcmp(confirm_p.data(), prover_confirm,
                             sizeof(prover_confirm)) == 0);

  ASSERT_TRUE(SPAKE2PLUS_verify_prover_confirmation(
      verifier.get(), prover_confirm, sizeof(prover_confirm)));

  std::vector<uint8_t> expected_secret = HexToBytes(secret_str);
  static_assert(sizeof(verifier_secret) == sizeof(prover_secret));
  ASSERT_TRUE(OPENSSL_memcmp(prover_secret, verifier_secret,
                             sizeof(prover_secret)) == 0);
  ASSERT_TRUE(OPENSSL_memcmp(expected_secret.data(), verifier_secret,
                             sizeof(verifier_secret)) == 0);
}

TEST(SPAKEPLUSTest, SPAKEPLUS) {
  for (unsigned i = 0; i < 20; i++) {
    SPAKEPLUSRun spake2;
    ASSERT_TRUE(spake2.Run());
    EXPECT_TRUE(spake2.key_matches());
  }
}

TEST(SPAKEPLUSTest, WrongPassword) {
  SPAKEPLUSRun spake2;
  spake2.verifier_corrupt_record = true;
  ASSERT_FALSE(spake2.Run());
}

TEST(SPAKEPLUSTest, WrongNames) {
  SPAKEPLUSRun spake2;
  spake2.prover_names.second = "alice";
  spake2.verifier_names.second = "bob";
  ASSERT_FALSE(spake2.Run());
}

TEST(SPAKEPLUSTest, CorruptMessages) {
  for (int i = 0; i < 8 * SPAKE2PLUS_SHARE_SIZE; i++) {
    SPAKEPLUSRun spake2;
    spake2.prover_corrupt_msg_bit = i;
    EXPECT_FALSE(spake2.Run())
        << "Passed after corrupting Prover's key share message, bit " << i;
  }
  for (int i = 0; i < 8 * SPAKE2PLUS_CONFIRM_SIZE; i++) {
    SPAKEPLUSRun spake2;
    spake2.prover_corrupt_confirm_bit = i;
    EXPECT_FALSE(spake2.Run())
        << "Passed after corrupting Verifier's confirmation message, bit " << i;
  }
}

TEST(SPAKEPLUSTest, StateMachine) {
  SPAKEPLUSRun spake2;
  spake2.repeat_invocations = true;
  spake2.swap_roles = true;
  ASSERT_TRUE(spake2.Run());
}

}  // namespace
