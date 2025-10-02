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

#include "merkle_tree.h"

#include <gtest/gtest.h>
#include <openssl/base.h>
#include <openssl/digest.h>
#include <openssl/sha2.h>
#include <limits>
#include "gmock/gmock.h"
#include "gtest/gtest.h"

BSSL_NAMESPACE_BEGIN

TEST(MerkleTreeTest, SubtreeIsValid) {
  struct {
    const char *name;
    Subtree subtree;
    bool is_valid;
  } tests[] = {{
                   "empty subtree",
                   {0, 0},
                   true,
               },
               {
                   "end before start",
                   {1, 0},
                   false,
               },
               {
                   "maximum expressible size",
                   {0, std::numeric_limits<uint64_t>::max()},
                   true,
               },
               {
                   "non-zero start",
                   {4, 8},
                   true,
               },
               {
                   "non-zero start too big",
                   {4, 9},
                   false,
               },
               {
                   "non-zero start ragged right edge",
                   {4, 6},
                   true,
               }};

  for (const auto &test : tests) {
    SCOPED_TRACE(test.name);
    EXPECT_EQ(test.subtree.IsValid(), test.is_valid);
  }
}

TEST(MerkleTreeTest, ComputeMTH) {
  TestData data(EVP_sha256(), StringAsBytes("label"));
  auto tree = MerkleTree(EVP_sha256(), &data);

  // The hash of an empty list is the hash of an empty string:
  {
    auto empty_mth = tree.TreeHash({0, 0});
    std::vector<uint8_t> expected_mth(SHA256_DIGEST_LENGTH);
    ASSERT_TRUE(EVP_Digest(nullptr, 0, expected_mth.data(), nullptr,
                           EVP_sha256(), nullptr));
    EXPECT_EQ(empty_mth, expected_mth);
  }

  // The hash of a list with one entry is the hash of that entry prepended
  // with 0x00.
  {
    auto entry = data.At(0);

    ScopedEVP_MD_CTX ctx;
    static uint8_t header = 0x00;
    std::vector<uint8_t> expected_mth(SHA256_DIGEST_LENGTH);
    if (!EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) ||
        !EVP_DigestUpdate(ctx.get(), &header, 1) ||
        !EVP_DigestUpdate(ctx.get(), entry->data(), entry->size()) ||
        !EVP_DigestFinal_ex(ctx.get(), expected_mth.data(), nullptr)) {
      ASSERT_TRUE(false) << "Failed to compute hash";
    }
    auto leaf_mth = tree.TreeHash({0, 1});
    EXPECT_EQ(leaf_mth, expected_mth);
  }

  // A one-entry MTH should work for any tree index.
  {
    uint64_t index = 5;
    auto entry = data.At(index);

    ScopedEVP_MD_CTX ctx;
    static uint8_t header = 0x00;
    std::vector<uint8_t> expected_mth(SHA256_DIGEST_LENGTH);
    if (!EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) ||
        !EVP_DigestUpdate(ctx.get(), &header, 1) ||
        !EVP_DigestUpdate(ctx.get(), entry->data(), entry->size()) ||
        !EVP_DigestFinal_ex(ctx.get(), expected_mth.data(), nullptr)) {
      ASSERT_TRUE(false) << "Failed to compute hash";
    }
    auto leaf_mth = tree.TreeHash({index, index + 1});
    EXPECT_EQ(leaf_mth, expected_mth);
  }
}

TEST(MerkleTreeTest, VerifySubtreeProof) {
  TestData data(EVP_sha256(), StringAsBytes("label"));
  auto tree = MerkleTree(EVP_sha256(), &data);

  uint64_t index = 0;
  auto node = data.At(index);
  ASSERT_TRUE(node.has_value());
  Subtree subtree{0, 16};
  auto proof = tree.InclusionProof(index, subtree);
  ASSERT_TRUE(proof.has_value());
  EXPECT_TRUE(VerifyMerkleSubtreeProof(EVP_sha256(), {index, index + 1},
                                       subtree, *proof, MakeSpan(*node)));
}

// Test that the computed consistency proofs match the examples given in RFC
// 9162 section 2.1.5.
TEST(MerkleTreeTest, SubtreeProofRFC9162) {
  TestData data(EVP_sha256(), StringAsBytes("label"));
  auto tree = MerkleTree(EVP_sha256(), &data);

  // The example from section 2.1.5 has a final tree with 7 leaves.
  Subtree finalTree{0, 7};

  // The examples refer to letters representing the MTH of various subtrees
  // within that tree.
  // a isn't used in any of the examples.
  auto b = tree.TreeHash({1, 2});
  auto c = tree.TreeHash({2, 3});
  auto d = tree.TreeHash({3, 4});
  // e isn't used in any of the examples.
  auto f = tree.TreeHash({5, 6});
  auto g = tree.TreeHash({0, 2});
  auto h = tree.TreeHash({2, 4});
  auto i = tree.TreeHash({4, 6});
  auto j = tree.TreeHash({6, 7});
  auto k = tree.TreeHash({0, 4});
  auto l = tree.TreeHash({4, 7});

  // Inclusion proofs:

  // Section 2.1.5: "The inclusion proof for `d0` is `[b, h, l]`."
  auto d0Proof = tree.InclusionProof(0, finalTree);
  EXPECT_THAT(*d0Proof, testing::ElementsAre(*b, *h, *l));

  // Section 2.1.5: "The inclusion proof for `d3` is `[c, g, l]`."
  auto d3Proof = tree.InclusionProof(3, finalTree);
  EXPECT_THAT(*d3Proof, testing::ElementsAre(*c, *g, *l));

  // Section 2.1.5: "The inclusion proof for `d4` is `[f, j, k]`."
  auto d4Proof = tree.InclusionProof(4, finalTree);
  EXPECT_THAT(*d4Proof, testing::ElementsAre(*f, *j, *k));

  // Section 2.1.5: "The inclusion proof for `d6` is `[i, k]`."
  auto d6Proof = tree.InclusionProof(6, finalTree);
  EXPECT_THAT(*d6Proof, testing::ElementsAre(*i, *k));

  // Consistency proofs:

  // The consistency proofs refer to the lettered MTHs above, as well as some
  // MTHs representing the tree as it was incrementally built.
  Subtree hash0Subtree = {0, 3};
  auto hash0 = tree.TreeHash(hash0Subtree);
  Subtree hash1Subtree = {0, 4};
  auto hash1 = tree.TreeHash(hash1Subtree);
  ASSERT_EQ(hash1, k);
  Subtree hash2Subtree = {0, 6};
  auto hash2 = tree.TreeHash(hash2Subtree);

  // "The consistency proof between hash0 and hash is [c, d, g, l]."
  auto hash0Proof = tree.ConsistencyProof(hash0Subtree, finalTree);
  EXPECT_THAT(*hash0Proof, testing::ElementsAre(*c, *d, *g, *l));

  // "The consistency proof beween hash1 and hash is [l]."
  auto hash1Proof = tree.ConsistencyProof(hash1Subtree, finalTree);
  EXPECT_THAT(*hash1Proof, testing::ElementsAre(*l));

  // "The consistency proof between hash2 and hash is [i, j, k]."
  auto hash2Proof = tree.ConsistencyProof(hash2Subtree, finalTree);
  EXPECT_THAT(*hash2Proof, testing::ElementsAre(*i, *j, *k));
}

TEST(MerkleTreeTest, ValidProofsTest) {
  TestData data(EVP_sha256(), StringAsBytes("label"));
  auto tree = MerkleTree(EVP_sha256(), &data);

  uint64_t n = 4, start = 0, end = 3;
  Subtree full_tree{0, n};
  auto tree_hash = tree.TreeHash(full_tree);
  Subtree subtree{start, end};
  ASSERT_TRUE(subtree.IsValid());
  auto subtree_hash = tree.TreeHash(subtree);

  auto proof = tree.ConsistencyProof(subtree, full_tree);
  ASSERT_TRUE(proof.has_value());
  auto computed_hash = VerifyMerkleSubtreeProof(
      EVP_sha256(), subtree, full_tree, *proof, MakeSpan(*subtree_hash));
  EXPECT_EQ(computed_hash, tree_hash);
}

TEST(MerkleTreeTest, ValidProofs) {
  TestData data(EVP_sha256(), StringAsBytes("label"));
  auto tree = MerkleTree(EVP_sha256(), &data);

  // As of the time of writing this test, a run was performed with limit=257 and
  // the test passed (but it took a minute to run). This value is set to 33 to
  // balance how much of the space to explore with test execution time.
  uint64_t limit = 33;
  for (uint64_t n = 0; n < limit; n++) {
    Subtree full_tree{0, n};
    auto tree_hash = tree.TreeHash(full_tree);
    for (uint64_t end = 0; end <= n; end++) {
      for (uint64_t start = 0; start < end; start++) {
        SCOPED_TRACE(testing::Message() << "Tree n=" << n << ", start: "
                                        << start << ", end: " << end);
        Subtree subtree{start, end};
        if (!subtree.IsValid()) {
          continue;
        }
        auto subtree_hash = tree.TreeHash(subtree);

        auto proof = tree.ConsistencyProof(subtree, full_tree);
        ASSERT_TRUE(proof.has_value());
        auto computed_hash = VerifyMerkleSubtreeProof(
            EVP_sha256(), subtree, full_tree, *proof, MakeSpan(*subtree_hash));
        EXPECT_EQ(computed_hash, tree_hash);
      }
    }
  }
}

BSSL_NAMESPACE_END
