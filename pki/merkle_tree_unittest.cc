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

namespace {

class SubtreeLess {
 public:
  bool operator()(const Subtree &lhs, const Subtree &rhs) const {
    if (lhs.start < rhs.start) {
      return true;
    }
    return lhs.end < rhs.end;
  }
};

}  // namespace

class MerkleTree {
 public:
  explicit MerkleTree(bssl::Span<const uint8_t> label)
      : label_(label.begin(), label.end()) {}
  MerkleTree(const MerkleTree &) = delete;
  MerkleTree(MerkleTree &&) = default;
  MerkleTree &operator=(const MerkleTree &) = delete;
  MerkleTree &operator=(MerkleTree &&) = default;

  std::vector<uint8_t> LeafData(uint64_t index) {
    std::vector<uint8_t> out(label_.size() + sizeof(index));
    memcpy(out.data(), label_.data(), label_.size());
    memcpy(out.data() + label_.size(), &index, sizeof(index));
    return out;
  }

  // TreeHash computes the Merkle Tree Hash (MTH; RFC 9162, section 2.1.1) of a
  // tree containing `end - start` elements from D_n, starting at d[start]. If
  // start > end or there is an internal error, this function returns nullopt.
  //
  // Note that the MTH function defined in RFC 9162 takes an ordered list of
  // inputs D_n. This function takes start and end indicies to identify the
  // inputs.
  std::optional<TreeHash> TreeHash(const Subtree &subtree) {
    if (!subtree.IsValid()) {
      return std::nullopt;
    }
    ScopedEVP_MD_CTX ctx;
    if (!EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr)) {
      return std::nullopt;
    }
    bssl::TreeHash out;
    uint64_t n = subtree.Size();
    if (n == 0) {
      // the hash of an empty list is the hash of an empty string
      EVP_DigestFinal_ex(ctx.get(), out.data(), nullptr);
      return out;
    }
    if (n == 1) {
      // one element in the list: return a leaf hash
      static uint8_t header = 0x00;
      auto leaf = LeafData(subtree.start);
      if (!EVP_DigestUpdate(ctx.get(), &header, 1) ||
          !EVP_DigestUpdate(ctx.get(), leaf.data(), leaf.size()) ||
          !EVP_DigestFinal_ex(ctx.get(), out.data(), nullptr)) {
        return std::nullopt;
      }
      return out;
    }
    // Only use the cache for subtrees with a size that is a power of 2.
    uint64_t s = subtree.end - subtree.start;
    bool use_cache = (s & (s - 1)) == 0;
    if (use_cache) {
      auto hash_iter = hash_cache_.find(subtree);
      if (hash_iter != hash_cache_.end()) {
        return hash_iter->second;
      }
    }
    // n elements in the list: MTH() is defined recursively.
    auto left = TreeHash(subtree.Left());
    auto right = TreeHash(subtree.Right());
    if (!left.has_value() || !right.has_value() ||
        !HashNode(*left, *right, out.data())) {
      return std::nullopt;
    }
    if (use_cache) {
      hash_cache_.insert({subtree, out});
    }
    return out;
  }

  // Computes an inclusion proof to the element at index in subtree from start
  // to end.
  std::optional<std::vector<bssl::TreeHash>> InclusionProof(
      uint64_t index, const Subtree &subtree) {
    return SubtreeSubproof({index, index + 1}, subtree, true);
  }

  // Computes a consistency proof that |subtree| is contained in |tree|.
  std::optional<std::vector<bssl::TreeHash>> ConsistencyProof(
      const Subtree &subtree, const Subtree &tree) {
    return SubtreeSubproof(subtree, tree, true);
  }

 private:
  // Computes a SUBTREE_SUBPROOF from subtree to tree, where subtree is
  // contained within tree.
  std::optional<std::vector<bssl::TreeHash>> SubtreeSubproof(
      Subtree subtree, const Subtree &tree, bool known_hash) {
    if (!subtree.IsValid() || !tree.IsValid() || !tree.Contains(subtree)) {
      // Invalid inputs
      return std::nullopt;
    }
    uint64_t n = tree.Size();
    if (n == 0) {
      // There must be a tree with contents for there to be a proof that
      // something is in said tree.
      return std::nullopt;
    }
    if (subtree == tree) {
      if (known_hash) {
        return {{}};
      }
      auto mth = TreeHash(tree);
      if (!mth.has_value()) {
        return std::nullopt;
      }
      return {{*mth}};
    }

    uint64_t k = tree.Split();
    Subtree subproof_tree, mth_tree;
    if (subtree.end <= k) {
      subproof_tree = tree.Left();
      mth_tree = tree.Right();
    } else if (subtree.start >= k) {
      mth_tree = tree.Left();
      subproof_tree = tree.Right();
    } else {
      subtree.start = k;
      mth_tree = tree.Left();
      subproof_tree = tree.Right();
      known_hash = false;
    }
    auto subproof = SubtreeSubproof(subtree, subproof_tree, known_hash);
    auto mth = TreeHash(mth_tree);
    if (!subproof.has_value() || !mth.has_value()) {
      return std::nullopt;
    }
    subproof->push_back(*mth);
    return subproof;
  }

  std::vector<uint8_t> label_;
  std::map<Subtree, bssl::TreeHash, SubtreeLess> hash_cache_;
};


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
  auto tree = MerkleTree(StringAsBytes("label"));

  // The hash of an empty list is the hash of an empty string:
  {
    auto empty_mth = tree.TreeHash({0, 0});
    TreeHash expected_mth;
    ASSERT_TRUE(EVP_Digest(nullptr, 0, expected_mth.data(), nullptr,
                           EVP_sha256(), nullptr));
    EXPECT_EQ(empty_mth, expected_mth);
  }

  // The hash of a list with one entry is the hash of that entry prepended
  // with 0x00.
  {
    auto entry = tree.LeafData(0);

    ScopedEVP_MD_CTX ctx;
    static uint8_t header = 0x00;
    TreeHash expected_mth;
    if (!EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) ||
        !EVP_DigestUpdate(ctx.get(), &header, 1) ||
        !EVP_DigestUpdate(ctx.get(), entry.data(), entry.size()) ||
        !EVP_DigestFinal_ex(ctx.get(), expected_mth.data(), nullptr)) {
      ASSERT_TRUE(false) << "Failed to compute hash";
    }
    auto leaf_mth = tree.TreeHash({0, 1});
    EXPECT_EQ(leaf_mth, expected_mth);
  }

  // A one-entry MTH should work for any tree index.
  {
    uint64_t index = 5;
    auto entry = tree.LeafData(index);

    ScopedEVP_MD_CTX ctx;
    static uint8_t header = 0x00;
    TreeHash expected_mth;
    if (!EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) ||
        !EVP_DigestUpdate(ctx.get(), &header, 1) ||
        !EVP_DigestUpdate(ctx.get(), entry.data(), entry.size()) ||
        !EVP_DigestFinal_ex(ctx.get(), expected_mth.data(), nullptr)) {
      ASSERT_TRUE(false) << "Failed to compute hash";
    }
    auto leaf_mth = tree.TreeHash({index, index + 1});
    EXPECT_EQ(leaf_mth, expected_mth);
  }
}

TEST(MerkleTreeTest, VerifySubtreeProof) {
  auto tree = MerkleTree(StringAsBytes("label"));

  uint64_t index = 0;
  auto node_hash = tree.TreeHash({index, index + 1});
  Subtree subtree{0, 16};
  auto proof = tree.InclusionProof(index, subtree);
  ASSERT_TRUE(proof.has_value());
  std::vector<Span<const uint8_t>> proof_spans(proof->begin(), proof->end());
  auto root_hash = VerifyMerkleSubtreeProof(subtree.end, {index, index + 1},
                                            MakeConstSpan(proof_spans),
                                            MakeSpan(*node_hash));
  ASSERT_TRUE(root_hash.has_value());
  EXPECT_EQ(root_hash, tree.TreeHash(subtree));
}

// Test that the computed consistency proofs match the examples given in RFC
// 9162 section 2.1.5.
TEST(MerkleTreeTest, SubtreeProofRFC9162) {
  auto tree = MerkleTree(StringAsBytes("label"));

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
  // auto hash0 = tree.TreeHash(hash0Subtree);
  Subtree hash1Subtree = {0, 4};
  auto hash1 = tree.TreeHash(hash1Subtree);
  ASSERT_EQ(hash1, k);
  Subtree hash2Subtree = {0, 6};
  // auto hash2 = tree.TreeHash(hash2Subtree);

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
  auto tree = MerkleTree(StringAsBytes("label"));

  uint64_t n = 4, start = 0, end = 3;
  Subtree full_tree{0, n};
  auto tree_hash = tree.TreeHash(full_tree);
  Subtree subtree{start, end};
  ASSERT_TRUE(subtree.IsValid());
  auto subtree_hash = tree.TreeHash(subtree);

  auto proof = tree.ConsistencyProof(subtree, full_tree);
  ASSERT_TRUE(proof.has_value());
  std::vector<Span<const uint8_t>> proof_spans(proof->begin(), proof->end());
  auto computed_hash = VerifyMerkleSubtreeProof(
      n, subtree, MakeConstSpan(proof_spans), MakeSpan(*subtree_hash));
  EXPECT_EQ(computed_hash, tree_hash);
}

TEST(MerkleTreeTest, ValidProofs) {
  auto tree = MerkleTree(StringAsBytes("label"));

  // As of the time of writing this test, a run was performed with limit=257 and
  // the test passed (but it took 14 seconds to run). This value is set to 65 to
  // balance how much of the space to explore with test execution time.
  uint64_t limit = 65;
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
        std::vector<Span<const uint8_t>> proof_spans(proof->begin(),
                                                     proof->end());
        auto computed_hash = VerifyMerkleSubtreeProof(
            n, subtree, MakeConstSpan(proof_spans), MakeSpan(*subtree_hash));
        EXPECT_EQ(computed_hash, tree_hash);
      }
    }
  }
}

BSSL_NAMESPACE_END
