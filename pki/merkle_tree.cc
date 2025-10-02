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

#include <optional>

#include <openssl/base.h>
#include <openssl/digest.h>
#include <openssl/mem.h>
#include <openssl/span.h>

BSSL_NAMESPACE_BEGIN

MerkleTree::MerkleTree(const EVP_MD *hash, Data *data)
    : hash_(hash), data_(data) {}

std::optional<std::vector<uint8_t>> MerkleTree::TreeHash(
    const Subtree &subtree) {
  if (!subtree.IsValid()) {
    return std::nullopt;
  }
  ScopedEVP_MD_CTX ctx;
  if (!EVP_DigestInit_ex(ctx.get(), hash_, nullptr)) {
    return std::nullopt;
  }
  std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
  unsigned int md_len = 0;
  uint64_t n = subtree.Size();
  if (n == 0) {
    // the hash of an empty list is the hash of an empty string
    EVP_DigestFinal_ex(ctx.get(), out.data(), &md_len);
    out.resize(md_len);
    return out;
  }
  if (n == 1) {
    // one element in the list: return a leaf hash
    static uint8_t header = 0x00;
    auto leaf = data_->At(subtree.start);
    if (!leaf.has_value()) {
      return std::nullopt;
    }
    if (!EVP_DigestUpdate(ctx.get(), &header, 1) ||
        !EVP_DigestUpdate(ctx.get(), leaf->data(), leaf->size()) ||
        !EVP_DigestFinal_ex(ctx.get(), out.data(), &md_len)) {
      return std::nullopt;
    }
    out.resize(md_len);
    return out;
  }
  // n elements in the list: MTH() is defined recursively.
  auto left = TreeHash(subtree.Left());
  auto right = TreeHash(subtree.Right());
  if (!left.has_value() || !right.has_value()) {
    return std::nullopt;
  }
  static uint8_t header = 0x01;
  if (!EVP_DigestUpdate(ctx.get(), &header, 1) ||
      !EVP_DigestUpdate(ctx.get(), left->data(), left->size()) ||
      !EVP_DigestUpdate(ctx.get(), right->data(), right->size()) ||
      !EVP_DigestFinal_ex(ctx.get(), out.data(), &md_len)) {
    return std::nullopt;
  }
  out.resize(md_len);
  return out;
}

std::optional<std::vector<std::vector<uint8_t>>> MerkleTree::InclusionProof(
    uint64_t index, const Subtree &subtree) {
  return SubtreeSubproof({index, index + 1}, subtree, true);
}

std::optional<std::vector<std::vector<uint8_t>>> MerkleTree::ConsistencyProof(
    const Subtree &subtree, const Subtree &tree) {
  return SubtreeSubproof(subtree, tree, true);
}

std::optional<std::vector<std::vector<uint8_t>>> MerkleTree::SubtreeSubproof(
    Subtree subtree, const Subtree &tree, bool known_hash) {
  if (!subtree.IsValid() || !tree.IsValid() || !tree.Contains(subtree)) {
    // Invalid inputs
    return std::nullopt;
  }
  uint64_t n = tree.Size();
  if (n == 0) {
    // There must be a tree with contents for there to be a proof that something
    // is in said tree.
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

TestData::TestData(const EVP_MD *hash, bssl::Span<const uint8_t> label)
    : hash_(hash), label_(label.begin(), label.end()) {}

std::optional<std::vector<uint8_t>> TestData::At(uint64_t index) {
  ScopedEVP_MD_CTX ctx;
  static uint8_t header = 0x02;
  std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
  unsigned int md_len;
  if (!EVP_DigestInit_ex(ctx.get(), hash_, nullptr) ||
      !EVP_DigestUpdate(ctx.get(), &header, 1) ||
      !EVP_DigestUpdate(ctx.get(), &index, sizeof(index)) ||
      !EVP_DigestUpdate(ctx.get(), label_.data(), label_.size()) ||
      !EVP_DigestFinal_ex(ctx.get(), out.data(), &md_len)) {
    return {};
  }
  out.resize(md_len);
  return out;
}

std::optional<std::vector<uint8_t>> VerifyMerkleSubtreeProof(
    const EVP_MD *hash, const Subtree &subtree, const Subtree &tree,
    std::vector<std::vector<uint8_t>> proof, Span<uint8_t> node_hash) {
  // This implementation directly follows what's written in
  // draft-davidben-tls-merkle-tree-certs-07 section 4.3.2. I still don't
  // fully understand how that procedure works. The draft offers no explanation
  // of how the procedure works and it appears to have some redundant checks, so
  // this code is merely a transcription of that procedure from text into C++.

  // 1. If `end` is `n`, run the following:
  if (subtree.end == tree.Size()) {
    // 1. Set `fn` to `start` and `sn` to `end - 1`.
    uint64_t fn = subtree.start;
    uint64_t sn = subtree.end - 1;
    // 2. Set `r` to `node_hash`.
    std::vector<uint8_t> r(node_hash.begin(), node_hash.end());
    // 3. Right-shift `fn` and `sn` equally until `LSB(fn)` is set or `sn` is
    //    zero.
    while (sn != 0 && (fn & 1) == 0) {
      fn >>= 1;
      sn >>= 1;
    }
    // 4. For each value `p` in the `proof` array:
    for (const std::vector<uint8_t> &p : proof) {
      // 1. If `sn` is 0, then stop iteration and fail the proof verification.
      if (sn == 0) {
        return std::nullopt;
      }
      // 2. Set `r` to `HASH(0x01 || p || r).
      static uint8_t header = 0x01;
      ScopedEVP_MD_CTX ctx;
      if (!EVP_DigestInit_ex(ctx.get(), hash, nullptr) ||
          !EVP_DigestUpdate(ctx.get(), &header, 1) ||
          !EVP_DigestUpdate(ctx.get(), p.data(), p.size()) ||
          !EVP_DigestUpdate(ctx.get(), r.data(), r.size()) ||
          !EVP_DigestFinal_ex(ctx.get(), r.data(), nullptr)) {
        return std::nullopt;
      }
      // 3. If `LSB(sn)` is not set, the right-shift `sn` until either `LSB(sn)`
      //    is set or `sn` is zero.
      while ((sn & 1) == 0 && sn != 0) {
        sn >>= 1;
      }
      // 4. Right-shift `sn` once more.
      sn >>= 1;
    }
    // 5. Check `sn` is 0 and `r` is `root_hash`. If either is not equal, fail
    //    the proof verification. If all are equal, accept the proof.
    if (sn != 0) {
      return std::nullopt;
    }
    // Aside: this function defers the comparison of `r` to `root_hash` to the
    // caller, so it returns `r` here instead of performing the comparison.
    return r;
  }

  // 2. Otherwise, run the following:

  // 1. If `proof` is an empty array, stop and fail verification.
  if (proof.empty()) {
    return std::nullopt;
  }
  // 2. If `end - start` is an exact power of two, prepend `node_hash` to the
  //    `proof` array.
  uint64_t subtree_size = subtree.Size();
  if (subtree_size == (subtree_size & (~subtree_size + 1))) {
    proof.insert(proof.begin(),
                 std::vector(node_hash.begin(), node_hash.end()));
  }
  // 3. Set `fn` to `start`, `sn` to `end - 1`, and `tn` to `n - 1`.
  uint64_t fn = subtree.start;
  uint64_t sn = subtree.end - 1;
  uint64_t tn = tree.Size() - 1;
  // 4. Right-shift `fn`, `sn`, and `tn` equally until `LSB(sn)` is not set or
  //    `fn = sn`.
  while (fn != sn && (sn & 1) == 1) {
    fn >>= 1;
    sn >>= 1;
    tn >>= 1;
  }
  // 5. Set both `fr` and `sr` to the first value in the `proof` array.
  std::vector<uint8_t> fr(proof[0]);
  std::vector<uint8_t> sr(proof[0]);
  // 6. For each subsequent value `c` in the `proof` array:
  for (size_t i = 1; i < proof.size(); i++) {
    const std::vector<uint8_t> &c = proof[i];
    // 1. If `tn` is 0, then stop the iteration and fail the proof verification.
    if (tn == 0) {
      return std::nullopt;
    }
    // 2. If `LSB(sn)` is set, or if `sn` is equal to `tn`, then:
    if ((sn & 1) == 1 || sn == tn) {
      // 1. If `fn < sn`, set `fr` to `HASH(0x01 || c || fr).
      if (fn < sn) {
        static uint8_t header = 0x01;
        ScopedEVP_MD_CTX ctx;
        if (!EVP_DigestInit_ex(ctx.get(), hash, nullptr) ||
            !EVP_DigestUpdate(ctx.get(), &header, 1) ||
            !EVP_DigestUpdate(ctx.get(), c.data(), c.size()) ||
            !EVP_DigestUpdate(ctx.get(), fr.data(), fr.size()) ||
            !EVP_DigestFinal_ex(ctx.get(), fr.data(), nullptr)) {
          return std::nullopt;
        }
      }
      // 2. Set `sr` to `HASH(0x01 || c || sr)`.
      static uint8_t header = 0x01;
      ScopedEVP_MD_CTX ctx;
      if (!EVP_DigestInit_ex(ctx.get(), hash, nullptr) ||
          !EVP_DigestUpdate(ctx.get(), &header, 1) ||
          !EVP_DigestUpdate(ctx.get(), c.data(), c.size()) ||
          !EVP_DigestUpdate(ctx.get(), sr.data(), sr.size()) ||
          !EVP_DigestFinal_ex(ctx.get(), sr.data(), nullptr)) {
        return std::nullopt;
      }
      // 3. If `LSB(sn)` is not set, then right-shift each of `fn`, `sn`, and
      //    `tn` equally until either `LSB(sn)` is set or `sn` is 0.
      while ((sn & 1) == 0 && sn != 0) {
        fn >>= 1;
        sn >>= 1;
        tn >>= 1;
      }
    } else {
      // 3. Otherwise:
      // 1. Set `sr` to `HASH(0x01 || sr || c)`.
      static uint8_t header = 0x01;
      ScopedEVP_MD_CTX ctx;
      if (!EVP_DigestInit_ex(ctx.get(), hash, nullptr) ||
          !EVP_DigestUpdate(ctx.get(), &header, 1) ||
          !EVP_DigestUpdate(ctx.get(), sr.data(), sr.size()) ||
          !EVP_DigestUpdate(ctx.get(), c.data(), c.size()) ||
          !EVP_DigestFinal_ex(ctx.get(), sr.data(), nullptr)) {
        return std::nullopt;
      }
    }
    // 4. Finally, right-shift each of `fn`, `sn`, and `tn` one time.
    fn >>= 1;
    sn >>= 1;
    tn >>= 1;
  }
  // 7. Check `tn` is 0, `fr` is `node_hash`, and `sr` is `root_hash`. If any
  //    are not equal, fail the proof verification. If all are equal, accept the
  //    proof.
  if (tn != 0 || CRYPTO_memcmp(fr.data(), node_hash.data(), fr.size()) != 0) {
    return std::nullopt;
  }
  // Aside: This function defers the comparison of `sr` to `root_hash` to the
  // caller, so it returns `sr` here instead of performing the comparison.
  return sr;
}

BSSL_NAMESPACE_END
