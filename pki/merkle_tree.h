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

#ifndef BSSL_PKI_MERKLE_TREE_H_
#define BSSL_PKI_MERKLE_TREE_H_

#include <optional>
#include <vector>

#include <openssl/base.h>
#include <openssl/span.h>

BSSL_NAMESPACE_BEGIN

namespace {

// compute the largest power of 2 smaller than n. Assumes n >= 2.
uint64_t pow2smaller(uint64_t n) {
  n -= 1;
  n |= n >> 1;
  n |= n >> 2;
  n |= n >> 4;
  n |= n >> 8;
  n |= n >> 16;
  n |= n >> 32;
  n++;
  return n >> 1;
}

}  // namespace

// A Subtree represents a range of elements in a Merkle Tree, identified by the
// half-open interval [start, end) of tree indexes. A Subtree with start == end
// represents a range of zero elements.
struct Subtree {
  uint64_t start;
  uint64_t end;

  constexpr bool operator==(const Subtree &other) const {
    return start == other.start && end == other.end;
  }

  // Returns the number of elements in the Subtree.
  constexpr uint64_t Size() const { return end - start; }

  // Returns a value k such that Subtrees left = [start, k) and right = [k, end)
  // are valid and share no interior nodes. Further, neither left nor right is
  // empty unless the input Subtree has fewer than 2 elements.
  constexpr uint64_t Split() const {
    uint64_t n = Size();
    if (n < 2) {
      return end;
    }
    // find the largest power of 2 smaller than n
    uint64_t k = pow2smaller(n);
    return start + k;
  }

  // Returns the left subtree of this Subtree. If this subtree has fewer than 2
  // elements, returns itself.
  constexpr Subtree Left() const { return {start, Split()}; }

  // Returns the right subtree of this Subtree. If this subtree has fewer than 2
  // elements, returns an empty subtree.
  constexpr Subtree Right() const { return {Split(), end}; }

  // Returns whether [start, end) specifies a valid Subtree.
  constexpr bool IsValid() const {
    // A Subtree's half-open interval must have start <= end, otherwise the
    // interval is improperly defined.
    if (start > end) {
      return false;
    }
    uint64_t n = Size();
    // A Subtree must not have a ragged left edge, i.e. if k is the largest
    // power of 2 that divides start, n must be less than or equal to k.
    uint64_t k = start & (~start + 1);
    return (start == 0 || n <= k);
  }

  // Returns whether this Subtree contains a leaf node at index.
  constexpr bool Contains(uint64_t index) const {
    return index >= start && index < end;
  }
  constexpr bool Contains(const Subtree &subtree) const {
    return start <= subtree.start && end >= subtree.end;
  }
};

// Performs the routine described in draft-davidben-tls-merkle-tree-certs-07,
// section 4.3.2: Verifying a Subtree Consistency Proof:
//
//   Given a Merkle Tree over `n` elements, a subtree defined by `[start, end)`,
//   a consistency proof `proof`, a subtree hash `node_hash`, and a root hash
//   `root_hash`
//
// In this function, the `n` elements are defined by |tree|, the subtree defined
// by `[start, end)` is |subtree|, and the subtree hash `node_hash` is
// |node_hash|. The one difference between this function and the routine
// described in draft-davidben-tls-merkle-tree-certs-07 is that instead of
// taking `root_hash` as an input, this function returns the computed root hash
// and leaves it to the caller to verify that the computed root hash matches the
// expected root hash. A root hash is only returned if all other steps of proof
// verification succeeded.
std::optional<std::vector<uint8_t>> VerifyMerkleSubtreeProof(
    const EVP_MD *hash, const Subtree &subtree, const Subtree &tree,
    std::vector<std::vector<uint8_t>> proof, Span<uint8_t> node_hash);

class MerkleTree {
 public:
  class Data {
   public:
    virtual ~Data() = default;
    virtual std::optional<std::vector<uint8_t>> At(uint64_t index) = 0;
  };

  MerkleTree(const EVP_MD *hash, Data *data);
  MerkleTree(const MerkleTree &) = delete;
  MerkleTree(MerkleTree &&) = default;
  MerkleTree &operator=(const MerkleTree &) = delete;
  MerkleTree &operator=(MerkleTree &&) = default;

  // TreeHash computes the Merkle Tree Hash (MTH; RFC 9162, section 2.1.1) of a
  // tree containing `end - start` elements from D_n, starting at d[start]. If
  // start > end or there is an internal error, this function returns nullopt.
  //
  // Note that the MTH function defined in RFC 9162 takes an ordered list of
  // inputs D_n. This function takes start and end indicies to identify the
  // inputs.
  std::optional<std::vector<uint8_t>> TreeHash(const Subtree &subtree);

  // Computes an inclusion proof to the element at index in subtree from start
  // to end.
  std::optional<std::vector<std::vector<uint8_t>>> InclusionProof(
      uint64_t index, const Subtree &subtree);

  // Computes a consistency proof that |subtree| is contained in |tree|.
  std::optional<std::vector<std::vector<uint8_t>>> ConsistencyProof(
      const Subtree &subtree, const Subtree &tree);

 private:
  // Computes a SUBTREE_SUBPROOF from subtree to tree, where subtree is
  // contained within tree.
  std::optional<std::vector<std::vector<uint8_t>>> SubtreeSubproof(
      Subtree subtree, const Subtree &tree, bool known_hash);

  const EVP_MD *hash_;
  Data *data_;
};

// TestData implements MerkleTree::Data by synthetically generating the values
// of tree input nodes by computing input d[i] as HASH(0x02 || i || label).
class TestData : public MerkleTree::Data {
 public:
  TestData(const EVP_MD *hash, bssl::Span<const uint8_t> label);

  // Returns d[index] from the list of ordered inputs D_n.
  std::optional<std::vector<uint8_t>> At(uint64_t index) override;

 private:
  const EVP_MD *hash_;
  std::vector<uint8_t> label_;
};

BSSL_NAMESPACE_END

#endif  // BSSL_PKI_MERKLE_TREE_H_
