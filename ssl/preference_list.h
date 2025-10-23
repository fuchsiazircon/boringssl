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

#ifndef OPENSSL_HEADER_SSL_PREFERENCE_LIST_H
#define OPENSSL_HEADER_SSL_PREFERENCE_LIST_H

#include <openssl/base.h>

#include <assert.h>
#include <stdlib.h>

#include <cstddef>
#include <iterator>
#include <optional>
#include <type_traits>
#include <utility>

#include "../crypto/mem_internal.h"


BSSL_NAMESPACE_BEGIN

// PreferenceListElement is the base type for elements stored in PreferenceList.
// Elements are uniquely identified by the `value` field.
struct PreferenceListElement {
  uint16_t value = 0u;
};

// PreferenceList<N, T> implements a preference-ordered list of distinct
// elements, allowing for sets of elements with equal preference. Elements
// in the list must be uniquely identified by a uint16_t value (e.g. codepoint),
// whose values must all be distinct/unique and nonzero. N is the fixed capacity
// of the list, e.g. the total number of distinct members of the set from which
// list elements are drawn.
template <size_t N, typename T = PreferenceListElement>
class PreferenceList {
 public:
  static_assert(std::is_base_of<PreferenceListElement, T>::value,
                "Element type must inherit from PreferenceListElement.");
  static_assert(std::is_default_constructible<T>::value,
                "Element type must be default-constructible.");

  static constexpr bool kAllowUniquePtr = true;

 private:
  class Entry {
   public:
    // Score is used internally to represent an element's preference level.
    // Score values do not matter; only their relative order matters. Higher
    // scores are more preferred. The largest possible score for list elements
    // is N, and the smallest possible score is 1. A score of zero indicates the
    // element is tombstoned and should be omitted/removed.
    using Score = PackedSize<N>;

    Entry() = default;
    ~Entry() = default;

    Entry(T element, Score score)
        : element_(std::move(element)), score_(score) {}

    T &element() { return element_; }
    const T &element() const { return element_; }

    T element_;
    Score score_ = 0u;
  };

  using EntryList = InplaceVector<Entry, N>;
  using ConstEntryList = InplaceVector<const Entry, N>;

 public:
  // Iterator allows (read-only) iteration over the uint16_t values of the
  // elements in the list. Iterators are invalidated by operations that remove
  // elements from the list.
  template <typename Ptr>
  class Iterator {
   public:
    using iterator_category = std::forward_iterator_tag;
    using value_type = uint16_t;
    using size_type = size_t;
    using difference_type = std::ptrdiff_t;

    explicit Iterator(Ptr ptr) : ptr_(ptr) {}
    ~Iterator() = default;
    Iterator operator++() {
      ++ptr_;
      return *this;
    }
    Iterator operator++(int) {
      Iterator i{ptr_};
      ptr_++;
      return i;
    }
    value_type operator*() { return ptr_->element().value; }
    explicit operator value_type() const { return *this; }
    const uint16_t *operator->() const { return &ptr_->element().value; }

    bool operator==(const Iterator &rhs) { return ptr_ == rhs.ptr_; }
    bool operator!=(const Iterator &rhs) { return !(*this == rhs); }

   private:
    friend PreferenceList<N, T>;
    Ptr ptr_;
  };

  using value_type = uint16_t;
  using const_iterator = Iterator<typename ConstEntryList::const_iterator>;
  using iterator = const_iterator;

  const_iterator data() const {
    assert(normalized_);
    return const_iterator(entries_.data());
  }
  size_t size() const {
    assert(normalized_);
    return entries_.size();
  }
  bool empty() const { return size() == 0u; }
  const_iterator begin() const { return data(); }
  const_iterator end() const { return const_iterator(data().ptr_ + size()); }
  const T &operator[](size_t i) const {
    assert(normalized_);
    return entries_[i].element();
  }

  PreferenceList() = default;
  ~PreferenceList() = default;

  PreferenceList(const PreferenceList<N, T> &other) { *this = other; }
  PreferenceList &operator=(const PreferenceList<N, T> &other) {
    if (this != &other) {
      entries_.CopyFrom(other.entries_);
      normalized_ = other.normalized_;
    }
    return *this;
  }

  PreferenceList(PreferenceList<N, T> &&other) { *this = std::move(other); }
  PreferenceList &operator=(PreferenceList<N, T> &&other) {
    if (this != &other) {
      entries_ = std::move(other.entries_);
      normalized_ = other.normalized_;
    }
    return *this;
  }

  // Append adds an element that is less-preferred than all previously added
  // elements. Returns true on success and false on failure.
  bool Append(T elem);
  bool Append(uint16_t elem_value);

  // AppendSingletons adds each of the elements in `elems` in order of
  // decreasing preference in the order given. Returns true on success and false
  // on failure.
  bool AppendSingletons(Span<const T> elems);
  bool AppendSingletons(Span<const uint16_t> elem_values);

  // AppendEquipreferenceGroup adds a set of elements with equal preference
  // that is less-preferred than all previously added elements. Returns true
  // on success and false on failure.
  bool AppendEquipreferenceGroup(Span<const T> equipref_group);
  bool AppendEquipreferenceGroup(Span<const uint16_t> equipref_group_values);

  // Remove removes an element from the list, if it is present. Returns number
  // of removed elements.
  size_t Remove(uint16_t elem_value);

  // RemoveIf removes all elements for which `pred` returns true when passed the
  // element. Returns number of removed elements.
  template <typename Pred>
  size_t RemoveIf(Pred pred);

  // EnsureNormalized ensures that the list is normalized: entries in `entries_`
  // are in nonincreasing score order starting from the max possible score (N),
  // there are no entries with score zero, and score values are consecutive
  // decreasing integers with no gaps. Removal operations may de-normalize the
  // list. All of the remaining public methods for querying the list assume that
  // the list is normalized.
  const PreferenceList &EnsureNormalized();

  // ChooseBestShared returns the most-preferred element in our list whose value
  // also appears in `peer_ordered_list`. Among elements with equal preference
  // in our list, the one that appears first in `peer_ordered_list` will
  // be chosen. Returns std::nullopt if there is no shared element.
  std::optional<T> ChooseBestShared(
      Span<const uint16_t> peer_ordered_list) const;

  // ChooseBestSharedIf is the same as ChooseBestShared, but may only choose
  // an element that satisfies `pred`. Returns std::nullopt if there is no
  // suitable shared element.
  template <typename Pred>
  std::optional<T> ChooseBestSharedIf(
      Pred pred, Span<const uint16_t> peer_ordered_list) const;

  // Contains returns whether the list has an element with the given value.
  bool Contains(uint16_t elem_value) const;

  // CopyElementValues populates `*elem_values_out` with the values of the
  // elements in the list, ordered by nonincreasing preference. If
  // `with_next_flags_out` is non-null, it is populated with an array of
  // booleans corresponding to each element, indicating whether the
  // corresponding element has equal preference with the next element in the
  // list. (This is analogous to the "in group" flags used with
  // SSLCipherPreferenceList.) Returns true on success or false on failure.
  bool CopyElementValues(Array<uint16_t> *elem_values_out,
                         Array<bool> *with_next_flags_out = nullptr) const;

  // CopyElements is the same as CopyElementValues, but copies out an array of
  // elements (not just their values).
  bool CopyElements(Array<T> *elems_out,
                    Array<bool> *with_next_flags_out = nullptr) const;

  // CopyElementValuesIf sets `*elem_values_out` to an array containing the
  // values of elements for which `pred` returns true when evaluated on the
  // element. `elem_values_out` must be non-null. The copied elements are in
  // nonincreasing order of preference. Returns true on success or false on
  // failure.
  template <typename Pred>
  bool CopyElementValuesIf(Pred pred, Array<uint16_t> *elem_values_out) const;

  // CopyElementsIf is the same as CopyElementValuesIf, but copies out an array
  // of elements (not just their values).
  template <typename Pred>
  bool CopyElementsIf(Pred pred, Array<T> *elems_out) const;

 private:
  using Score = typename Entry::Score;

  // DoNormalize puts the list into a normalized state.
  void DoNormalize();

  // VerifyNormalized iterates over `entries_` to verify it is normalized. If
  // `elems_out` and `with_next_flags_out` are non-null, then this function also
  // populates those arrays with a copy of the data while iterating, with
  // semantics documented in CopyElementValues(). If the array pointer arguments
  // are non-null, this function assumes the arrays were initialized by the
  // caller and have the required capacity.
  bool VerifyNormalized(Array<T> *elems_out = nullptr,
                        Array<bool> *with_next_flags_out = nullptr) const;

  // CallPred allows *If methods to take a predicate on either the element or
  // the uint16_t value.
  template <typename Pred>
  static bool CallPred(const Pred &pred, const T &elem) {
    if constexpr (std::is_invocable_v<Pred, const T &>) {
      return pred(elem);
    } else {
      return pred(elem.value);
    }
  }

  // entries_ stores elements with their scores. Entries are always in
  // nonincreasing score order, except for any tombstoned elements (with score
  // zero), which are ony removed when normalizing.
  EntryList entries_;

  // normalized_ tracks whether the list must already be normalized. If false,
  // it may coincidentally look normalized, but cannot be assumed to be
  // normalized.
  bool normalized_ = true;
};


template <size_t N, typename T>
bool PreferenceList<N, T>::Append(T elem) {
  return AppendEquipreferenceGroup(Span(&elem, 1u));
}

template <size_t N, typename T>
bool PreferenceList<N, T>::Append(uint16_t elem_value) {
  T element;
  element.value = elem_value;
  return Append(std::move(element));
}

template <size_t N, typename T>
bool PreferenceList<N, T>::AppendSingletons(Span<const T> elems) {
  for (const T &elem : elems) {
    if (!Append(elem)) {
      return false;
    }
  }
  return true;
}

template <size_t N, typename T>
bool PreferenceList<N, T>::AppendSingletons(Span<const uint16_t> elem_values) {
  for (uint16_t elem_value : elem_values) {
    if (!Append(elem_value)) {
      return false;
    }
  }
  return true;
}

template <size_t N, typename T>
bool PreferenceList<N, T>::AppendEquipreferenceGroup(
    Span<const T> equipref_group) {
  if (equipref_group.empty()) {
    return true;
  }
  // Check the new additions for validity amongst themselves first.
  for (size_t i = 0u; i < equipref_group.size(); ++i) {
    if (equipref_group[i].value == 0u) {
      // Elements with value zero are not allowed.
      return false;
    }
    for (size_t j = i + 1; j < equipref_group.size(); ++j) {
      if (equipref_group[i].value == equipref_group[j].value) {
        // Duplicate elements are not allowed.
        return false;
      }
    }
  }
  EnsureNormalized();
  // Check for duplicates between existing entries and new additions.
  for (const Entry &existing_entry : entries_) {
    for (const T &new_elem : equipref_group) {
      if (new_elem.value == existing_entry.element().value) {
        return false;
      }
    }
  }
  const typename Entry::Score new_group_score =
      entries_.empty() ? N : entries_.back().score_ - 1;
  if (new_group_score == 0u) {
    return false;
  }
  const size_t num_entries_before_addition = entries_.size();
  for (const T &new_elem : equipref_group) {
    if (!entries_.TryPushBack(Entry(new_elem, new_group_score))) {
      // Roll back the current additions.
      entries_.Shrink(num_entries_before_addition);
      return false;
    }
  }
  return true;
}

template <size_t N, typename T>
bool PreferenceList<N, T>::AppendEquipreferenceGroup(
    Span<const uint16_t> equipref_group_values) {
  Array<T> equipref_group;
  if (!equipref_group.InitForOverwrite(equipref_group_values.size())) {
    return false;
  }
  for (size_t i = 0u; i < equipref_group_values.size(); ++i) {
    T element;
    element.value = equipref_group_values[i];
    equipref_group[i] = std::move(element);
  }
  return AppendEquipreferenceGroup(equipref_group);
}

template <size_t N, typename T>
size_t PreferenceList<N, T>::Remove(uint16_t elem_value) {
  return RemoveIf([elem_value](T x) { return x.value == elem_value; });
}

template <size_t N, typename T>
template <typename Pred>
size_t PreferenceList<N, T>::RemoveIf(Pred pred) {
  size_t num_removed = 0u;
  for (Entry &entry : entries_) {
    if (entry.score_ > 0u && CallPred(pred, entry.element())) {
      entry.score_ = 0u;
      ++num_removed;
    }
  }
  if (num_removed > 0u) {
    normalized_ = false;
  }
  return num_removed;
}

template <size_t N, typename T>
const PreferenceList<N, T> &PreferenceList<N, T>::EnsureNormalized() {
  if (!normalized_) {
    DoNormalize();
  }
  assert(normalized_);
  return *this;
}

template <size_t N, typename T>
std::optional<T> PreferenceList<N, T>::ChooseBestShared(
    Span<const uint16_t> peer_ordered_list) const {
  return ChooseBestSharedIf([](const T &) { return true; },
                            peer_ordered_list);
}

template <size_t N, typename T>
template <typename Pred>
std::optional<T> PreferenceList<N, T>::ChooseBestSharedIf(
    Pred pred,
    Span<const uint16_t> peer_ordered_list) const {
  assert(normalized_);
  if (entries_.empty() || peer_ordered_list.empty()) {
    return std::nullopt;
  }
  using ConstIter = typename ConstEntryList::const_iterator;
  ConstIter it = entries_.begin();
  while (it != entries_.end()) {
    const ConstIter group_begin = it;
    // Scan to the end of the current equipreference group.
    while (it != entries_.end() && it->score_ == group_begin->score_) {
      ++it;
    }
    const ConstIter group_end = it;

    // Find the best peer match within this equipreference group.
    for (uint16_t peer_elem_value : peer_ordered_list) {
      for (ConstIter group_it = group_begin; group_it != group_end;
           ++group_it) {
        if (CallPred(pred, group_it->element()) &&
            group_it->element().value == peer_elem_value) {
          return group_it->element();
        }
      }
    }
  }
  return std::nullopt;
}

template <size_t N, typename T>
bool PreferenceList<N, T>::Contains(uint16_t elem_value) const {
  assert(normalized_);
  for (const Entry &entry: entries_) {
    if (entry.element().value == elem_value) {
      return true;
    }
  }
  return false;
}

template <size_t N, typename T>
bool PreferenceList<N, T>::CopyElementValues(
    Array<uint16_t> *elem_values_out, Array<bool> *with_next_flags_out) const {
  assert(normalized_);
  Array<T> elements;
  if (!CopyElements(&elements, with_next_flags_out)) {
    return false;
  }
  Array<uint16_t> element_values;
  if (!element_values.InitForOverwrite(elements.size())) {
    return false;
  }
  for (size_t i = 0u; i < elements.size(); ++i) {
    element_values[i] = elements[i].value;
  }
  *elem_values_out = std::move(element_values);
  return true;
}

template <size_t N, typename T>
bool PreferenceList<N, T>::CopyElements(
    Array<T> *elems_out, Array<bool> *with_next_flags_out) const {
  assert(normalized_);
  size_t num_entries = entries_.size();
  Array<T> elements;
  Array<bool> with_next_flags;
  if (!elements.InitForOverwrite(num_entries) ||
      !with_next_flags.InitForOverwrite(num_entries)) {
    return false;
  }
  if (!VerifyNormalized(&elements, &with_next_flags)) {
    return false;
  }
  *elems_out = std::move(elements);
  if (with_next_flags_out != nullptr) {
    *with_next_flags_out = std::move(with_next_flags);
  }
  return true;
}

template <size_t N, typename T>
template <typename Pred>
bool PreferenceList<N, T>::CopyElementValuesIf(
    Pred pred, Array<uint16_t> *elem_values_out) const {
  assert(normalized_);
  Array<uint16_t> element_values;
  if (!element_values.InitForOverwrite(entries_.size())) {
    return false;
  }
  size_t num_elements = 0u;
  for (const Entry &entry : entries_) {
    if (CallPred(pred, entry.element())) {
      element_values[num_elements++] = entry.element().value;
    }
  }
  element_values.Shrink(num_elements);
  *elem_values_out = std::move(element_values);
  return true;
}

template <size_t N, typename T>
template <typename Pred>
bool PreferenceList<N, T>::CopyElementsIf(Pred pred,
                                          Array<T> *elems_out) const {
  assert(normalized_);
  Array<T> elements;
  if (!elements.InitForOverwrite(entries_.size())) {
    return false;
  }
  size_t num_elements = 0u;
  for (const Entry &entry : entries_) {
    if (CallPred(pred, entry.element())) {
      elements[num_elements++] = entry.element();
    }
  }
  elements.Shrink(num_elements);
  *elems_out = std::move(elements);
  return true;
}

template <size_t N, typename T>
void PreferenceList<N, T>::DoNormalize() {
  entries_.EraseIf([](const Entry &entry) { return entry.score_ == 0u; });
  // Fix any gaps in score values that may have been created by removals. If we
  // don't fix gaps, the PackedSize value may not accommodate all N elements
  // as it should.
  Score cur_group_new_score = N;
  std::optional<Score> cur_group_old_score;
  for (Entry &entry : entries_) {
    assert(entry.score_ > 0u);
    if (!cur_group_old_score.has_value()) {
      cur_group_old_score.emplace(entry.score_);
    } else if (*cur_group_old_score > entry.score_) {
      cur_group_old_score = entry.score_;
      --cur_group_new_score;
      assert(cur_group_new_score > 0u);
    }
    entry.score_ = cur_group_new_score;
  }
  assert(VerifyNormalized());
  normalized_ = true;
}

template <size_t N, typename T>
bool PreferenceList<N, T>::VerifyNormalized(
    Array<T> *elems_out, Array<bool> *with_next_flags_out) const {
  assert(!elems_out || elems_out->size() >= entries_.size());
  assert(!with_next_flags_out ||
         with_next_flags_out->size() >= entries_.size());
  std::optional<Score> last_score;
  for (size_t i = 0u; i < entries_.size(); ++i) {
    const Entry &entry = entries_[i];
    if (entry.score_ == 0u) {
      // No removed elements should be present.
      return false;
    }
    if (elems_out != nullptr) {
      (*elems_out)[i] = entry.element();
    }
    if (!last_score.has_value()) {
      assert(i == 0u);
      if (entry.score_ != N) {
        // The first score must be the max possible score value.
        return false;
      }
      last_score = entry.score_;
      continue;
    }
    assert(i > 0u);
    if (entry.score_ > *last_score) {
      // Increasing scores are not allowed.
      return false;
    }
    if (with_next_flags_out != nullptr) {
      (*with_next_flags_out)[i - 1] = (*last_score == entry.score_);
    }
    if (*last_score - entry.score_ > 1) {
      // Gaps in score values are not allowed.
      return false;
    }
    last_score = entry.score_;
  }
  if (with_next_flags_out != nullptr && !entries_.empty()) {
    (*with_next_flags_out)[entries_.size() - 1] = false;
  }
  return true;
}

BSSL_NAMESPACE_END

#endif  // OPENSSL_HEADER_SSL_PREFERENCE_LIST_H
