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

#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <openssl/ssl.h>

#include "../crypto/mem_internal.h"
#include "preference_list.h"


BSSL_NAMESPACE_BEGIN
namespace {

using ::testing::ElementsAre;
using ::testing::UnorderedElementsAre;

struct TestPreferenceListElement : PreferenceListElement {
  bool is_fabulous = false;

  TestPreferenceListElement() = default;

  TestPreferenceListElement(uint16_t v, bool is_fab) {
    value = v;
    is_fabulous = is_fab;
  }

  bool operator==(const TestPreferenceListElement &other) const {
    return value == other.value && is_fabulous == other.is_fabulous;
  }
};

static constexpr size_t kMaxNumTestElements = 5u;

auto GetFabulousPred(bool should_be_fabulous) {
  auto pred = [should_be_fabulous](const TestPreferenceListElement &element) {
    return element.is_fabulous == should_be_fabulous;
  };
  return pred;
}

using TestPreferenceList =
    PreferenceList<kMaxNumTestElements, TestPreferenceListElement>;

TEST(PreferenceListTest, EmptyList) {
  TestPreferenceList list;

  // Should work without explicitly normalizing the list.
  EXPECT_TRUE(list.empty());
  EXPECT_EQ(list.size(), 0u);

  std::vector<uint16_t> peer_list = {1, 2, 3};
  EXPECT_FALSE(list.ChooseBestShared(peer_list).has_value());

  Array<TestPreferenceListElement> elements_copy;
  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElements(&elements_copy, &with_next_flags));
  EXPECT_EQ(elements_copy.size(), 0u);
  EXPECT_EQ(with_next_flags.size(), 0u);

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_EQ(values_copy.size(), 0u);
  EXPECT_EQ(with_next_flags.size(), 0u);
}

TEST(PreferenceListTest, AppendOneElement) {
  TestPreferenceListElement elem(1, true);

  TestPreferenceList list;
  EXPECT_TRUE(list.Append(elem));

  // Should work without explicitly normalizing the list.
  EXPECT_FALSE(list.empty());
  EXPECT_EQ(list.size(), 1u);
  EXPECT_THAT(list, ElementsAre(1));

  Array<TestPreferenceListElement> elements_copy;
  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElements(&elements_copy, &with_next_flags));
  EXPECT_EQ(elements_copy.size(), 1u);
  EXPECT_THAT(elements_copy, ElementsAre(TestPreferenceListElement(1, true)));
  EXPECT_THAT(with_next_flags, ElementsAre(false));

  EXPECT_TRUE(list.CopyElementsIf(GetFabulousPred(true), &elements_copy));
  EXPECT_EQ(elements_copy.size(), 1u);

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(values_copy, ElementsAre(1));
  EXPECT_THAT(with_next_flags, ElementsAre(false));

  EXPECT_TRUE(list.CopyElementValuesIf(GetFabulousPred(false), &values_copy));
  EXPECT_TRUE(values_copy.empty());
}

TEST(PreferenceListTest, AppendOneElementValue) {
  TestPreferenceList list;
  EXPECT_TRUE(list.Append(1));

  // Should work without explicitly normalizing the list.
  EXPECT_FALSE(list.empty());
  EXPECT_EQ(list.size(), 1u);
  EXPECT_THAT(list, ElementsAre(1));

  Array<TestPreferenceListElement> elements_copy;
  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElements(&elements_copy, &with_next_flags));
  EXPECT_EQ(elements_copy.size(), 1u);
  EXPECT_THAT(elements_copy, ElementsAre(TestPreferenceListElement(1, false)));
  EXPECT_THAT(with_next_flags, ElementsAre(false));

  EXPECT_TRUE(list.CopyElementsIf(GetFabulousPred(true), &elements_copy));
  EXPECT_TRUE(elements_copy.empty());

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(values_copy, ElementsAre(1));
  EXPECT_THAT(with_next_flags, ElementsAre(false));

  EXPECT_TRUE(list.CopyElementValuesIf(GetFabulousPred(false), &values_copy));
  EXPECT_THAT(values_copy, ElementsAre(1));
}

TEST(PreferenceListTest, AppendSingletonElements) {
  std::vector<TestPreferenceListElement> elements;
  elements.emplace_back(1, false);
  elements.emplace_back(2, true);
  elements.emplace_back(3, false);

  TestPreferenceList list;
  EXPECT_TRUE(list.AppendSingletons(elements));

  // Should work without explicitly normalizing the list.
  EXPECT_EQ(list.size(), 3u);
  EXPECT_THAT(list, ElementsAre(1, 2, 3));

  Array<TestPreferenceListElement> elements_copy;
  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(values_copy, ElementsAre(1, 2, 3));
  // All false means strictly ordered: 1 > 2 > 3.
  EXPECT_THAT(with_next_flags, ElementsAre(false, false, false));

  EXPECT_TRUE(list.CopyElementsIf(GetFabulousPred(true), &elements_copy));
  EXPECT_THAT(elements_copy, ElementsAre(TestPreferenceListElement(2, true)));

  EXPECT_TRUE(list.CopyElementsIf(
      [](uint16_t elem_value) { return elem_value % 2 == 1; }, &elements_copy));
  EXPECT_THAT(elements_copy, ElementsAre(TestPreferenceListElement(1, false),
                                         TestPreferenceListElement(3, false)));
}

TEST(PreferenceListTest, AppendSingletonValues) {
  TestPreferenceList list;
  std::vector<uint16_t> values = {1, 2, 3};
  EXPECT_TRUE(list.AppendSingletons(values));

  // Should work without explicitly normalizing the list.
  EXPECT_EQ(list.size(), 3u);
  EXPECT_THAT(list, ElementsAre(1, 2, 3));

  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(values_copy, ElementsAre(1, 2, 3));
  // All false means strictly ordered: 1 > 2 > 3.
  EXPECT_THAT(with_next_flags, ElementsAre(false, false, false));

  EXPECT_TRUE(list.CopyElementValuesIf(GetFabulousPred(true), &values_copy));
  EXPECT_TRUE(values_copy.empty());
}

TEST(PreferenceListTest, AppendEquipreferenceGroupElements) {
  std::vector<TestPreferenceListElement> elements;
  elements.emplace_back(1, false);
  elements.emplace_back(2, true);
  elements.emplace_back(3, true);

  TestPreferenceList list;
  EXPECT_TRUE(list.AppendEquipreferenceGroup(elements));

  // Should work without explicitly normalizing the list.
  EXPECT_EQ(list.size(), 3u);
  EXPECT_THAT(list, UnorderedElementsAre(1, 2, 3));

  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(values_copy, UnorderedElementsAre(1, 2, 3));
  // Both the first and second elements have equal preference with their next
  // element.
  EXPECT_THAT(with_next_flags, ElementsAre(true, true, false));

  EXPECT_TRUE(list.CopyElementValuesIf(GetFabulousPred(true), &values_copy));
  EXPECT_THAT(values_copy, UnorderedElementsAre(2, 3));
}

TEST(PreferenceListTest, AppendEquipreferenceGroupValues) {
  TestPreferenceList list;
  std::vector<uint16_t> group = {1, 2, 3};
  EXPECT_TRUE(list.AppendEquipreferenceGroup(group));

  // Should work without explicitly normalizing the list.
  EXPECT_EQ(list.size(), 3u);
  EXPECT_THAT(list, UnorderedElementsAre(1, 2, 3));

  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(values_copy, UnorderedElementsAre(1, 2, 3));
  // Both the first and second elements have equal preference with their next
  // element.
  EXPECT_THAT(with_next_flags, ElementsAre(true, true, false));

  EXPECT_TRUE(list.CopyElementValuesIf(GetFabulousPred(true), &values_copy));
  EXPECT_TRUE(values_copy.empty());
}

TEST(PreferenceListTest, MixedGroupsAndSingletons) {
  TestPreferenceList list;
  EXPECT_TRUE(list.Append(1));
  EXPECT_EQ(list.size(), 1u);
  EXPECT_THAT(list, ElementsAre(1));

  std::vector<uint16_t> group = {2, 3};
  EXPECT_TRUE(list.AppendEquipreferenceGroup(group));
  EXPECT_EQ(list.size(), 3u);
  EXPECT_THAT(list, UnorderedElementsAre(1, 2, 3));

  EXPECT_TRUE(list.Append(4));
  EXPECT_EQ(list.size(), 4u);
  EXPECT_THAT(list, UnorderedElementsAre(1, 2, 3, 4));

  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  ASSERT_EQ(values_copy.size(), 4u);
  EXPECT_EQ(values_copy[0], 1);
  EXPECT_THAT((std::vector<uint16_t>{values_copy[1], values_copy[2]}),
              UnorderedElementsAre(2, 3));
  EXPECT_EQ(values_copy[3], 4);

  // 1 > (2 == 3) > 4.
  EXPECT_THAT(with_next_flags, ElementsAre(false, true, false, false));
}

TEST(PreferenceListTest, DuplicateValues) {
  TestPreferenceList list;
  EXPECT_TRUE(list.Append(1));
  EXPECT_EQ(list.size(), 1u);

  // Duplicate singleton.
  EXPECT_FALSE(list.Append(1));
  EXPECT_EQ(list.size(), 1u);

  // Duplicate in group.
  std::vector<uint16_t> group = {2, 2};
  EXPECT_FALSE(list.AppendEquipreferenceGroup(group));
  EXPECT_EQ(list.size(), 1u);

  EXPECT_TRUE(list.Append(2));
  EXPECT_EQ(list.size(), 2u);

  // None of the new elements are added when appending a group containing a
  // conflict with existing values.
  std::vector<uint16_t> group_conflict = {3, 1};
  EXPECT_FALSE(list.AppendEquipreferenceGroup(group_conflict));
  EXPECT_EQ(list.size(), 2u);
  EXPECT_THAT(list, ElementsAre(1, 2));
}

TEST(PreferenceListTest, CapacityLimit) {
  TestPreferenceList list;
  std::vector<uint16_t> values = {1, 2, 3, 4, 5};
  EXPECT_TRUE(list.AppendSingletons(values));
  EXPECT_EQ(list.size(), 5u);

  EXPECT_FALSE(list.Append(6));
}

TEST(PreferenceListTest, RemoveSingleton) {
  TestPreferenceList list;
  std::vector<uint16_t> values = {1, 2, 3};
  EXPECT_TRUE(list.AppendSingletons(values));

  EXPECT_EQ(list.Remove(2), 1u);

#ifdef GTEST_HAS_DEATH_TEST
  // The list has become de-normalized.
  EXPECT_DEBUG_DEATH(list.size(), "normalized");
#endif

  EXPECT_EQ(list.EnsureNormalized().size(), 2u);
  EXPECT_THAT(list, ElementsAre(1, 3));

  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(values_copy, ElementsAre(1, 3));
  // 1 > 3.
  EXPECT_THAT(with_next_flags, ElementsAre(false, false));
}

TEST(PreferenceListTest, RemoveFromGroup) {
  TestPreferenceList list;
  std::vector<uint16_t> group = {1, 2, 3};
  EXPECT_TRUE(list.AppendEquipreferenceGroup(group));

  EXPECT_EQ(list.Remove(2), 1u);

#ifdef GTEST_HAS_DEATH_TEST
  // The list has become de-normalized.
  EXPECT_DEBUG_DEATH(list.size(), "normalized");
#endif

  EXPECT_EQ(list.EnsureNormalized().size(), 2u);
  EXPECT_THAT(list, UnorderedElementsAre(1, 3));

  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(values_copy, UnorderedElementsAre(1, 3));
  // (1 == 3) remaining.
  EXPECT_THAT(with_next_flags, ElementsAre(true, false));

  // Keep removing group elements to verify end/empty behavior.
  EXPECT_EQ(list.Remove(3), 1u);
  EXPECT_EQ(list.Remove(1), 1u);

#ifdef GTEST_HAS_DEATH_TEST
  EXPECT_DEBUG_DEATH(list.size(), "normalized");
#endif

  EXPECT_TRUE(list.EnsureNormalized().empty());
}

TEST(PreferenceListTest, RemoveIf) {
  TestPreferenceList list;
  // 1 > 2 > 3 > 4 > 5
  std::vector<uint16_t> values = {1, 2, 3, 4, 5};
  EXPECT_TRUE(list.AppendSingletons(values));

  size_t removed = list.RemoveIf([](uint16_t val) { return val % 2 == 0; });
  EXPECT_EQ(removed, 2u);

#ifdef GTEST_HAS_DEATH_TEST
  // The list has become de-normalized.
  EXPECT_DEBUG_DEATH(list.size(), "normalized");
#endif

  EXPECT_EQ(list.EnsureNormalized().size(), 3u);
  EXPECT_THAT(list, ElementsAre(1, 3, 5));

  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;
  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(with_next_flags, ElementsAre(false, false, false));
}

TEST(PreferenceListTest, RemoveIfElement) {
  std::vector<TestPreferenceListElement> elements;
  elements.emplace_back(1, false);
  elements.emplace_back(2, true);
  elements.emplace_back(3, true);
  elements.emplace_back(4, false);
  elements.emplace_back(5, true);

  TestPreferenceList list;
  EXPECT_TRUE(list.AppendSingletons(elements));

  size_t removed = list.RemoveIf(GetFabulousPred(false));
  EXPECT_EQ(removed, 2u);

#ifdef GTEST_HAS_DEATH_TEST
  // The list has become de-normalized.
  EXPECT_DEBUG_DEATH(list.size(), "normalized");
#endif

  EXPECT_EQ(list.EnsureNormalized().size(), 3u);
  EXPECT_THAT(list, ElementsAre(2, 3, 5));

  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(with_next_flags, ElementsAre(false, false, false));
}

TEST(PreferenceListTest, RemoveEntireGroup) {
  TestPreferenceList list;
  // 1 > (2 == 3) > 4
  EXPECT_TRUE(list.Append(1));
  EXPECT_TRUE(list.AppendEquipreferenceGroup(std::vector<uint16_t>{2, 3}));
  EXPECT_TRUE(list.Append(4));

  // Remove 2 and 3, leaving a score gap between the remaining elements.
  EXPECT_EQ(list.Remove(2), 1u);
  EXPECT_EQ(list.Remove(3), 1u);

#ifdef GTEST_HAS_DEATH_TEST
  // The list has become de-normalized.
  EXPECT_DEBUG_DEATH(list.size(), "normalized");
#endif

  EXPECT_EQ(list.EnsureNormalized().size(), 2u);
  EXPECT_THAT(list, ElementsAre(1, 4));

  Array<uint16_t> values_copy;
  Array<bool> with_next_flags;

  EXPECT_TRUE(list.CopyElementValues(&values_copy, &with_next_flags));
  EXPECT_THAT(values_copy, ElementsAre(1, 4));
  // 1 > 4
  EXPECT_THAT(with_next_flags, ElementsAre(false, false));
}

TEST(PreferenceListTest, ChooseBestSharedStrictOrder) {
  // 1 > 2 > 3
  TestPreferenceList list;
  EXPECT_TRUE(list.AppendSingletons(std::vector<uint16_t>{1, 2, 3}));

  std::vector<uint16_t> peer = {2, 1};
  auto choice = list.EnsureNormalized().ChooseBestShared(peer);
  EXPECT_TRUE(choice.has_value());
  EXPECT_EQ(choice->value, 1u);

  peer = {3};
  choice = list.ChooseBestShared(peer);
  EXPECT_TRUE(choice.has_value());
  EXPECT_EQ(choice->value, 3u);
}

TEST(PreferenceListTest, ChooseBestSharedEquipreference) {
  // 1 > (2 == 3)
  // The extra element fields (besides the value) shouldn't affect the choice.
  TestPreferenceList list;
  EXPECT_TRUE(list.Append(TestPreferenceListElement(1, false)));
  std::vector<TestPreferenceListElement> elements;
  elements.emplace_back(2, true);
  elements.emplace_back(3, false);
  EXPECT_TRUE(list.AppendEquipreferenceGroup(elements));

  std::vector<uint16_t> peer = {3, 2, 1};
  auto choice = list.EnsureNormalized().ChooseBestShared(peer);
  EXPECT_EQ(choice->value, 1u);

  peer = {3, 2};
  choice = list.ChooseBestShared(peer);
  EXPECT_EQ(choice->value, 3u);

  peer = {2, 3};
  choice = list.ChooseBestShared(peer);
  EXPECT_EQ(choice->value, 2u);
}

TEST(PreferenceListTest, ChooseBestSharedNoMatch) {
  TestPreferenceList list;
  EXPECT_TRUE(list.Append(1));

  std::vector<uint16_t> peer = {2, 3};
  EXPECT_FALSE(list.EnsureNormalized().ChooseBestShared(peer).has_value());

  peer = {};
  EXPECT_FALSE(list.ChooseBestShared(peer).has_value());
}

TEST(PreferenceListTest, ChooseBestSharedIf) {
  // 1 > (2 == 3)
  // Only the element 2 is fabulous.
  TestPreferenceList list;
  EXPECT_TRUE(list.Append(TestPreferenceListElement(1, false)));
  std::vector<TestPreferenceListElement> elements;
  elements.emplace_back(2, true);
  elements.emplace_back(3, false);
  EXPECT_TRUE(list.AppendEquipreferenceGroup(elements));

  std::vector<uint16_t> peer = {3, 2, 1};
  auto choice =
      list.EnsureNormalized().ChooseBestSharedIf(GetFabulousPred(true), peer);
  EXPECT_EQ(choice->value, 2u);
  choice = list.ChooseBestSharedIf(GetFabulousPred(false), peer);
  EXPECT_EQ(choice->value, 1u);

  peer = {3, 2};
  choice = list.ChooseBestSharedIf(GetFabulousPred(true), peer);
  EXPECT_EQ(choice->value, 2u);

  peer = {2, 3};
  choice = list.ChooseBestSharedIf(GetFabulousPred(true), peer);
  EXPECT_EQ(choice->value, 2u);

  peer = {3, 1};
  choice = list.ChooseBestSharedIf(GetFabulousPred(true), peer);
  EXPECT_FALSE(choice.has_value());
  choice = list.ChooseBestSharedIf(GetFabulousPred(false), peer);
  EXPECT_EQ(choice->value, 1u);
}

TEST(PreferenceListTest, Contains) {
  TestPreferenceList list;
  std::vector<uint16_t> values = {1, 2, 3};
  EXPECT_TRUE(list.AppendSingletons(values));

  EXPECT_FALSE(list.EnsureNormalized().Contains(0));
  EXPECT_TRUE(list.Contains(1));
  EXPECT_TRUE(list.Contains(2));
  EXPECT_TRUE(list.Contains(3));
  EXPECT_FALSE(list.Contains(4));
  EXPECT_FALSE(list.Contains(5));
  EXPECT_FALSE(list.Contains(6));
}

TEST(PreferenceListTest, Copy) {
  TestPreferenceList list;
  EXPECT_TRUE(list.Append(1));

  TestPreferenceList list2 = list;
  EXPECT_THAT(list2, ElementsAre(1));

  TestPreferenceList list3(list);
  EXPECT_THAT(list3, ElementsAre(1));
}

TEST(PreferenceListTest, Move) {
  TestPreferenceList list;
  EXPECT_TRUE(list.Append(1));

  TestPreferenceList list2 = std::move(list);
  EXPECT_THAT(list2, ElementsAre(1));

  TestPreferenceList list3(std::move(list2));
  EXPECT_THAT(list3, ElementsAre(1));
}

TEST(PreferenceListTest, Iterate) {
  std::vector<TestPreferenceListElement> elements;
  elements.emplace_back(1, false);
  elements.emplace_back(2, true);
  elements.emplace_back(3, false);
  elements.emplace_back(5, false);
  elements.emplace_back(4, true);

  TestPreferenceList list;
  EXPECT_TRUE(list.AppendSingletons(elements));

  EXPECT_EQ(list.Remove(5), 1u);

#ifdef GTEST_HAS_DEATH_TEST
  // The list has become de-normalized.
  EXPECT_DEBUG_DEATH(list.size(), "normalized");
#endif

  EXPECT_EQ(list.EnsureNormalized().size(), 4u);
  EXPECT_THAT(list, ElementsAre(1, 2, 3, 4));

  uint16_t expected = 1;
  for (uint16_t value : list) {
    EXPECT_EQ(value, expected++);
  }
}

TEST(PreferenceListTest, ElementAccess) {
  std::vector<TestPreferenceListElement> elements;
  elements.emplace_back(1, false);
  elements.emplace_back(2, true);
  elements.emplace_back(3, false);
  elements.emplace_back(4, true);

  TestPreferenceList list;
  EXPECT_TRUE(list.AppendSingletons(elements));
  list.EnsureNormalized();

  for (uint16_t i = 0u; i < 4; ++i) {
    EXPECT_EQ(list[i].value, i + 1);
  }
}

TEST(PreferenceListTest, AddWhileDenormalized) {
  std::vector<TestPreferenceListElement> elements;
  elements.emplace_back(1, false);
  elements.emplace_back(2, true);
  elements.emplace_back(3, false);
  elements.emplace_back(5, false);
  elements.emplace_back(4, true);

  TestPreferenceList list;
  EXPECT_TRUE(list.AppendSingletons(elements));

  EXPECT_EQ(list.Remove(5), 1u);

#ifdef GTEST_HAS_DEATH_TEST
  // The list has become de-normalized.
  EXPECT_DEBUG_DEATH(list.size(), "normalized");
#endif

  // Add the element 5 back at the end. This automatically normalizes the list.
  EXPECT_TRUE(list.Append(elements[3]));
  EXPECT_EQ(list.size(), 5u);
  EXPECT_THAT(list, ElementsAre(1, 2, 3, 4, 5));

  // Removing the element 5 again also de-normalizes the list, even though it is
  // at the end of the list.
  EXPECT_EQ(list.Remove(5), 1u);
#ifdef GTEST_HAS_DEATH_TEST
  EXPECT_DEBUG_DEATH(list.size(), "normalized");
#endif
  EXPECT_EQ(list.EnsureNormalized().size(), 4u);
}

}  // namespace
BSSL_NAMESPACE_END
