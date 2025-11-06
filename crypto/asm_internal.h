#ifndef OPENSSL_HEADER_CRYPTO_ASM_INTERNAL_H
#define OPENSSL_HEADER_CRYPTO_ASM_INTERNAL_H

#include <openssl/base.h>
#include <openssl/span.h>
#include <memory>

#include "./internal.h"

namespace bssl {

// Assertions on inline assembly operands for sanitizers
class AssemblyCall {
 public:
  AssemblyCall() = default;

  template <typename T>
  inline void MayRead(Span<T> span) {
    size_t size = span.size() * sizeof(T);
    __msan_check_mem_is_initialized(span.data(), size);
    __tsan_external_read(
        const_cast<void *>(reinterpret_cast<const void *>(span.data())),
        __builtin_return_address(0), nullptr);
    BSSL_CHECK(!__asan_region_is_poisoned(
        const_cast<void *>(reinterpret_cast<const void *>(span.data())), size));
  }

  // In addition to assert `MayRead`, we require the `span` to be aligned by
  // a power-of-2 `alignment`.
  template <typename T>
  inline void MayAlignedRead(Span<T> span, size_t alignment) {
    void *source =
        const_cast<void *>(reinterpret_cast<const void *>(span.data()));
    size_t size = span.size() * sizeof(T);
    BSSL_CHECK(alignment && (alignment & (alignment - 1)) == 0 && source &&
               std::align(alignment, size, source, size));
    MayRead(span);
  }

  template <typename T>
  inline void MayWrite(Span<T> span) {
    size_t size = span.size() * sizeof(T);
    __asan_poison_memory_region(span.data(), size);
    __msan_poison(span.data(), size);
  }

  template <typename T>
  inline void MayReadWrite(Span<T> span) {
    MayRead(span);
    MayWrite(span);
  }

  template <typename T>
  inline void MayAlignedReadWrite(Span<T> span, size_t alignment) {
    MayAlignedRead(span, alignment);
    MayWrite(span);
  }

  template <typename T>
  inline void DidWrite(Span<T> span) {
    size_t size = span.size() * sizeof(T);
    __msan_unpoison(span.data(), size);
    __asan_unpoison_memory_region(span.data(), size);
    __tsan_external_write(
        const_cast<void *>(reinterpret_cast<const void *>(span.data())),
        __builtin_return_address(0), nullptr);
  }
};
}  // namespace bssl
#endif
