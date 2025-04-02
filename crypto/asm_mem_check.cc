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

#include <openssl/crypto.h>

#include <stdio.h>
#include <stdlib.h>

#include "internal.h"


#if defined(BORINGSSL_ASM_CHECK_MEMORY)
// kWrite means either read or write is allowed. We do not track write-only
// ranges, or distinguish assembly operations that write from those that both
// read and write.
enum class AsmMemoryOperation : crypto_word_t { kRead = 0, kWrite = 1 };

struct AsmMemoryAccessRange {
  const char *name = nullptr;
  AsmMemoryOperation op = AsmMemoryOperation::kRead;
  const uint8_t *begin = nullptr;
  const uint8_t *end = nullptr;
};

struct AsmMemoryAccessError {
  crypto_word_t line = 0;
  AsmMemoryOperation op = AsmMemoryOperation::kRead;
  const uint8_t *begin = nullptr;
  const uint8_t *end = nullptr;
};

// This structure, and its dependencies are shared with assembly. When making
// any changes, also update crypto/asm/mem-check-*.pl.
struct AsmMemoryAccessInfo {
  static constexpr size_t kMaxRanges = 4;

  // We don't publish num_ranges to assembly for simplify. A default-constructed
  // AsmMemoryAccessRange is a no-op, so we let the assembly code check all of
  // them.
  AsmMemoryAccessRange ranges[kMaxRanges];
  crypto_word_t num_errors = 0;
  // To keep the assembly simple, only record one error.
  AsmMemoryAccessError first_error;
};

extern "C" AsmMemoryAccessInfo bssl_asm_mem_access_info;
AsmMemoryAccessInfo bssl_asm_mem_access_info;

AsmMemoryAccessChecker::AsmMemoryAccessChecker(const char *name)
    : name_(name) {}

AsmMemoryAccessChecker::~AsmMemoryAccessChecker() {
  if (bssl_asm_mem_access_info.num_errors == 0) {
    // Reset the ACL for the next run.
    for (auto &range : bssl_asm_mem_access_info.ranges) {
      range = AsmMemoryAccessRange{};
    }
    return;
  }

  fprintf(stderr, "Assembly function %s had memory errors:\n", name_);
  const auto &err = bssl_asm_mem_access_info.first_error;
  fprintf(stderr, "  Line %d: tried to %s %zd bytes from %p.\n",
          static_cast<int>(err.line),
          err.op == AsmMemoryOperation::kWrite ? "write" : "read",
          err.end - err.begin, err.begin);
  if (bssl_asm_mem_access_info.num_errors > 1) {
    fprintf(stderr, "  (additional errors omitted)\n");
  }
  fprintf(stderr, "The following memory ranges were allowed:\n");
  for (size_t i = 0; i < num_ranges_; i++) {
    const auto &range = bssl_asm_mem_access_info.ranges[i];
    fprintf(stderr, "  %s: %zd bytes from %p were %s.\n", range.name,
            range.end - range.begin, range.begin,
            range.op == AsmMemoryOperation::kWrite ? "readable and writable"
                                                   : "readable");
  }
  abort();
}

void AsmMemoryAccessChecker::AllowRead(const char *name, const void *addr,
                                       size_t len) {
  AllowAccess(false, name, addr, len);
}

void AsmMemoryAccessChecker::AllowWrite(const char *name, void *addr,
                                        size_t len) {
  AllowAccess(true, name, addr, len);
}

void AsmMemoryAccessChecker::AllowAccess(bool is_write, const char *name,
                                         const void *addr, size_t len) {
  if (num_ranges_ >= AsmMemoryAccessInfo::kMaxRanges) {
    fprintf(stderr,
            "Too many memory ranges. Increase kMaxRanges or simplify %s.\n",
            name_);
    abort();
  }

  bssl_asm_mem_access_info.ranges[num_ranges_].name = name;
  bssl_asm_mem_access_info.ranges[num_ranges_].op =
      is_write ? AsmMemoryOperation::kWrite : AsmMemoryOperation::kRead;
  bssl_asm_mem_access_info.ranges[num_ranges_].begin =
      static_cast<const uint8_t *>(addr);
  bssl_asm_mem_access_info.ranges[num_ranges_].end =
      static_cast<const uint8_t *>(addr) + len;
  num_ranges_++;
}

#endif  // BORINGSSL_ASM_CHECK_MEMORY
