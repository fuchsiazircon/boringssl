/* Copyright (c) 2024, Google Inc.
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

// Prepend this header to a compile to mark every symbol as hidden by default.
// -fvisibility=hidden does not impact extern symbols, but we want to tag the
// extern symbols to avoid GOT references. Applying this at such a large scope,
// including system headers, is normally undesirable. |fprintf| is not in the
// same module as BCM. However, fix_fips_symbols tool will then rewrite
// |fprintf| to |bcm_redirector_fprintf|, which is in the same module.
//
// This may be switched to protected visibility (exported but not interposable
// via the GOT) if building in a context where symbols are expected to be
// visible. This only matters if making a statically-linked BCM build, but
// libcrypto is ultimately linked as a shared library. Such build configurations
// are unusual primarily impact Bazel.
//
// TODO(crbug.com/42290602): Once all public API symbols are moved out of BCM,
// this will be moot.
#if defined(BORINGSSL_BCM_PROTECTED_VISIBILITY)
#pragma GCC visibility push(protected)
#else
#pragma GCC visibility push(hidden)
#endif
