/* Copyright (c) 2024, Google LLC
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

#ifndef OPENSSL_HEADER_CRYPTO_SLHDSA_128sSHA2_ADDRESS_H
#define OPENSSL_HEADER_CRYPTO_SLHDSA_128sSHA2_ADDRESS_H

#include <openssl/base.h>

#if defined(__cplusplus)
extern "C" {
#endif


#define SLHDSA_128sSHA2_ADDR_TYPE_WOTS 0
#define SLHDSA_128sSHA2_ADDR_TYPE_WOTSPK 1
#define SLHDSA_128sSHA2_ADDR_TYPE_HASHTREE 2
#define SLHDSA_128sSHA2_ADDR_TYPE_FORSTREE 3
#define SLHDSA_128sSHA2_ADDR_TYPE_FORSPK 4
#define SLHDSA_128sSHA2_ADDR_TYPE_WOTSPRF 5
#define SLHDSA_128sSHA2_ADDR_TYPE_FORSPRF 6

void slhdsa_set_chain_addr(uint8_t addr[32], uint32_t chain);
void slhdsa_set_hash_addr(uint8_t addr[32], uint32_t hash);
void slhdsa_set_keypair_addr(uint8_t addr[32], uint32_t keypair);
void slhdsa_set_layer_addr(uint8_t addr[32], uint32_t layer);
void slhdsa_set_tree_addr(uint8_t addr[32], uint64_t tree);
void slhdsa_set_type(uint8_t addr[32], uint32_t type);
void slhdsa_set_tree_height(uint8_t addr[32], uint32_t tree_height);
void slhdsa_set_tree_index(uint8_t addr[32], uint32_t tree_index);
void slhdsa_copy_keypair_addr(uint8_t out[32], const uint8_t in[32]);

uint32_t slhdsa_get_tree_index(uint8_t addr[32]);


#if defined(__cplusplus)
}  // extern C
#endif

#endif  // OPENSSL_HEADER_CRYPTO_SLHDSA_128sSHA2_ADDRESS_H
