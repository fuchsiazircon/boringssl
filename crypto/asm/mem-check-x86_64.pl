#!/usr/bin/env perl
# Copyright 2024 The BoringSSL Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# This file defines helper functions for crypto/test/abi_test.h on x86_64. See
# that header for details on how to use this.
#
# For convenience, this file is linked into libcrypto, where consuming builds
# already support architecture-specific sources. The static linker should drop
# this code in non-test binaries. This includes a shared library build of
# libcrypto, provided --gc-sections (ELF), -dead_strip (Mac), or equivalent is
# used.
#
# References:
#
# SysV ABI: https://github.com/hjl-tools/x86-psABI/wiki/x86-64-psABI-1.0.pdf
# Win64 ABI: https://docs.microsoft.com/en-us/cpp/build/x64-software-conventions?view=vs-2017

use strict;

my $flavour = shift;
my $output  = shift;
if ($flavour =~ /\./) { $output = $flavour; undef $flavour; }

my $win64 = 0;
$win64 = 1 if ($flavour =~ /[nm]asm|mingw64/ || $output =~ /\.asm$/);

$0 =~ m/(.*[\/\\])[^\/\\]+$/;
my $dir = $1;
my $xlate;
( $xlate="${dir}x86_64-xlate.pl" and -f $xlate ) or
( $xlate="${dir}../perlasm/x86_64-xlate.pl" and -f $xlate) or
die "can't locate x86_64-xlate.pl";

open OUT, "| \"$^X\" \"$xlate\" $flavour \"$output\"";
*STDOUT = *OUT;

my $code = "";
unless ($win64) {
    my ($op, $begin, $end) = ("%rax", "%rbx", "%rcx");
    my $num_regs = 3;
    my $save_region = $num_regs * 8;

    my $max_ranges = 4;
    my $max_errors = 4;
    my $size_of_range = 8 * 4;
    my $offset_of_num_errors = $max_ranges * $size_of_range;
    my $offset_of_error = $offset_of_num_errors + 8;

    $code .= <<____;
#if defined(BORINGSSL_ASM_CHECK_MEMORY)

.text

# See crypto/asm_mem_check.cc.
.extern bssl_asm_mem_access_info

# bssl_asm_check_mem_access checks that some memory access was allowed. It does
# not follow the standard calling convention. On entry, it expects the stack
# layout, reading forwards from %rsp, to be:
#
# - rsp +  0: return address from CALL
# - rsp +  8: the operation (read = 0, write = 1)
# - rsp + 16: the address
# - rsp + 24: number of bytes to read or write
# - rsp + 32: the line number of the memory access
#
# This access is checked against bssl_asm_mem_access_info. Any errors are
# recorded in the structure.
#
# When the function returns, *all* registers must be restored to their original
# positions.
.globl bssl_asm_check_mem_access
.type bssl_asm_check_mem_access,\@abi-omnipotent
.align 16
bssl_asm_check_mem_access:
.cfi_startproc
	pushq $op
.cfi_push $op
	pushq $begin
.cfi_push $begin
	pushq $end
.cfi_push $end

	movq $save_region+8(%rsp), $op
	movq $save_region+16(%rsp), $begin
	movq $save_region+24(%rsp), $end
	addq $begin, $end
____

    for (0..$max_ranges-1) {
        my $offset = $size_of_range * $_;
        $code .= <<____;
	# Check if the range covers our access.
	cmpq $op, bssl_asm_mem_access_info+$offset+8(%rip)
	jb .Lnext$_				# range.op < op
	cmpq $begin, bssl_asm_mem_access_info+$offset+16(%rip)
	ja .Lnext$_				# range.begin > begin
	cmpq $end, bssl_asm_mem_access_info+$offset+24(%rip)
	jae .Ldone				# range.end <= end
.Lnext$_:
____
    }

    $code .= <<____;
	# No range covered our access. Record the first error.
	incq bssl_asm_mem_access_info+$offset_of_num_errors(%rip)
	cmpq \$1, bssl_asm_mem_access_info+$offset_of_num_errors(%rip)
	ja .Ldone				# num_errors > 1
	movq $op, bssl_asm_mem_access_info+$offset_of_error+8(%rip)
	movq $save_region+32(%rsp), $op		# load line
	movq $begin, bssl_asm_mem_access_info+$offset_of_error+16(%rip)
	movq $end, bssl_asm_mem_access_info+$offset_of_error+24(%rip)
	movq $op, bssl_asm_mem_access_info+$offset_of_error+0(%rip)

.Ldone:
	popq $end
.cfi_pop $end
	popq $begin
.cfi_pop $begin
	popq $op
.cfi_pop $op
.cfi_endproc
	ret

.size bssl_asm_check_mem_access,.-bssl_asm_check_mem_access

#endif
____

} # $win64

print $code;
close STDOUT or die "error closing STDOUT: $!";
