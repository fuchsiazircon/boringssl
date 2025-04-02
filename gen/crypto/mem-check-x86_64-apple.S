// This file is generated from a similarly-named Perl script in the BoringSSL
// source tree. Do not edit by hand.

#include <openssl/asm_base.h>

#if !defined(OPENSSL_NO_ASM) && defined(OPENSSL_X86_64) && defined(__APPLE__)
#if defined(BORINGSSL_ASM_CHECK_MEMORY)

.text	



















.globl	_bssl_asm_check_mem_access
.private_extern _bssl_asm_check_mem_access

.p2align	4
_bssl_asm_check_mem_access:

	pushq	%rax

	pushq	%rbx

	pushq	%rcx


	movq	24+8(%rsp),%rax
	movq	24+16(%rsp),%rbx
	movq	24+24(%rsp),%rcx
	addq	%rbx,%rcx

	cmpq	%rax,_bssl_asm_mem_access_info+0+8(%rip)
	jb	L$next0
	cmpq	%rbx,_bssl_asm_mem_access_info+0+16(%rip)
	ja	L$next0
	cmpq	%rcx,_bssl_asm_mem_access_info+0+24(%rip)
	jae	L$done
L$next0:

	cmpq	%rax,_bssl_asm_mem_access_info+32+8(%rip)
	jb	L$next1
	cmpq	%rbx,_bssl_asm_mem_access_info+32+16(%rip)
	ja	L$next1
	cmpq	%rcx,_bssl_asm_mem_access_info+32+24(%rip)
	jae	L$done
L$next1:

	cmpq	%rax,_bssl_asm_mem_access_info+64+8(%rip)
	jb	L$next2
	cmpq	%rbx,_bssl_asm_mem_access_info+64+16(%rip)
	ja	L$next2
	cmpq	%rcx,_bssl_asm_mem_access_info+64+24(%rip)
	jae	L$done
L$next2:

	cmpq	%rax,_bssl_asm_mem_access_info+96+8(%rip)
	jb	L$next3
	cmpq	%rbx,_bssl_asm_mem_access_info+96+16(%rip)
	ja	L$next3
	cmpq	%rcx,_bssl_asm_mem_access_info+96+24(%rip)
	jae	L$done
L$next3:

	incq	_bssl_asm_mem_access_info+128(%rip)
	cmpq	$1,_bssl_asm_mem_access_info+128(%rip)
	ja	L$done
	movq	%rax,_bssl_asm_mem_access_info+136+8(%rip)
	movq	24+32(%rsp),%rax
	movq	%rbx,_bssl_asm_mem_access_info+136+16(%rip)
	movq	%rcx,_bssl_asm_mem_access_info+136+24(%rip)
	movq	%rax,_bssl_asm_mem_access_info+136+0(%rip)

L$done:
	popq	%rcx

	popq	%rbx

	popq	%rax


	ret



#endif
#endif
