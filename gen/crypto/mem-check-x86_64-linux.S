// This file is generated from a similarly-named Perl script in the BoringSSL
// source tree. Do not edit by hand.

#include <openssl/asm_base.h>

#if !defined(OPENSSL_NO_ASM) && defined(OPENSSL_X86_64) && defined(__ELF__)
#if defined(BORINGSSL_ASM_CHECK_MEMORY)

.text	


.extern	bssl_asm_mem_access_info
.hidden bssl_asm_mem_access_info
















.globl	bssl_asm_check_mem_access
.hidden bssl_asm_check_mem_access
.type	bssl_asm_check_mem_access,@function
.align	16
bssl_asm_check_mem_access:
.cfi_startproc	
	pushq	%rax
.cfi_adjust_cfa_offset	8
.cfi_offset	%rax,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%rcx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rcx,-32

	movq	24+8(%rsp),%rax
	movq	24+16(%rsp),%rbx
	movq	24+24(%rsp),%rcx
	addq	%rbx,%rcx

	cmpq	%rax,bssl_asm_mem_access_info+0+8(%rip)
	jb	.Lnext0
	cmpq	%rbx,bssl_asm_mem_access_info+0+16(%rip)
	ja	.Lnext0
	cmpq	%rcx,bssl_asm_mem_access_info+0+24(%rip)
	jae	.Ldone
.Lnext0:

	cmpq	%rax,bssl_asm_mem_access_info+32+8(%rip)
	jb	.Lnext1
	cmpq	%rbx,bssl_asm_mem_access_info+32+16(%rip)
	ja	.Lnext1
	cmpq	%rcx,bssl_asm_mem_access_info+32+24(%rip)
	jae	.Ldone
.Lnext1:

	cmpq	%rax,bssl_asm_mem_access_info+64+8(%rip)
	jb	.Lnext2
	cmpq	%rbx,bssl_asm_mem_access_info+64+16(%rip)
	ja	.Lnext2
	cmpq	%rcx,bssl_asm_mem_access_info+64+24(%rip)
	jae	.Ldone
.Lnext2:

	cmpq	%rax,bssl_asm_mem_access_info+96+8(%rip)
	jb	.Lnext3
	cmpq	%rbx,bssl_asm_mem_access_info+96+16(%rip)
	ja	.Lnext3
	cmpq	%rcx,bssl_asm_mem_access_info+96+24(%rip)
	jae	.Ldone
.Lnext3:

	incq	bssl_asm_mem_access_info+128(%rip)
	cmpq	$1,bssl_asm_mem_access_info+128(%rip)
	ja	.Ldone
	movq	%rax,bssl_asm_mem_access_info+136+8(%rip)
	movq	24+32(%rsp),%rax
	movq	%rbx,bssl_asm_mem_access_info+136+16(%rip)
	movq	%rcx,bssl_asm_mem_access_info+136+24(%rip)
	movq	%rax,bssl_asm_mem_access_info+136+0(%rip)

.Ldone:
	popq	%rcx
.cfi_adjust_cfa_offset	-8
.cfi_restore	%rcx
	popq	%rbx
.cfi_adjust_cfa_offset	-8
.cfi_restore	%rbx
	popq	%rax
.cfi_adjust_cfa_offset	-8
.cfi_restore	%rax
.cfi_endproc	
	ret

.size	bssl_asm_check_mem_access,.-bssl_asm_check_mem_access

#endif
#endif
