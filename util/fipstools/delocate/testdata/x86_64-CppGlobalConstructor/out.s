.text
.file 1 "inserted_by_delocate.c"
.loc 1 1 0
BORINGSSL_bcm_text_start:
	.text
	.p2align	4                               # -- Begin function __cxx_global_var_init
	.type	__cxx_global_var_init,@function
.L__cxx_global_var_init_local_target:
__cxx_global_var_init:                  # @__cxx_global_var_init
	.loc	0 0 0                           # third_party/openssl/boringssl/src/crypto/fipsmodule/bcm.cc:0:0
	.cfi_startproc
# %bb.0:
# WAS pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset %rbp, -16
# WAS movq	%rsp, %rbp
	.cfi_def_cfa_register %rbp
.Ltmp4859_BCM_1:


	.loc	51 88 1 prologue_end            # third_party/openssl/boringssl/src/crypto/fipsmodule/ec/ec_key.cc.inc:88:1
# WAS leaq	_ZL18g_ec_ex_data_class(%rip), %rdi
# WAS callq	_ZN20CRYPTO_EX_DATA_CLASSC2Ev@PLT
	.loc	51 88 1 epilogue_begin is_stmt 0 # third_party/openssl/boringssl/src/crypto/fipsmodule/ec/ec_key.cc.inc:88:1
# WAS popq	%rbp
	.cfi_def_cfa %rsp, 8
	retq
	.size	__cxx_global_var_init, .Lfunc_end598-__cxx_global_var_init
	.cfi_endproc
                                        # -- End function

# WAS .section	.text,"axG",@progbits,_ZN20CRYPTO_EX_DATA_CLASSC2Ev,comdat,unique,17
.text
	.weak	_ZN20CRYPTO_EX_DATA_CLASSC2Ev   # -- Begin function _ZN20CRYPTO_EX_DATA_CLASSC2Ev
	.p2align	4
	.type	_ZN20CRYPTO_EX_DATA_CLASSC2Ev,@function
.L_ZN20CRYPTO_EX_DATA_CLASSC2Ev_local_target:
_ZN20CRYPTO_EX_DATA_CLASSC2Ev:          # @_ZN20CRYPTO_EX_DATA_CLASSC2Ev
.text
.loc 1 2 0
BORINGSSL_bcm_text_end:
.type OPENSSL_ia32cap_get, @function
.globl OPENSSL_ia32cap_get
.LOPENSSL_ia32cap_get_local_target:
OPENSSL_ia32cap_get:
	leaq OPENSSL_ia32cap_P(%rip), %rax
	ret
.extern OPENSSL_ia32cap_P
.type OPENSSL_ia32cap_addr_delta, @object
.size OPENSSL_ia32cap_addr_delta, 8
OPENSSL_ia32cap_addr_delta:
.quad OPENSSL_ia32cap_P-OPENSSL_ia32cap_addr_delta
.type BORINGSSL_bcm_text_hash, @object
.size BORINGSSL_bcm_text_hash, 32
BORINGSSL_bcm_text_hash:
.byte 0xae
.byte 0x2c
.byte 0xea
.byte 0x2a
.byte 0xbd
.byte 0xa6
.byte 0xf3
.byte 0xec
.byte 0x97
.byte 0x7f
.byte 0x9b
.byte 0xf6
.byte 0x94
.byte 0x9a
.byte 0xfc
.byte 0x83
.byte 0x68
.byte 0x27
.byte 0xcb
.byte 0xa0
.byte 0xa0
.byte 0x9f
.byte 0x6b
.byte 0x6f
.byte 0xde
.byte 0x52
.byte 0xcd
.byte 0xe2
.byte 0xcd
.byte 0xff
.byte 0x31
.byte 0x80
