	.text
	.p2align	4                               # -- Begin function __cxx_global_var_init
	.type	__cxx_global_var_init,@function
__cxx_global_var_init:                  # @__cxx_global_var_init
	.loc	0 0 0                           # third_party/openssl/boringssl/src/crypto/fipsmodule/bcm.cc:0:0
	.cfi_startproc
# %bb.0:
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset %rbp, -16
	movq	%rsp, %rbp
	.cfi_def_cfa_register %rbp
.Ltmp4859_BCM_1:

	.loc	51 88 1 prologue_end            # third_party/openssl/boringssl/src/crypto/fipsmodule/ec/ec_key.cc.inc:88:1
	leaq	_ZL18g_ec_ex_data_class(%rip), %rdi
	callq	_ZN20CRYPTO_EX_DATA_CLASSC2Ev@PLT
	.loc	51 88 1 epilogue_begin is_stmt 0 # third_party/openssl/boringssl/src/crypto/fipsmodule/ec/ec_key.cc.inc:88:1
	popq	%rbp
	.cfi_def_cfa %rsp, 8
	retq
	.size	__cxx_global_var_init, .Lfunc_end598-__cxx_global_var_init
	.cfi_endproc
                                        # -- End function

.section	.text,"axG",@progbits,_ZN20CRYPTO_EX_DATA_CLASSC2Ev,comdat,unique,17
	.weak	_ZN20CRYPTO_EX_DATA_CLASSC2Ev   # -- Begin function _ZN20CRYPTO_EX_DATA_CLASSC2Ev
	.p2align	4
	.type	_ZN20CRYPTO_EX_DATA_CLASSC2Ev,@function
_ZN20CRYPTO_EX_DATA_CLASSC2Ev:          # @_ZN20CRYPTO_EX_DATA_CLASSC2Ev
