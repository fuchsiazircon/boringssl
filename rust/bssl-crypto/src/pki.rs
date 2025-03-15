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

//! Web PKI Certificate verification.

use crate::FfiSlice;
use alloc::vec::Vec;

/// Doc
pub enum KeyPurpose {
    /// Doc
    AnyEKU,
    /// Doc
    ServerAuth,
    /// Doc
    ClientAuth,
    /// Doc
    ServerAuthStrict,
    /// Doc
    ClientAuthStrict,
    /// Doc
    ServerAuthStrictLeaf,
    /// Doc
    ClientAuthStrictLeaf,
}

/// Doc
pub fn verify_certificate(
    key_purpose: KeyPurpose,
    leaf_cert: &[u8],
    intermediates: &[&[u8]],
) -> bool {
    let intermediate_lens = intermediates
        .iter()
        .map(|i| i.len())
        .collect::<Vec<usize>>();

    // Safety: certificate_verify is called with valid buffers with corresponding
    // pointer and length.
    unsafe {
        bssl_sys::certificate_verify(
            get_key_purpose(key_purpose),
            leaf_cert.as_ffi_ptr(),
            leaf_cert.len(),
            intermediates.as_ptr() as *mut _,
            intermediate_lens.as_slice().as_ptr(),
            intermediates.len(),
        ) == 1
    }
}

fn get_key_purpose(purpose: KeyPurpose) -> bssl_sys::KeyPurpose {
    match purpose {
        KeyPurpose::AnyEKU => bssl_sys::KeyPurpose_ANY_EKU,
        KeyPurpose::ServerAuth => bssl_sys::KeyPurpose_SERVER_AUTH,
        KeyPurpose::ClientAuth => bssl_sys::KeyPurpose_CLIENT_AUTH,
        KeyPurpose::ServerAuthStrict => bssl_sys::KeyPurpose_SERVER_AUTH_STRICT,
        KeyPurpose::ClientAuthStrict => bssl_sys::KeyPurpose_CLIENT_AUTH_STRICT,
        KeyPurpose::ServerAuthStrictLeaf => bssl_sys::KeyPurpose_SERVER_AUTH_STRICT_LEAF,
        KeyPurpose::ClientAuthStrictLeaf => bssl_sys::KeyPurpose_CLIENT_AUTH_STRICT_LEAF,
    }
}

#[cfg(test)]
mod test {
    use crate::pki;
    use std::fs;

    #[test]
    fn certificate_verify_succeeds() {
        let leaf_cert =
            fs::read_to_string("../../pki/testdata/verify_unittest/google-leaf.der").unwrap();
        let intermediate1 =
            fs::read_to_string("../../pki/testdata/verify_unittest/google-intermediate1.der")
                .unwrap();
        let intermediate2 =
            fs::read_to_string("../../pki/testdata/verify_unittest/google-intermediate2.der")
                .unwrap();

        assert!(pki::verify_certificate(
            pki::KeyPurpose::ServerAuth,
            leaf_cert.as_bytes(),
            &[intermediate1.as_bytes(), intermediate2.as_bytes()]
        ))
    }
}
