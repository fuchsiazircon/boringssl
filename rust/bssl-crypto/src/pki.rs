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

/// The key purpose (extended key usage) to check for during verification.
pub enum KeyPurpose {
    /// Any extended key usage.
    AnyEKU,
    /// TLS WWW server authentication.
    ServerAuth,
    /// TLS WWW client authentication.
    ClientAuth,
    /// Strict server authentication requirement.
    ServerAuthStrict,
    /// Strict client authentication requirement.
    ClientAuthStrict,
    /// Strict server authentication requirement on leaf.
    ServerAuthStrictLeaf,
    /// Strict client authentication requirement on leaf.
    ClientAuthStrictLeaf,
}

/// CertificateVerifyOptions contains all the options for a certificate verification.
pub struct CertificateVerifyOptions<'a> {
    key_purpose: KeyPurpose,
    leaf_cert: &'a [u8],
    intermediates: &'a [&'a [u8]],
    roots: &'a [u8],
    time: i64,
}

impl<'a> CertificateVerifyOptions<'a> {
    /// Creates a CertificateVerifyOptions.
    pub fn new(
        leaf_cert: &'a [u8],
        intermediates: &'a [&'a [u8]],
        roots: &'a [u8],
    ) -> Option<CertificateVerifyOptions<'a>> {
        if leaf_cert.is_empty() || roots.is_empty() {
            return None;
        }
        Some(Self {
            key_purpose: KeyPurpose::ServerAuth,
            leaf_cert,
            intermediates,
            roots,
            time: -1,
        })
    }

    /// Sets the key purpose.
    pub fn with_key_purpose(&mut self, key_purpose: KeyPurpose) -> &mut Self {
        self.key_purpose = key_purpose;
        self
    }

    /// Sets the time to validate the chain in POSIX seconds since the POSIX epoch. It
    /// defaults to the current time if not set.
    pub fn with_time(&mut self, time: i64) -> &mut Self {
        self.time = time;
        self
    }
}

/// Verifies `opts.leaf_cert` using the other values in `opts`. It returns true if there
/// is a validated chain from leaf to root, else false.
pub fn certificate_verify(opts: CertificateVerifyOptions) -> bool {
    // Combine intermediate certs into one slice to pass through the C API.
    let mut intermediates: Vec<u8> = Vec::new();
    let mut intermediate_lens: Vec<usize> = Vec::new();
    for i in opts.intermediates {
        intermediates.extend_from_slice(i);
        intermediate_lens.push(i.len());
    }
    let mut intermediate_lens_ptr = core::ptr::null();
    if !intermediate_lens.is_empty() {
        intermediate_lens_ptr = intermediate_lens.as_ptr();
    }

    // Safety: certificate_verify is called with valid buffers with corresponding
    // pointer and length.
    unsafe {
        bssl_sys::certificate_verify(
            get_key_purpose(opts.key_purpose),
            opts.leaf_cert.as_ffi_ptr(),
            opts.leaf_cert.len(),
            intermediates.as_slice().as_ffi_ptr(),
            opts.intermediates.len(),
            intermediate_lens_ptr,
            opts.roots.as_ffi_ptr(),
            opts.roots.len(),
            opts.time,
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
    use std::{fs::File, io::Read};

    fn get_certs() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let path = "../../pki/testdata/verify_unittest/";

        let mut leaf: Vec<u8> = Vec::new();
        let mut f = File::open(path.to_owned() + "google-leaf.der").unwrap();
        f.read_to_end(&mut leaf).unwrap();

        let mut intermediate1: Vec<u8> = Vec::new();
        let mut f = File::open(path.to_owned() + "google-intermediate1.der").unwrap();
        f.read_to_end(&mut intermediate1).unwrap();

        let mut intermediate2: Vec<u8> = Vec::new();
        let mut f = File::open(path.to_owned() + "google-intermediate2.der").unwrap();
        f.read_to_end(&mut intermediate2).unwrap();

        let mut roots: Vec<u8> = Vec::new();
        let mut f = File::open(path.to_owned() + "mozilla_roots.der").unwrap();
        f.read_to_end(&mut roots).unwrap();

        (leaf, intermediate1, intermediate2, roots)
    }

    #[test]
    fn certificate_verify() {
        let (leaf, intermediate1, intermediate2, roots) = get_certs();
        let intermediates = &[intermediate1.as_slice(), intermediate2.as_slice()];
        let mut opts =
            pki::CertificateVerifyOptions::new(leaf.as_slice(), intermediates, roots.as_slice())
                .unwrap();
        opts.with_time(1499727444);
        assert!(pki::certificate_verify(opts));
    }

    #[test]
    fn certificate_verify_fails() {
        let (leaf, _, _, roots) = get_certs();
        let intermediates = &[];
        let opts =
            pki::CertificateVerifyOptions::new(leaf.as_slice(), intermediates, roots.as_slice())
                .unwrap();
        assert!(!pki::certificate_verify(opts));
    }

    #[test]
    fn certificate_verify_with_invalid_time_fails() {
        let (leaf, intermediate1, intermediate2, roots) = get_certs();
        let intermediates = &[intermediate1.as_slice(), intermediate2.as_slice()];
        let opts =
            pki::CertificateVerifyOptions::new(leaf.as_slice(), intermediates, roots.as_slice())
                .unwrap();
        assert!(!pki::certificate_verify(opts));
    }

    #[test]
    fn certificate_verify_with_invalid_key_purpose_fails() {
        let (leaf, intermediate1, intermediate2, roots) = get_certs();
        let intermediates = &[intermediate1.as_slice(), intermediate2.as_slice()];
        let mut opts =
            pki::CertificateVerifyOptions::new(leaf.as_slice(), intermediates, roots.as_slice())
                .unwrap();
        opts.with_key_purpose(pki::KeyPurpose::ClientAuth);
        assert!(!pki::certificate_verify(opts));
    }
}
