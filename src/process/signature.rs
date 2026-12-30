//! Authenticode verification of executable images (WinVerifyTrust), System Informer style.
//!
//! Most Windows binaries carry no embedded signature: they are listed, by hash, in a signed
//! security catalog. A file without an embedded signature is therefore looked up in the
//! catalogs before it is called unsigned; the signer of a catalog-signed file is the catalog's
//! ("Microsoft Windows"). Package origin is not evidence about the file being checked.
//!
//! Verification never touches the network: revocation is not checked, and certificates or CRLs
//! not already cached are not fetched (netattrib must not add traffic of its own).

use std::fs::File;
use std::os::windows::io::AsRawHandle;

use crate::util::{from_wide, wide};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT,
    CERT_E_UNTRUSTEDTESTROOT, CRYPT_E_SECURITY_SETTINGS, ERROR_NOT_FOUND, HANDLE, HWND,
    INVALID_HANDLE_VALUE, TRUST_E_BAD_DIGEST, TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE,
    TRUST_E_SUBJECT_NOT_TRUSTED,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
    WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UICONTEXT_EXECUTE, WTD_UI_NONE,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signature {
    /// A valid signature chaining to a trusted root.
    Signed { signer: String, via: Via },
    /// Both embedded and catalog checks completed and found no signature.
    Unsigned,
    /// A check could not be completed. This is not a negative result.
    Unavailable,
}

/// A positive verification failure (e.g. tampering) is not an operational
/// failure. Keep the existing diagnostic and warning separate from the verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invalid {
    pub reason: &'static str,
    pub signer: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verification(pub Result<Signature, Invalid>);

/// Where a valid signature was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// Embedded in the file.
    File,
    /// A security catalog listing the file's hash.
    Catalog,
}

impl Verification {
    pub fn is_untrusted(&self) -> bool {
        matches!(self.0, Ok(Signature::Unsigned) | Err(_))
    }

    pub fn status(&self) -> &'static str {
        match self.0 {
            Ok(Signature::Signed { .. }) => "signed",
            Ok(Signature::Unsigned) => "unsigned",
            Ok(Signature::Unavailable) => "unavailable",
            Err(_) => "invalid",
        }
    }

    pub fn signer(&self) -> Option<&str> {
        match &self.0 {
            Ok(Signature::Signed { signer, .. }) => Some(signer),
            Err(invalid) => invalid.signer.as_deref(),
            _ => None,
        }
    }
}

pub fn verify(path: impl AsRef<std::path::Path>) -> Verification {
    let Ok(file) = File::open(&path) else {
        return Verification(Ok(Signature::Unavailable));
    };
    let h = file.as_raw_handle() as HANDLE;
    let wpath = crate::util::wide_os(path.as_ref().as_os_str());
    let embedded = check_embedded(&wpath, h);
    if embedded.result != TRUST_E_NOSIGNATURE {
        return classify(embedded, Via::File);
    }
    verify_catalogs(|alg| check_catalog(&wpath, h, alg))
}

fn verify_catalogs(
    mut lookup: impl FnMut(&str) -> Result<Option<Outcome>, &'static str>,
) -> Verification {
    // A positive match is sufficient, but a negative needs both hash algorithms.
    let mut verdict = Signature::Unsigned;
    for alg in ["SHA256", "SHA1"] {
        match lookup(alg) {
            Ok(Some(outcome)) => return classify(outcome, Via::Catalog),
            Ok(None) => {}
            Err(_) => verdict = Signature::Unavailable,
        }
    }
    Verification(Ok(verdict))
}

struct Outcome {
    result: i32,
    signer: Option<String>,
}

fn classify(o: Outcome, via: Via) -> Verification {
    let reason = match o.result {
        0 => {
            return Verification(Ok(Signature::Signed {
                signer: o.signer.unwrap_or_else(|| "unknown signer".into()),
                via,
            }))
        }
        TRUST_E_BAD_DIGEST => "the file was modified after it was signed",
        CERT_E_REVOKED => "the signing certificate was revoked",
        CERT_E_EXPIRED => "the signing certificate expired and the signature has no timestamp",
        CERT_E_UNTRUSTEDROOT => "the certificate chain ends in an untrusted root",
        CERT_E_UNTRUSTEDTESTROOT => "signed with a test certificate",
        CERT_E_CHAINING => "the certificate chain is incomplete",
        TRUST_E_EXPLICIT_DISTRUST => "the signer is explicitly distrusted",
        CRYPT_E_SECURITY_SETTINGS => "the signature is blocked by local security policy",
        TRUST_E_SUBJECT_NOT_TRUSTED => "the subject is not trusted",
        _ => return Verification(Ok(Signature::Unavailable)),
    };
    Verification(Err(Invalid {
        reason,
        signer: o.signer,
    }))
}

fn check_embedded(path: &[u16], h: HANDLE) -> Outcome {
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        hFile: h,
        pgKnownSubject: std::ptr::null_mut(),
    };
    run_policy(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut file })
}

/// Only an explicit no-match is negative evidence.
fn check_catalog(path: &[u16], h: HANDLE, alg: &str) -> Result<Option<Outcome>, &'static str> {
    let alg = wide(alg);
    let mut admin: isize = 0;
    let ok = unsafe {
        CryptCATAdminAcquireContext2(
            &mut admin,
            std::ptr::null(),
            alg.as_ptr(),
            std::ptr::null(),
            0,
        )
    };
    if ok == 0 {
        return Err("context");
    }
    struct Admin(isize);
    impl Drop for Admin {
        fn drop(&mut self) {
            unsafe { CryptCATAdminReleaseContext(self.0, 0) };
        }
    }
    let admin = Admin(admin);

    let mut hash = [0u8; 64];
    let mut len = hash.len() as u32;
    if unsafe { CryptCATAdminCalcHashFromFileHandle2(admin.0, h, &mut len, hash.as_mut_ptr(), 0) }
        == 0
    {
        return Err("hash");
    }
    let hash = hash
        .get_mut(..len as usize)
        .filter(|b| !b.is_empty())
        .ok_or("hash")?;
    let cat = unsafe {
        // A stale ERROR_NOT_FOUND is not proof of a negative catalog search.
        windows_sys::Win32::Foundation::SetLastError(0);
        CryptCATAdminEnumCatalogFromHash(admin.0, hash.as_ptr(), len, 0, std::ptr::null_mut())
    };
    if cat == 0 {
        return match crate::win::last_error() {
            ERROR_NOT_FOUND => Ok(None),
            _ => Err("enumeration"),
        };
    }
    let mut info = CATALOG_INFO {
        cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
        wszCatalogFile: [0; 260],
    };
    let have_info = unsafe { CryptCATCatalogInfoFromContext(cat, &mut info, 0) } != 0;
    let outcome = have_info.then(|| {
        // Catalog members are tagged with the upper-case hex of their hash.
        let tag = wide(
            &hash
                .iter()
                .map(|b| format!("{:02X}", b))
                .collect::<String>(),
        );
        let mut member = WINTRUST_CATALOG_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
            pcwszMemberTag: tag.as_ptr(),
            pcwszMemberFilePath: path.as_ptr(),
            hMemberFile: h,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: len,
            pcCatalogContext: std::ptr::null_mut(),
            hCatAdmin: admin.0,
        };
        run_policy(
            WTD_CHOICE_CATALOG,
            WINTRUST_DATA_0 {
                pCatalog: &mut member,
            },
        )
    });
    unsafe { CryptCATAdminReleaseCatalogContext(admin.0, cat, 0) };
    outcome.map(Some).ok_or("info")
}

/// Runs the Authenticode policy on one subject and reads the signer before releasing the
/// verification state.
fn run_policy(choice: u32, subject: WINTRUST_DATA_0) -> Outcome {
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: std::ptr::null_mut(),
        pwszURLReference: std::ptr::null_mut(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        pSignatureSettings: std::ptr::null_mut(),
    };
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // INVALID_HANDLE_VALUE: there is no interactive user to ask.
    let no_ui = INVALID_HANDLE_VALUE as HWND;
    let result = unsafe { WinVerifyTrust(no_ui, &mut action, &mut data as *mut _ as *mut _) };
    let signer = signer_name(data.hWVTStateData);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(no_ui, &mut action, &mut data as *mut _ as *mut _) };
    Outcome { result, signer }
}

/// Simple display name (CN) of the leaf certificate of the first signer.
fn signer_name(state: HANDLE) -> Option<String> {
    if state.is_null() {
        return None;
    }
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
            return None;
        }
        let cert = (*(*sgnr).pasCertChain).pCert;
        if cert.is_null() {
            return None;
        }
        let mut buf = [0u16; 256];
        let n = CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        );
        // n counts the terminating NUL; 1 means an empty name.
        (n > 1).then(|| from_wide(&buf[..n as usize]))
    }
}

#[cfg(test)]
mod bench {
    /// What the GUI's background check costs: every distinct image of the running processes,
    /// verified once each (the enrichment worker caches per path).
    #[test]
    #[ignore]
    fn cost_of_verifying_running_images() {
        use crate::process::query;
        let mut paths: Vec<_> = query::snapshot()
            .unwrap()
            .iter()
            .filter_map(|e| query::image_path(e.pid, query::open_limited(e.pid).as_ref()))
            .collect();
        paths.sort_by_key(|p| crate::util::lower_os(p));
        paths.dedup_by_key(|p| crate::util::lower_os(p));
        let t = std::time::Instant::now();
        let mut counts = std::collections::BTreeMap::new();
        for p in &paths {
            let sig = super::verify(p);
            if sig.is_untrusted() {
                println!("  {sig:?}: {p:?}");
            }
            let kind = sig.status();
            *counts.entry(kind).or_insert(0) += 1;
        }
        let total = t.elapsed();
        println!(
            "{} images in {:?} ({:?}/image): {:?}",
            paths.len(),
            total,
            total / paths.len().max(1) as u32,
            counts
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system32(name: &str) -> String {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{}\System32\{}", root, name)
    }

    #[test]
    fn catalog_signed_windows_binary() {
        // Inbox binaries are signed through the system catalogs.
        let sig = verify(system32("cmd.exe"));
        match &sig.0 {
            Ok(Signature::Signed { signer, .. }) => {
                assert!(signer.contains("Microsoft"), "{signer}")
            }
            other => panic!("cmd.exe: {other:?}"),
        }
        assert!(!sig.is_untrusted());
        assert_eq!(sig.status(), "signed");
    }

    #[test]
    fn unsigned_and_missing_files() {
        // The test binary cargo just linked carries no signature and is in no catalog.
        let me = std::env::current_exe().unwrap();
        let sig = verify(&me);
        assert_eq!(sig.0, Ok(Signature::Unsigned));
        assert!(sig.is_untrusted() && sig.signer().is_none());
        assert_eq!(
            verify(r"C:\definitely\not\here.exe").0,
            Ok(Signature::Unavailable)
        );
    }

    /// An embedded-signed binary verifies; the same file with one byte changed does not.
    #[test]
    fn tampered_copy_is_invalid() {
        let candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Windows Defender\MpCmdRun.exe",
        ];
        let Some((path, signer)) = candidates.iter().find_map(|p| match verify(p).0 {
            Ok(Signature::Signed {
                signer,
                via: Via::File,
            }) => Some((*p, signer)),
            _ => None,
        }) else {
            eprintln!("no embedded-signed candidate on this machine; skipped");
            return;
        };
        let mut bytes = std::fs::read(path).unwrap();
        // A quarter in: inside the code, well clear of the headers and the signature blob at
        // the end of the file.
        let at = bytes.len() / 4;
        bytes[at] ^= 0xff;
        let dir = std::env::temp_dir().join(format!("netattrib-sigtest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("tampered.exe");
        std::fs::write(&copy, &bytes).unwrap();
        let sig = verify(&copy);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            sig.0,
            Err(Invalid {
                reason: "the file was modified after it was signed",
                signer: Some(signer),
            })
        );
    }
}

#[cfg(test)]
mod evidence_tests {
    use super::*;

    #[test]
    fn catalog_operational_errors_are_not_negative_evidence() {
        for failure in ["context", "hash", "enumeration", "info"] {
            for failed_alg in ["SHA256", "SHA1"] {
                let sig = verify_catalogs(|alg| {
                    if alg == failed_alg {
                        Err(failure)
                    } else {
                        Ok(None)
                    }
                });
                assert_eq!(sig.status(), "unavailable");
                assert!(!sig.is_untrusted());
                assert_eq!(sig.signer(), None);
            }
        }
        assert_eq!(verify_catalogs(|_| Ok(None)).status(), "unsigned");
        let verified = verify_catalogs(|alg| {
            if alg == "SHA256" {
                Err("context")
            } else {
                Ok(Some(Outcome {
                    result: 0,
                    signer: None,
                }))
            }
        });
        assert_eq!(verified.status(), "signed");
    }

    #[test]
    fn windowsapps_component_is_not_a_file_signature() {
        let temp =
            std::env::temp_dir().join(format!("netattrib-not-package-{}", std::process::id()));
        let path = temp.join(r"WindowsApps\Example_1.0.0.0_x64__publisher\unsigned.exe");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
        let sig = verify(path.to_str().unwrap());
        std::fs::remove_dir_all(temp).unwrap();
        assert_eq!(sig.status(), "unsigned");
    }
}
