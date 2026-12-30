//! SHA-256 of executable images via Windows CNG (BCrypt): FIPS-validated, no extra crates.

use std::fs::File;
use std::io::Read;

use windows_sys::core::w;
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
    BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE,
};

pub struct Sha256Provider(BCRYPT_ALG_HANDLE);

fn opened<T>(st: i32, h: BCRYPT_ALG_HANDLE, own: impl FnOnce(BCRYPT_ALG_HANDLE) -> T) -> Option<T> {
    (st >= 0).then(|| own(h))
}

impl Sha256Provider {
    pub fn open() -> Option<Self> {
        let mut h: BCRYPT_ALG_HANDLE = std::ptr::null_mut();
        let st = unsafe { BCryptOpenAlgorithmProvider(&mut h, w!("SHA256"), std::ptr::null(), 0) };
        opened(st, h, Sha256Provider)
    }

    pub fn hash_reader(&self, r: impl Read) -> std::io::Result<String> {
        self.hash_reader_with(r, |hh, data| unsafe {
            BCryptHashData(hh, data.as_ptr(), data.len() as u32, 0)
        })
    }

    fn hash_reader_with(
        &self,
        mut r: impl Read,
        mut update: impl FnMut(BCRYPT_HASH_HANDLE, &[u8]) -> i32,
    ) -> std::io::Result<String> {
        let mut hh: BCRYPT_HASH_HANDLE = std::ptr::null_mut();
        let st = unsafe {
            BCryptCreateHash(
                self.0,
                &mut hh,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                0,
                0,
            )
        };
        if st < 0 {
            return Err(std::io::Error::other(format!(
                "BCryptCreateHash 0x{:08X}",
                st as u32
            )));
        }
        struct Guard(BCRYPT_HASH_HANDLE);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe { BCryptDestroyHash(self.0) };
            }
        }
        let _g = Guard(hh);
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                break;
            }
            // A safe Read implementation can report more than it was given.
            let data = buf.get(..n).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "read exceeded hash buffer")
            })?;
            let st = update(hh, data);
            if st < 0 {
                return Err(std::io::Error::other(format!(
                    "BCryptHashData 0x{:08X}",
                    st as u32
                )));
            }
        }
        let mut digest = [0u8; 32];
        let st = unsafe { BCryptFinishHash(hh, digest.as_mut_ptr(), 32, 0) };
        if st < 0 {
            return Err(std::io::Error::other(format!(
                "BCryptFinishHash 0x{:08X}",
                st as u32
            )));
        }
        Ok(digest.iter().map(|b| format!("{:02x}", b)).collect())
    }

    pub fn hash_file(&self, path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
        self.hash_reader(File::open(path)?)
    }
}

impl Drop for Sha256Provider {
    fn drop(&mut self) {
        unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_read_never_reaches_bcrypt_hash_data() {
        struct Oversized;
        impl Read for Oversized {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                Ok(buf.len() + 1)
            }
        }
        let p = Sha256Provider::open().unwrap();
        let mut calls = 0;
        let error = p
            .hash_reader_with(Oversized, |_, _| {
                calls += 1;
                -1 // Do not dereference an invalid span, even on regression.
            })
            .unwrap_err();
        assert_eq!(calls, 0);
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn known_vectors() {
        let p = Sha256Provider::open().unwrap();
        assert_eq!(
            p.hash_reader(&b""[..]).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            p.hash_reader(&b"abc"[..]).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

#[test]
fn pr2b_failed_open_does_not_close() {
    struct Fake<'a>(&'a std::cell::Cell<u32>);
    impl Drop for Fake<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1)
        }
    }
    let closes = std::cell::Cell::new(0);
    drop(opened(-1, std::ptr::null_mut(), |_| Fake(&closes)));
    assert_eq!(closes.get(), 0);
}
#[test]
fn pr4b_distinct_wide_files() {
    use std::os::windows::ffi::OsStringExt;
    let dir = std::env::temp_dir().join(format!("netattrib-wide-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let a = dir.join(std::ffi::OsString::from_wide(&[97, 0xd801]));
    let b = dir.join("a\u{fffd}");
    std::fs::write(&a, b"one").unwrap();
    std::fs::write(&b, b"two").unwrap();
    let provider = Sha256Provider::open().unwrap();
    let one = provider.hash_file(&a);
    let two = provider.hash_file(&b);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_ne!(one.unwrap(), two.unwrap());
}
