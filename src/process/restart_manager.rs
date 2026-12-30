//! Read-only, point-in-time file-holder lookup. Call on a worker thread.

use std::io;
use std::path::{Component, Path, Prefix};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_MORE_DATA, ERROR_SHARING_VIOLATION, ERROR_SUCCESS,
};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};

use crate::util::{filetime_to_u64, from_wide, wide_os, FileTime};

pub struct Holder {
    pub pid: u32,
    pub create_time: FileTime,
    pub name: String,
}

pub fn file_path(input: &str) -> Option<&str> {
    let path = input.trim_matches([' ', '\t']);
    let path = path
        .strip_prefix('"')
        .and_then(|p| p.strip_suffix('"'))
        .unwrap_or(input);
    let parsed = Path::new(path);
    let file_prefix = matches!(
        parsed.components().next(),
        Some(Component::Prefix(p))
            if matches!(p.kind(), Prefix::Disk(_) | Prefix::UNC(..) |
                Prefix::VerbatimDisk(_) | Prefix::VerbatimUNC(..))
    );
    if path.contains(['\0', '"']) || !parsed.is_absolute() || !file_prefix {
        return None;
    }
    Some(path)
}

struct Session(u32);

impl Drop for Session {
    fn drop(&mut self) {
        unsafe { RmEndSession(self.0) };
    }
}

#[derive(Debug)]
pub enum LookupError {
    InvalidPath,
    NotAFile,
    NotFound,
    AccessDenied,
    Os(Operation, io::Error),
    ListChanged,
}

#[derive(Debug)]
pub enum Operation {
    CheckPath,
    StartSession,
    RegisterFile,
    ListHolders,
}

fn lookup_error(operation: Operation, error: io::Error) -> LookupError {
    match error.kind() {
        io::ErrorKind::PermissionDenied => LookupError::AccessDenied,
        io::ErrorKind::NotFound => LookupError::NotFound,
        _ => LookupError::Os(operation, error),
    }
}

fn check(operation: Operation, status: u32) -> Result<(), LookupError> {
    match status {
        ERROR_SUCCESS => Ok(()),
        ERROR_ACCESS_DENIED => Err(LookupError::AccessDenied),
        _ => Err(LookupError::Os(
            operation,
            io::Error::from_raw_os_error(status as i32),
        )),
    }
}

pub fn holders(path: impl AsRef<Path>) -> Result<Vec<Holder>, LookupError> {
    let path = path.as_ref();
    if !path.is_absolute() {
        return Err(LookupError::InvalidPath);
    }
    match std::fs::metadata(path) {
        Ok(meta) if !meta.is_file() => return Err(LookupError::NotAFile),
        // An exclusive open must not prevent us from asking Restart Manager who holds it.
        Err(e) if e.raw_os_error() != Some(ERROR_SHARING_VIOLATION as i32) => {
            return Err(lookup_error(Operation::CheckPath, e));
        }
        _ => {}
    }
    let mut handle = 0;
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    check(Operation::StartSession, unsafe {
        RmStartSession(&mut handle, 0, key.as_mut_ptr())
    })?;
    let session = Session(handle);
    let path = wide_os(path.as_os_str());
    check(Operation::RegisterFile, unsafe {
        RmRegisterResources(session.0, 1, &path.as_ptr(), 0, null(), 0, null())
    })?;

    let mut entries: Vec<RM_PROCESS_INFO> = Vec::new();
    // The holder count can grow between sizing and filling. Bound retries under churn.
    for attempt in 0..4 {
        let (mut needed, mut count, mut reboot_reasons) = (0, entries.len() as u32, 0);
        let buffer = if entries.is_empty() {
            null_mut()
        } else {
            entries.as_mut_ptr()
        };
        let status = unsafe {
            RmGetList(
                session.0,
                &mut needed,
                &mut count,
                buffer,
                &mut reboot_reasons,
            )
        };
        if status == ERROR_MORE_DATA {
            if attempt < 3 {
                entries.resize(needed as usize, RM_PROCESS_INFO::default());
            }
            continue;
        }
        check(Operation::ListHolders, status)?;
        entries.truncate(count as usize);
        let mut holders: Vec<_> = entries
            .into_iter()
            .map(|entry| {
                let mut name = from_wide(&entry.strAppName);
                if name.is_empty() {
                    name = from_wide(&entry.strServiceShortName);
                }
                Holder {
                    pid: entry.Process.dwProcessId,
                    create_time: filetime_to_u64(&entry.Process.ProcessStartTime),
                    name,
                }
            })
            .collect();
        holders.sort_by_key(|h| (h.pid, h.create_time));
        return Ok(holders);
    }
    Err(LookupError::ListChanged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_copied_absolute_file_paths_without_changing_their_spelling() {
        assert_eq!(
            file_path(r#"  "C:\Program Files\app.exe" "#),
            Some(r"C:\Program Files\app.exe")
        );
        assert_eq!(file_path(r"\\server\share\a"), Some(r"\\server\share\a"));
        assert_eq!(file_path(r"\\?\C:\a"), Some(r"\\?\C:\a"));
        for path in ["", "a.txt", r"C:a.txt", r"\a.txt", r"\\.\NUL", "C:\\a\0b"] {
            assert!(file_path(path).is_none(), "{path:?}");
        }
    }

    #[test]
    fn distinguishes_access_denial_from_other_lookup_failures() {
        assert!(matches!(
            check(Operation::RegisterFile, ERROR_ACCESS_DENIED),
            Err(LookupError::AccessDenied)
        ));
        assert!(matches!(
            lookup_error(Operation::CheckPath, io::ErrorKind::NotFound.into()),
            LookupError::NotFound
        ));
    }

    #[test]
    #[ignore = "requires a Windows session with Restart Manager access"]
    fn restart_manager_reports_the_running_executable() {
        let exe = std::env::current_exe().unwrap();
        let pid = std::process::id();
        let process = super::super::query::open_limited(pid).unwrap();
        let create_time = super::super::query::create_time_of(&process).unwrap();
        let found = holders(exe.to_str().unwrap()).unwrap();
        assert!(found
            .iter()
            .any(|h| (h.pid, h.create_time) == (pid, create_time)));
    }
}

#[test]
fn pr2b_native_trailing_space_is_filename_data() {
    let path = "C:\\fin\u{a0}";
    assert_eq!(file_path(path), Some(path));
    assert_eq!(file_path(&format!("\"{path}\"")), Some(path));
}
