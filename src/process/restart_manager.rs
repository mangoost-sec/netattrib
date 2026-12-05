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

use crate::util::{filetime_to_u64, from_wide, wide, FileTime};

pub struct Holder {
    pub pid: u32,
    pub create_time: FileTime,
    pub name: String,
}

pub fn file_path(input: &str) -> Result<&str, &'static str> {
    let path = input.trim();
    let path = path
        .strip_prefix('"')
        .and_then(|p| p.strip_suffix('"'))
        .unwrap_or(path);
    let parsed = Path::new(path);
    let file_prefix = matches!(
        parsed.components().next(),
        Some(Component::Prefix(p))
            if matches!(p.kind(), Prefix::Disk(_) | Prefix::UNC(..) |
                Prefix::VerbatimDisk(_) | Prefix::VerbatimUNC(..))
    );
    if path.contains(['\0', '"']) || !parsed.is_absolute() || !file_prefix {
        return Err("Enter a full Windows file path.");
    }
    Ok(path)
}

struct Session(u32);

impl Drop for Session {
    fn drop(&mut self) {
        unsafe { RmEndSession(self.0) };
    }
}

fn lookup_error(operation: &str, error: io::Error) -> String {
    match error.kind() {
        io::ErrorKind::PermissionDenied => format!("Access denied ({operation})."),
        io::ErrorKind::NotFound => "File not found.".into(),
        _ => format!("{operation}: {error}"),
    }
}

fn check(operation: &str, status: u32) -> Result<(), String> {
    match status {
        ERROR_SUCCESS => Ok(()),
        ERROR_ACCESS_DENIED => Err(format!("Access denied ({operation}).")),
        _ => Err(format!(
            "{operation}: {}",
            io::Error::from_raw_os_error(status as i32)
        )),
    }
}

pub fn holders(path: &str) -> Result<Vec<Holder>, String> {
    let path = file_path(path)?;
    match std::fs::metadata(path) {
        Ok(meta) if !meta.is_file() => return Err("The path is not a file.".into()),
        // An exclusive open must not prevent us from asking Restart Manager who holds it.
        Err(e) if e.raw_os_error() != Some(ERROR_SHARING_VIOLATION as i32) => {
            return Err(lookup_error("Checking file path", e));
        }
        _ => {}
    }
    let mut handle = 0;
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    check("Starting Restart Manager", unsafe {
        RmStartSession(&mut handle, 0, key.as_mut_ptr())
    })?;
    let session = Session(handle);
    let path = wide(path);
    check("Registering file", unsafe {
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
        check("Listing Restart Manager holders", status)?;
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
    Err("Restart Manager's holder list kept changing. Try again.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_copied_absolute_file_paths_without_changing_their_spelling() {
        assert_eq!(
            file_path(r#"  "C:\Program Files\app.exe" "#),
            Ok(r"C:\Program Files\app.exe")
        );
        assert_eq!(file_path(r"\\server\share\a"), Ok(r"\\server\share\a"));
        assert_eq!(file_path(r"\\?\C:\a"), Ok(r"\\?\C:\a"));
        for path in ["", "a.txt", r"C:a.txt", r"\a.txt", r"\\.\NUL", "C:\\a\0b"] {
            assert!(file_path(path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn distinguishes_access_denial_from_other_lookup_failures() {
        assert_eq!(
            check("Registering file", ERROR_ACCESS_DENIED),
            Err("Access denied (Registering file).".into())
        );
        assert_eq!(
            lookup_error("Checking file path", io::ErrorKind::NotFound.into()),
            "File not found."
        );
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
