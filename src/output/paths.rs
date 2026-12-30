//! File destinations reserved by the CLI, including files not opened until shutdown.
use std::fs::{self, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
};

#[derive(PartialEq, Eq)]
struct FileId(u32, u32, u32);

fn file_id(path: &Path) -> io::Result<Option<FileId>> {
    // Metadata-only: a log need not grant its writer read access to the data.
    let file = match OpenOptions::new().access_mode(0).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(FileId(
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    )))
}

struct Entry {
    path: PathBuf,
    normalized: PathBuf,
    id: Option<FileId>,
}

impl Entry {
    fn new(path: &Path) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        // Resolve parent junctions even for a not-yet-created --summary.
        let normalized = match (path.parent(), path.file_name()) {
            (Some(parent), Some(file)) => fs::canonicalize(parent)
                .map(|p| p.join(file))
                .unwrap_or_else(|_| path.clone()),
            _ => path.clone(),
        };
        let id = file_id(&path)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        Ok(Self {
            path,
            normalized,
            id,
        })
    }

    fn overlaps(&self, other: &Self) -> bool {
        (self.id.is_some() && self.id == other.id)
            || self
                .normalized
                .as_os_str()
                .eq_ignore_ascii_case(&other.normalized)
            || self
                .normalized
                .to_str()
                .zip(other.normalized.to_str())
                .is_some_and(|(a, b)| a.to_uppercase() == b.to_uppercase())
    }
}

#[derive(Default)]
pub struct Reservations(Vec<Entry>);

impl Reservations {
    pub fn new<'a>(paths: impl IntoIterator<Item = &'a PathBuf>) -> io::Result<Self> {
        let mut reserved = Self::default();
        for path in paths {
            let entry = Entry::new(path)?;
            reserved.check(&entry)?;
            reserved.0.push(entry);
        }
        Ok(reserved)
    }

    fn check(&self, candidate: &Entry) -> io::Result<()> {
        for dest in &self.0 {
            if dest.overlaps(candidate) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "{} conflicts with reserved output {}",
                        candidate.path.display(),
                        dest.path.display()
                    ),
                ));
            }
        }
        Ok(())
    }

    pub fn check_export(&self, path: &Path) -> io::Result<()> {
        let candidate = Entry::new(path)?;
        // Check the identity retained at startup (even if the log was renamed),
        // and the current file at each reserved name.
        self.check(&candidate)?;
        Self::new(self.0.iter().map(|e| &e.path))?.check(&candidate)
    }
}
