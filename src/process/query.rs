//! Process metadata queries.
//!
//! Path resolution is layered so it degrades gracefully across permission boundaries:
//! 1. `QueryFullProcessImageNameW` with `PROCESS_QUERY_LIMITED_INFORMATION` (documented;
//!    works for most processes, including PPL, when elevated).
//! 2. `NtQuerySystemInformation(SystemProcessIdInformation)` - returns the NT image path for
//!    *any* PID without opening a handle, so it also works non-elevated and for protected
//!    processes. The NT path (`\Device\HarddiskVolume3\...`) is mapped back to a DOS path.
//! 3. The short image name from the process snapshot.

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SystemProcessInformation,
};
use windows_sys::Win32::Foundation::{LocalFree, FILETIME, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, TokenUser, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::util::{filetime_to_u64, from_wide, wide, FileTime};
use crate::win::Handle;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};

const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const SYSTEM_PROCESS_ID_INFORMATION: i32 = 88;

#[derive(Debug, Clone)]
pub struct SnapEntry {
    pub pid: u32,
    pub ppid: u32,
    pub create_time: FileTime,
    pub session_id: u32,
    pub name: OsString,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

/// Leading, stable part of `SYSTEM_PROCESS_INFORMATION` (x64 offsets are ABI-frozen).
#[repr(C)]
struct SystemProcessInfo {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeString,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
}

#[repr(C)]
struct SystemProcessIdInfo {
    process_id: usize,
    image_name: UnicodeString,
}

/// Full process list with creation times in one syscall; needs no handles or privileges.
pub fn snapshot() -> std::io::Result<Vec<SnapEntry>> {
    Snapshotter::default().take()
}

/// Reusable snapshot buffer: the kernel output (which includes per-thread records) is
/// megabytes on busy hosts, so repeated polling must not re-allocate and re-zero it.
#[derive(Default)]
pub struct Snapshotter {
    buf: Vec<u64>,
}

impl Snapshotter {
    pub fn take(&mut self) -> std::io::Result<Vec<SnapEntry>> {
        self.take_with(|p, bytes, needed| unsafe {
            NtQuerySystemInformation(SystemProcessInformation, p, bytes, needed)
        })
    }
    fn take_with(
        &mut self,
        mut query: impl FnMut(*mut core::ffi::c_void, u32, &mut u32) -> i32,
    ) -> std::io::Result<Vec<SnapEntry>> {
        if self.buf.is_empty() {
            self.buf.resize(64 * 1024, 0);
        }
        for _ in 0..8 {
            let bytes = (self.buf.len() * 8).min(u32::MAX as usize) as u32;
            let mut needed = 0u32;
            let st = query(self.buf.as_mut_ptr().cast(), bytes, &mut needed);
            if st == STATUS_INFO_LENGTH_MISMATCH {
                // Headroom for processes/threads created before the retry.
                let Some(target) = needed
                    .checked_add(needed / 4)
                    .filter(|&n| needed > bytes && n <= 256 * 1024 * 1024)
                else {
                    return Err(std::io::Error::other("invalid process snapshot growth"));
                };
                self.buf.resize((target as usize).div_ceil(8), 0);
                continue;
            }
            if st != 0 {
                return Err(std::io::Error::other(format!(
                    "NtQuerySystemInformation: 0x{:08X}",
                    st as u32
                )));
            }
            return parse_snapshot(&self.buf, needed as usize);
        }
        Err(std::io::Error::other("process snapshot retry limit"))
    }
}

// Do not mistake leftover capacity (including records from a prior poll) for
// a complete ownership snapshot when deciding whether to stop stale sessions.
fn parse_snapshot(buf: &[u64], used: usize) -> std::io::Result<Vec<SnapEntry>> {
    let incomplete = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "incomplete process snapshot",
        )
    };
    if used > std::mem::size_of_val(buf) {
        return Err(incomplete());
    }
    let header = std::mem::size_of::<SystemProcessInfo>();
    let base = buf.as_ptr() as *const u8;
    let mut out = Vec::with_capacity(512);
    let mut off = 0usize;
    loop {
        if used.saturating_sub(off) < header
            || !off.is_multiple_of(std::mem::align_of::<SystemProcessInfo>())
        {
            return Err(incomplete());
        }
        let info = unsafe { &*(base.add(off) as *const SystemProcessInfo) };
        let pid = info.unique_process_id as u32;
        let name = if info.image_name.length == 0 {
            if pid == 0 {
                "System Idle Process".into()
            } else {
                OsString::new()
            }
        } else {
            let bytes = info.image_name.length as usize;
            let start = (info.image_name.buffer as usize)
                .checked_sub(base as usize)
                .ok_or_else(incomplete)?;
            if info.image_name.length > info.image_name.maximum_length
                || !bytes.is_multiple_of(2)
                || !start.is_multiple_of(2)
                || !info.image_name.maximum_length.is_multiple_of(2)
                || used.saturating_sub(start) < info.image_name.maximum_length as usize
            {
                return Err(incomplete());
            }
            let s = unsafe { std::slice::from_raw_parts(base.add(start).cast::<u16>(), bytes / 2) };
            OsString::from_wide(s)
        };
        out.push(SnapEntry {
            pid,
            ppid: info.inherited_from_unique_process_id as u32,
            create_time: info.create_time as u64,
            session_id: info.session_id,
            name,
        });
        if info.next_entry_offset == 0 {
            break;
        }
        let next = info.next_entry_offset as usize;
        if next < header {
            return Err(incomplete());
        }
        off = off.checked_add(next).ok_or_else(incomplete)?;
    }
    Ok(out)
}

pub fn open_limited(pid: u32) -> Option<Handle> {
    Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
}

pub fn create_time_of(h: &Handle) -> Option<FileTime> {
    let z = || FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut c, mut e, mut k, mut u) = (z(), z(), z(), z());
    if unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) } == 0 {
        return None;
    }
    Some(filetime_to_u64(&c))
}

pub fn image_path_win32(h: &Handle) -> Option<OsString> {
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) }
        == 0
    {
        return None;
    }
    Some(OsString::from_wide(buf.get(..len as usize)?))
}

/// NT image path for any live PID, no handle required.
pub fn image_path_nt(pid: u32) -> Option<OsString> {
    image_with(pid, |info| unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESS_ID_INFORMATION,
            std::ptr::from_mut(info).cast(),
            std::mem::size_of::<SystemProcessIdInfo>() as u32,
            std::ptr::null_mut(),
        )
    })
}
fn image_with(
    pid: u32,
    mut query: impl FnMut(&mut SystemProcessIdInfo) -> i32,
) -> Option<OsString> {
    let mut cap: usize = 1024;
    for _ in 0..2 {
        let mut buf = vec![0u16; cap];
        let mut info = SystemProcessIdInfo {
            process_id: pid as usize,
            image_name: UnicodeString {
                length: 0,
                maximum_length: (cap * 2) as u16,
                buffer: buf.as_mut_ptr(),
            },
        };
        let st = query(&mut info);
        let image = info.image_name;
        if !image.maximum_length.is_multiple_of(2) {
            return None;
        }
        let required = usize::from(image.maximum_length) / 2;
        if st == STATUS_INFO_LENGTH_MISMATCH && required > cap {
            cap = required;
            continue;
        }
        if st < 0
            || image.length == 0
            || !image.length.is_multiple_of(2)
            || image.length > image.maximum_length
            || required > cap
            || image.buffer != buf.as_mut_ptr()
        {
            return None;
        }
        return Some(OsString::from_wide(
            buf.get(..usize::from(image.length) / 2)?,
        ));
    }
    None
}

/// Best-effort full DOS path for a live PID: documented API first, then the NT fallback.
pub fn image_path(pid: u32, handle: Option<&Handle>) -> Option<OsString> {
    if let Some(h) = handle {
        if let Some(p) = image_path_win32(h) {
            return Some(p);
        }
    }
    image_path_nt(pid).map(|nt| normalize_nt_path(&nt))
}

#[derive(Debug, Clone)]
pub struct UserInfo {
    pub sid: String,
    pub account: Option<String>,
}

pub type Accounts = HashMap<String, (Instant, Option<String>)>;

/// Owner of the process token. Requires `PROCESS_QUERY_LIMITED_INFORMATION` + `TOKEN_QUERY`;
/// typically fails non-elevated for SYSTEM/service processes (reported as unknown).
pub fn token_user(h: &Handle, account_cache: &mut Accounts) -> Option<UserInfo> {
    let mut tok: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(h.0, TOKEN_QUERY, &mut tok) } == 0 {
        return None;
    }
    let tok = Handle::new(tok)?;
    let mut buf = vec![0u64; 64];
    let mut ret = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            tok.0,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            (buf.len() * 8) as u32,
            &mut ret,
        )
    };
    if ok == 0 {
        return None;
    }
    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let psid = tu.User.Sid;
    let mut sid_str: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(psid, &mut sid_str) } == 0 {
        return None;
    }
    // ConvertSidToStringSidW owns a separate LocalAlloc string, not part of buf.
    let sid = unsafe {
        crate::util::from_wide_ptr(
            sid_str,
            windows_sys::Win32::System::Memory::LocalSize(sid_str.cast()) / 2,
        )
    };
    unsafe { LocalFree(sid_str as *mut _) };
    let sid = sid?;
    let account = if let Some((_, a)) = account_cache
        .get(&sid)
        .filter(|(until, _)| *until > Instant::now())
    {
        a.clone()
    } else {
        let a = lookup_account(psid);
        super::enrich::trim_cache(account_cache, |v| v.0);
        account_cache.insert(
            sid.clone(),
            (
                Instant::now() + Duration::from_secs(if a.is_some() { 900 } else { 5 }),
                a.clone(),
            ),
        );
        a
    };
    Some(UserInfo { sid, account })
}

fn lookup_account(psid: *mut core::ffi::c_void) -> Option<String> {
    let mut name = vec![0u16; 256];
    let mut domain = vec![0u16; 256];
    let (mut n, mut d, mut use_) = (name.len() as u32, domain.len() as u32, 0i32);
    let ok = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            psid,
            name.as_mut_ptr(),
            &mut n,
            domain.as_mut_ptr(),
            &mut d,
            &mut use_,
        )
    };
    if ok == 0 {
        return None;
    }
    let (name, domain) = (from_wide(&name), from_wide(&domain));
    Some(if domain.is_empty() {
        name
    } else {
        format!("{}\\{}", domain, name)
    })
}

/// `\Device\HarddiskVolumeN` -> `C:` mapping, refreshed lazily when a lookup misses
/// (new volume mounted) at most every 30 s.
struct DeviceMap {
    entries: Vec<(String, String)>,
    loaded: Instant,
}

fn load_device_map() -> DeviceMap {
    let mut entries = Vec::new();
    let mut target = vec![0u16; 1024];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let n = unsafe {
            QueryDosDeviceW(
                wide(&drive).as_ptr(),
                target.as_mut_ptr(),
                target.len() as u32,
            )
        };
        if n == 0 {
            continue;
        }
        let Ok(dev) = String::from_utf16(
            &target[..target.iter().position(|&x| x == 0).unwrap_or(target.len())],
        ) else {
            continue;
        };
        if !dev.is_empty() {
            entries.push((dev.to_lowercase(), drive));
        }
    }
    // Longest device names first so `\Device\HarddiskVolume1` never shadows `...Volume10`.
    entries.sort_by_key(|e| std::cmp::Reverse(e.0.len()));
    DeviceMap {
        entries,
        loaded: Instant::now(),
    }
}

fn device_map() -> &'static RwLock<DeviceMap> {
    static MAP: OnceLock<RwLock<DeviceMap>> = OnceLock::new();
    MAP.get_or_init(|| RwLock::new(load_device_map()))
}

fn map_device(nt: &str, map: &DeviceMap) -> Option<String> {
    let lc = nt.to_lowercase();
    for (dev, drive) in &map.entries {
        if lc.starts_with(dev.as_str()) && lc.as_bytes().get(dev.len()) == Some(&b'\\') {
            // Lowercasing may change UTF-8 length (e.g. K -> k). Separators are
            // invariant; take the matching component boundary from the original.
            let (end, _) = nt.match_indices('\\').nth(dev.matches('\\').count())?;
            return Some(format!("{}{}", drive, nt.get(end..)?));
        }
    }
    None
}

/// Converts kernel image paths into user-facing DOS paths.
pub fn normalize_nt_path(nt: impl AsRef<OsStr>) -> OsString {
    let nt = nt.as_ref();
    if let Some(s) = nt.to_str() {
        return normalize_unicode(s).into();
    }
    // Map only a representable directory prefix. Never substitute U+FFFD for
    // a filename or send display text back to the file system.
    let wide: Vec<_> = nt.encode_wide().collect();
    let mut end = 0;
    for unit in char::decode_utf16(wide.iter().copied()) {
        match unit {
            Ok(c) => end += c.len_utf16(),
            Err(_) => break,
        }
    }
    let prefix = OsString::from_wide(&wide[..end]);
    let mut result = OsString::from(normalize_unicode(prefix.to_str().unwrap()));
    result.push(OsString::from_wide(&wide[end..]));
    result
}
fn normalize_unicode(nt: &str) -> String {
    if let Some(rest) = nt.strip_prefix("\\??\\") {
        if rest
            .get(..4)
            .is_some_and(|s| s.eq_ignore_ascii_case("UNC\\"))
        {
            return format!(r"\\{}", &rest[4..]);
        }
        if std::path::Path::new(rest).is_absolute() {
            return rest.to_string();
        }
        return format!(r"\\?\{rest}");
    }
    let starts = |prefix: &str| {
        nt.get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
    };
    if starts("\\systemroot\\") {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        return format!("{}{}", root, &nt["\\SystemRoot".len()..]);
    }
    if starts("\\device\\mup\\") {
        return format!("\\\\{}", &nt["\\Device\\Mup\\".len()..]);
    }
    if !starts("\\device\\") {
        return nt.to_string();
    }
    if let Some(m) = crate::console::capture_lock(device_map().read()) {
        if let Some(p) = map_device(nt, &m) {
            return p;
        }
    } else {
        return String::new();
    }
    let Some(mut m) = crate::console::capture_lock(device_map().write()) else {
        return String::new();
    };
    if m.loaded.elapsed() > Duration::from_secs(30) {
        *m = load_device_map();
    }
    if let Some(p) = map_device(nt, &m) {
        return p;
    }
    nt.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_process_list_is_not_a_complete_ownership_snapshot() {
        let mut buf = [0u64; 32];
        let header = std::mem::size_of::<SystemProcessInfo>();
        assert!(parse_snapshot(&buf, header - 1).is_err());
        buf[0] = header as u64; // a second record is declared, but was not returned
        assert!(parse_snapshot(&buf, header).is_err());
        buf[0] = 1;
        assert!(parse_snapshot(&buf, 2 * header).is_err());
    }

    #[test]
    fn snapshot_contains_self() {
        let snap = snapshot().expect("snapshot");
        let me = std::process::id();
        let entry = snap.iter().find(|e| e.pid == me).expect("own pid present");
        assert!(entry.create_time > 0);
        assert!(snap.iter().any(|e| e.pid == 4), "System process present");
    }

    #[test]
    fn nt_path_roundtrip_for_self() {
        let me = std::process::id();
        let nt = image_path_nt(me).expect("nt path");
        assert!(nt.to_string_lossy().starts_with("\\Device\\"), "{nt:?}");
        let dos = normalize_nt_path(&nt);
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            crate::util::lower_os(&dos),
            crate::util::lower_os(exe.as_os_str())
        );
        let h = open_limited(me).unwrap();
        assert_eq!(
            crate::util::lower_os(&image_path_win32(&h).unwrap()),
            crate::util::lower_os(&dos)
        );
    }

    #[test]
    fn own_token_user() {
        let h = open_limited(std::process::id()).unwrap();
        let mut cache = HashMap::new();
        let u = token_user(&h, &mut cache).expect("own token readable");
        assert!(u.sid.starts_with("S-1-"));
        assert!(u.account.is_some());
    }

    #[test]
    fn device_prefix_uses_original_component_boundaries() {
        let map = DeviceMap {
            entries: vec![(r"\Device\TestK".to_lowercase(), "X:".into())],
            loaded: Instant::now(),
        };
        for path in [r"\Device\TestK\A.exe", r"\Device\TestK\A.exe"] {
            assert_eq!(map_device(path, &map).as_deref(), Some(r"X:\A.exe"));
        }
        assert_eq!(map_device(r"\Device\TestK2\A.exe", &map), None);
    }

    #[test]
    fn nt_prefixes() {
        assert_eq!(normalize_nt_path("\\??\\C:\\x\\y.exe"), "C:\\x\\y.exe");
        assert_eq!(
            normalize_nt_path("\\Device\\Mup\\srv\\share\\a.exe"),
            "\\\\srv\\share\\a.exe"
        );
        assert_eq!(normalize_nt_path("Registry"), "Registry");
    }
}

#[cfg(test)]
mod bench {
    #[test]
    #[ignore]
    fn cost_of_poll_primitives() {
        let t = std::time::Instant::now();
        for _ in 0..50 {
            let _ = super::snapshot().unwrap();
        }
        println!("snapshot (fresh buffer): {:?}/call", t.elapsed() / 50);
        let mut s = super::Snapshotter::default();
        let t = std::time::Instant::now();
        for _ in 0..50 {
            let _ = s.take().unwrap();
        }
        println!("snapshot (reused buffer): {:?}/call", t.elapsed() / 50);
        let mut h = crate::capture::iphlp::IpHelper::default();
        let mut rows = Vec::new();
        let t = std::time::Instant::now();
        for _ in 0..50 {
            h.tcp(&mut rows).unwrap();
        }
        println!(
            "tcp tables: {:?}/call ({} rows)",
            t.elapsed() / 50,
            rows.len()
        );
    }
}

#[test]
fn pr2b_nt_retry_progress() {
    for need in [0, 8, 524288] {
        let mut calls = 0;
        let result = Snapshotter::default().take_with(|_, _, n| {
            calls += 1;
            *n = need;
            if calls == 1 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                -1
            }
        });
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }
}
#[test]
fn pr2b_maximum_even_nt_image_and_invalid_length() {
    let mut calls = 0;
    image_with(5, |i| {
        calls += 1;
        if calls == 1 {
            i.image_name.maximum_length = 65534;
            STATUS_INFO_LENGTH_MISMATCH
        } else {
            assert_eq!(i.image_name.maximum_length, 65534);
            -1
        }
    });
    assert_eq!(calls, 2);
    for len in [3, 2050] {
        assert!(image_with(5, |i| {
            i.image_name.length = len;
            0
        })
        .is_none());
    }
}
#[test]
fn pr2b_name_storage_within_returned_snapshot() {
    let mut buf = [0u64; 32];
    let base = buf.as_mut_ptr();
    let info = unsafe { &mut *base.cast::<SystemProcessInfo>() };
    info.image_name = UnicodeString {
        length: 2,
        maximum_length: 8,
        buffer: base.wrapping_add(20).cast(),
    };
    assert!(parse_snapshot(&buf, 162).is_err());
    assert!(parse_snapshot(&buf, 168).is_ok());
}
#[test]
fn pr2b_unc_is_absolute() {
    assert_eq!(
        normalize_nt_path(r"\??\UNC\server\share\app.exe"),
        r"\\server\share\app.exe"
    );
    assert!(std::path::Path::new(&normalize_nt_path(r"\??\Volume{abc}\app.exe")).is_absolute());
}

#[test]
fn pr4b_nt_image_identity() {
    let names = [0xd800, 0xd801, 0xfffd].map(|u| {
        image_with(1, |i| {
            unsafe {
                *i.image_name.buffer = u;
            }
            i.image_name.length = 2;
            0
        })
        .unwrap()
    });
    assert_ne!(names[0], names[1]);
    assert_ne!(names[0], names[2]);
}
#[test]
fn pr4b_snapshot_basename_identity() {
    let names = [0xd800, 0xd801].map(|u| {
        let mut buf = [0u64; 32];
        let base = buf.as_mut_ptr();
        let info = unsafe { &mut *base.cast::<SystemProcessInfo>() };
        info.image_name = UnicodeString {
            length: 2,
            maximum_length: 2,
            buffer: base.wrapping_add(20).cast(),
        };
        buf[20] = u;
        parse_snapshot(&buf, 256).unwrap().remove(0).name
    });
    assert_ne!(names[0], names[1]);
}
