//! Win32 pieces the GUI needs beyond eframe: console detach, file dialogs, UAC relaunch,
//! Explorer / browser hand-off, process termination, closing a TCP connection and a
//! last-resort error box.

use std::ffi::{OsStr, OsString};
use std::net::SocketAddrV4;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use windows_sys::core::w;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_MR_MID_NOT_FOUND, ERROR_NOT_FOUND,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_MODULE, MIB_TCP_STATE_DELETE_TCB,
};
use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    IsProcessCritical, OpenProcess, TerminateProcess, WaitForSingleObject,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    CommDlgExtendedError, GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST,
    OFN_NOCHANGEDIR, OFN_NODEREFERENCELINKS, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetActiveWindow;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, MessageBoxW, MB_ICONERROR, MB_OK, SM_CXMAXIMIZED, SM_CYMAXIMIZED,
    SW_SHOWNORMAL,
};

use crate::capture::iphlp::IpHelper;
use crate::model::ConnState;
use crate::process::query;
use crate::util::{wide, wide_os, FileTime};
use crate::win::{last_error, Handle};

use super::locale::{tr, Language};
use super::snapshot::Ident;

/// Size of a maximized window on the primary monitor. Called before eframe makes the process
/// DPI aware, so the values are in 96-DPI units: the same points egui sizes windows in.
pub fn work_area() -> (f32, f32) {
    unsafe {
        (
            GetSystemMetrics(SM_CXMAXIMIZED) as f32,
            GetSystemMetrics(SM_CYMAXIMIZED) as f32,
        )
    }
}

/// `%SystemRoot%\explorer.exe`, by absolute path. `Command` looks a bare `explorer.exe` up in
/// netattrib's own directory first, so a copy planted next to netattrib.exe would run with its
/// (often elevated) rights.
fn explorer() -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let dir = if n > 0 && n < buf.len() {
        OsString::from_wide(&buf[..n])
    } else {
        r"C:\Windows".into()
    };
    PathBuf::from(dir).join("explorer.exe")
}

/// `explorer.exe /select,"<path>"`. Explorer parses the quotes itself, so the argument must not
/// be re-quoted by `Command` (Windows paths cannot contain `"`).
fn select_arg(path: impl AsRef<OsStr>) -> OsString {
    let mut arg = OsString::from("/select,\"");
    arg.push(path);
    arg.push("\"");
    arg
}

/// A child process started by the GUI, with no standard handles. Started from Explorer,
/// netattrib frees its console (`detach_private_console`), and the standard handles it was
/// given go stale: `Command` would duplicate them for the child and fail with
/// ERROR_INVALID_HANDLE ("os error 6"). Explorer does not use them anyway.
fn detached(program: impl AsRef<OsStr>) -> Command {
    let mut c = Command::new(program);
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

/// Opens an Explorer window with `path` selected. Explorer hands the request to the user's
/// running shell, so the window opens un-elevated even when netattrib is elevated.
pub fn show_in_explorer(path: &std::path::Path) -> std::io::Result<()> {
    detached(explorer())
        .raw_arg(select_arg(path))
        .spawn()
        .map(drop)
}

/// Opens `url` in the default browser through the shell, never as a child of an elevated
/// netattrib.
pub fn open_url(url: &str) -> std::io::Result<()> {
    detached(explorer()).arg(url).spawn().map(drop)
}

/// The `SetTcpEntry` row that deletes the connection `local -> remote`: addresses and ports in
/// network byte order (only the low 16 bits of a port field count).
fn delete_tcb_row(local: SocketAddrV4, remote: SocketAddrV4) -> MIB_TCPROW_LH {
    MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            State: MIB_TCP_STATE_DELETE_TCB,
        },
        dwLocalAddr: u32::from_ne_bytes(local.ip().octets()),
        dwLocalPort: local.port().to_be() as u32,
        dwRemoteAddr: u32::from_ne_bytes(remote.ip().octets()),
        dwRemotePort: remote.port().to_be() as u32,
    }
}

#[derive(Clone, Copy)]
pub(super) struct TcpSample {
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub owner: Ident,
    pub first_seen: FileTime,
}

#[derive(Clone, Copy)]
pub(super) struct TcpTarget {
    pub sample: TcpSample,
    created: FileTime,
}

fn tcp_denied(lang: Language) -> &'static str {
    lang.text(
        "access denied (run as administrator)",
        "доступ запрещён (запустите от имени администратора)",
    )
}

fn unverified_tcp(lang: Language) -> &'static str {
    lang.text(
        "the connection changed, closed, or could not be verified",
        "соединение изменилось, было закрыто или не удалось его проверить",
    )
}

fn tcp_creation(
    sample: TcpSample,
    row: &MIB_TCPROW_LH,
    rows: impl IntoIterator<Item = MIB_TCPROW_OWNER_MODULE>,
) -> Option<FileTime> {
    let mut matching = rows.into_iter().filter(|r| {
        r.dwLocalAddr == row.dwLocalAddr
            && r.dwRemoteAddr == row.dwRemoteAddr
            && r.dwLocalPort as u16 == row.dwLocalPort as u16
            && r.dwRemotePort as u16 == row.dwRemotePort as u16
    });
    let r = matching.next()?;
    let created = FileTime::try_from(r.liCreateTimestamp).ok()?;
    let state = ConnState::from_mib(r.dwState);
    // A replacement created after the GUI first saw its row must not become the target.
    (matching.next().is_none()
        && sample.owner.0 != 0
        && sample.owner.1 != 0
        && r.dwOwningPid == sample.owner.0
        && !state.is_terminal()
        && !matches!(state, ConnState::Listen | ConnState::Unknown)
        && (sample.owner.1..=sample.first_seen).contains(&created))
    .then_some(created)
}

fn verify_tcp(
    sample: TcpSample,
    row: &MIB_TCPROW_LH,
    lang: Language,
) -> Result<(FileTime, Handle), String> {
    let refuse = || unverified_tcp(lang).to_owned();
    let (pid, created) = sample.owner;
    if pid == 0 || created == 0 || created > sample.first_seen {
        return Err(refuse());
    }
    let owner = Handle::new(unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    })
    .ok_or_else(refuse)?;
    if query::create_time_of(&owner) != Some(created) {
        return Err(refuse());
    }
    let mut table = IpHelper::default();
    let rows = table.tcp4_owner_module().map_err(|e| {
        tr!(
            lang,
            "cannot verify the connection in the TCP table (error {e})",
            "не удалось проверить соединение в таблице TCP (ошибка {e})"
        )
    })?;
    let tcp_created = tcp_creation(sample, row, rows).ok_or_else(refuse)?;
    if unsafe { WaitForSingleObject(owner.0, 0) } != WAIT_TIMEOUT {
        return Err(refuse());
    }
    Ok((tcp_created, owner))
}

/// Pin the OS timestamp when the context menu opens; don't acquire a new target on click.
pub(super) fn identify_tcp(sample: TcpSample, lang: Language) -> Result<TcpTarget, String> {
    if !crate::win::is_elevated() {
        return Err(tcp_denied(lang).into());
    }
    let row = delete_tcb_row(sample.local, sample.remote);
    let (created, _) = verify_tcp(sample, &row, lang)?;
    Ok(TcpTarget { sample, created })
}

fn verify_tcp_target(target: TcpTarget, lang: Language) -> Result<(MIB_TCPROW_LH, Handle), String> {
    let sample = target.sample;
    let row = delete_tcb_row(sample.local, sample.remote);
    let (created, owner) = verify_tcp(sample, &row, lang)?;
    if created != target.created {
        return Err(unverified_tcp(lang).into());
    }
    Ok((row, owner))
}

/// Windows offers IPv4 TCP deletion only by tuple, not by socket/owner identity. Even with
/// the same timestamp in both lookups, a tuple can be reused after the last lookup and before
/// deletion. Do not retry the deletion, and do not claim these checks are atomic.
pub(super) fn close_tcp(target: TcpTarget, lang: Language) -> Result<(), String> {
    // Unelevated, Windows 11 answers ERROR_MR_MID_NOT_FOUND ("no such connection") rather than
    // ERROR_ACCESS_DENIED, which would misreport a live connection as closed.
    if !crate::win::is_elevated() {
        return Err(tcp_denied(lang).into());
    }
    let (row, _owner) = verify_tcp_target(target, lang)?;
    match unsafe { SetTcpEntry(&row) } {
        0 => Ok(()),
        ERROR_ACCESS_DENIED => Err(tcp_denied(lang).into()),
        // A connection that no longer exists comes back as ERROR_MR_MID_NOT_FOUND.
        ERROR_MR_MID_NOT_FOUND | ERROR_NOT_FOUND => Err(lang
            .text("the connection is already closed", "соединение уже закрыто")
            .into()),
        e => Err(tr!(
            lang,
            "SetTcpEntry failed (error {e})",
            "сбой SetTcpEntry (ошибка {e})"
        )),
    }
}

fn require_noncritical(critical: Result<bool, u32>, lang: Language) -> Result<(), String> {
    match critical {
        Ok(false) => Ok(()),
        Ok(true) => Err(lang
            .text(
                "it is a critical system process; terminating it would crash Windows",
                "это критический системный процесс; его завершение приведёт к сбою Windows",
            )
            .into()),
        Err(e) => Err(tr!(
            lang,
            "cannot verify whether the process is critical (error {e})",
            "не удалось проверить, является ли процесс критическим (ошибка {e})"
        )),
    }
}

/// Verify and terminate via the same handle so subsequent PID reuse cannot redirect the kill.
/// The process can still exit or change criticality between the check and termination.
pub fn terminate_process(pid: u32, create_time: FileTime, lang: Language) -> Result<(), String> {
    let t = |en, ru| lang.text(en, ru);
    let unverified = || {
        t(
            "the process creation time could not be verified",
            "не удалось проверить время создания процесса",
        )
        .to_owned()
    };
    if create_time == 0 {
        return Err(unverified());
    }
    let h = Handle::new(unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    })
    .ok_or_else(|| match last_error() {
        ERROR_ACCESS_DENIED => t(
            "access denied (protected process, or run as administrator)",
            "доступ запрещён (защищённый процесс или требуются права администратора)",
        )
        .into(),
        ERROR_INVALID_PARAMETER => {
            t("the process has already exited", "процесс уже завершился").into()
        }
        e => tr!(
            lang,
            "cannot open the process (error {e})",
            "не удалось открыть процесс (ошибка {e})"
        ),
    })?;
    let actual = query::create_time_of(&h)
        .filter(|&created| created != 0)
        .ok_or_else(unverified)?;
    if actual != create_time {
        return Err(t(
            "the process has already exited (its PID now belongs to another one)",
            "процесс уже завершился (PID принадлежит другому процессу)",
        )
        .into());
    }
    let mut critical = 0;
    let critical = if unsafe { IsProcessCritical(h.0, &mut critical) } == 0 {
        Err(last_error())
    } else {
        Ok(critical != 0)
    };
    require_noncritical(critical, lang)?;
    if unsafe { TerminateProcess(h.0, 1) } == 0 {
        return Err(tr!(
            lang,
            "TerminateProcess failed (error {})",
            "сбой TerminateProcess (ошибка {})",
            last_error()
        ));
    }
    Ok(())
}

/// netattrib is a console-subsystem binary so pipes and exit codes keep working. When it was
/// started from Explorer, Windows created a console just for us: release it so only the GUI
/// window remains. A console shared with a shell (started from a terminal) is kept.
pub fn detach_private_console() {
    let mut pids = [0u32; 2];
    if unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) } == 1 {
        unsafe { FreeConsole() };
    }
}

/// Startup failures in GUI mode may have no console to print to.
pub fn error_box(msg: &str) {
    let text = wide(msg);
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            w!("netattrib"),
            MB_OK | MB_ICONERROR,
        )
    };
}

/// Modal "Save as" dialog owned by the active window. Returns `None` when cancelled.
pub fn save_dialog(default_name: &str, title: &str) -> Result<Option<PathBuf>, u32> {
    let filter = wide("CSV (*.csv)\0*.csv\0JSON (*.json)\0*.json\0");
    let title = wide(title);
    let mut file = vec![0u16; 32_768];
    for (dst, src) in file.iter_mut().zip(default_name.encode_utf16()) {
        *dst = src;
    }
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = unsafe { GetActiveWindow() };
    ofn.lpstrFilter = filter.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file.as_mut_ptr();
    ofn.nMaxFile = file.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    // Appended when no extension is typed; the dialog substitutes the selected filter's.
    ofn.lpstrDefExt = w!("csv");
    ofn.Flags = OFN_EXPLORER | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if unsafe { GetSaveFileNameW(&mut ofn) } == 0 {
        return match unsafe { CommDlgExtendedError() } {
            0 => Ok(None),
            code => Err(code),
        };
    }
    Ok(Some(dialog_path(&file)))
}

/// Modal, single-file picker. Keep shortcuts as files rather than resolving their targets.
pub fn open_dialog(title: &str, all_files: &str) -> Result<Option<PathBuf>, u32> {
    let title = wide(title);
    let filter = wide(&format!("{all_files} (*.*)\0*.*\0"));
    let mut file = vec![0u16; 32_768];
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: unsafe { GetActiveWindow() },
        lpstrFilter: filter.as_ptr(),
        nFilterIndex: 1,
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file.len() as u32,
        lpstrTitle: title.as_ptr(),
        Flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_NODEREFERENCELINKS,
        ..Default::default()
    };
    if unsafe { GetOpenFileNameW(&mut ofn) } != 0 {
        Ok(Some(dialog_path(&file)))
    } else {
        match unsafe { CommDlgExtendedError() } {
            0 => Ok(None),
            error => Err(error),
        }
    }
}

fn relaunch_args(
    args: impl Iterator<Item = OsString>,
    settings: &super::Settings,
) -> Vec<OsString> {
    let mut args: Vec<_> = args
        .filter(|a| !a.as_encoded_bytes().starts_with(b"--gui-settings="))
        .map(|a| quote_native(&a))
        .collect();
    // Explorer normally starts without arguments. Keep that implicit GUI choice.
    if args.is_empty() {
        args.push("--gui".into());
    }
    args.insert(0, format!("--gui-settings={}", settings.transfer()).into());
    args
}

/// Starts this executable again through the UAC "runas" verb with the same arguments and
/// working directory. `Err(1223)` (`ERROR_CANCELLED`) means the user declined the prompt.
pub fn relaunch_elevated(settings: &super::Settings) -> Result<(), u32> {
    let exe = std::env::current_exe().map_err(|e| e.raw_os_error().unwrap_or(0) as u32)?;
    let args = relaunch_args(std::env::args_os().skip(1), settings);
    let dir = std::env::current_dir().unwrap_or_default();
    let (exe, args, dir) = (
        wide_os(exe.as_os_str()),
        wide_os(&args.join(OsStr::new(" "))),
        wide_os(dir.as_os_str()),
    );
    let h = unsafe {
        ShellExecuteW(
            GetActiveWindow(),
            w!("runas"),
            exe.as_ptr(),
            args.as_ptr(),
            dir.as_ptr(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecute reports success as a pseudo-HINSTANCE greater than 32.
    if h as usize > 32 {
        Ok(())
    } else {
        Err(last_error())
    }
}

fn dialog_path(file: &[u16]) -> PathBuf {
    OsString::from_wide(&file[..file.iter().position(|&u| u == 0).unwrap_or(file.len())]).into()
}
/// Quote UTF-16 code units for the MSVC runtime, including trailing backslashes.
fn quote_native(arg: &OsStr) -> OsString {
    if !arg.is_empty() && !arg.encode_wide().any(|u| matches!(u, 9 | 32 | 34)) {
        return arg.to_owned();
    }
    let mut units = vec![34];
    let mut slashes = 0;
    for u in arg.encode_wide() {
        if u == 92 {
            slashes += 1;
            continue;
        }
        units.extend(std::iter::repeat_n(
            92,
            if u == 34 { 2 * slashes + 1 } else { slashes },
        ));
        units.push(u);
        slashes = 0;
    }
    units.extend(std::iter::repeat_n(92, slashes * 2));
    units.push(34);
    OsString::from_wide(&units)
}
#[cfg(test)]
fn quote_arg(s: &str) -> OsString {
    quote_native(OsStr::new(s))
}

#[cfg(test)]
mod tests {
    use super::quote_arg;
    use std::net::SocketAddr;

    /// Regression: "Cannot open the browser: os error 6". Started from Explorer, the GUI frees
    /// its console and its standard handles go stale; `Command` duplicated them for the child
    /// and failed. Re-runs this test in a child process whose standard handles are closed.
    #[test]
    fn launches_with_stale_standard_handles() {
        use std::os::windows::io::IntoRawHandle;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::System::Console::{
            SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        const CHILD: &str = "NETATTRIB_TEST_STALE_STDIO";
        let me = std::env::current_exe().unwrap();
        let cmd = super::explorer().with_file_name(r"System32\cmd.exe");
        if std::env::var_os(CHILD).is_some() {
            let stale = std::fs::File::open(&me).unwrap().into_raw_handle() as HANDLE;
            unsafe {
                CloseHandle(stale);
                for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                    SetStdHandle(id, stale);
                }
            }
            let ran = super::detached(&cmd).args(["/d", "/c", "exit 0"]).status();
            // Nothing can be printed from here on: the exit code is the verdict.
            std::process::exit(match ran {
                Ok(s) if s.success() => 0,
                Ok(_) => 2,
                Err(e) => 100 + e.raw_os_error().unwrap_or(0),
            });
        }
        let status = std::process::Command::new(&me)
            .args([
                "gui::native::tests::launches_with_stale_standard_handles",
                "--exact",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        // 106: CreateProcess failed with ERROR_INVALID_HANDLE.
        assert_eq!(status.code(), Some(0), "child exit code (100 + os error)");
    }

    #[test]
    fn explorer_is_launched_by_absolute_path() {
        let exe = super::explorer();
        assert!(exe.is_absolute(), "{}", exe.display());
        assert!(exe.is_file(), "{}", exe.display());
        assert!(exe.ends_with("explorer.exe"));
    }

    #[test]
    fn delete_tcb_row_is_in_network_byte_order() {
        use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP_STATE_DELETE_TCB;
        let row = super::delete_tcb_row(
            "192.168.0.5:2892".parse().unwrap(),
            "203.0.113.10:2052".parse().unwrap(),
        );
        assert_eq!(unsafe { row.Anonymous.State }, MIB_TCP_STATE_DELETE_TCB);
        assert_eq!(row.dwLocalAddr.to_ne_bytes(), [192, 168, 0, 5]);
        assert_eq!(row.dwRemoteAddr.to_ne_bytes(), [203, 0, 113, 10]);
        assert_eq!(
            (row.dwLocalPort as u16).to_ne_bytes(),
            2892u16.to_be_bytes()
        );
        assert_eq!(
            (row.dwRemotePort as u16).to_ne_bytes(),
            2052u16.to_be_bytes()
        );
        assert_eq!(row.dwLocalPort >> 16, 0);
    }

    #[test]
    fn tcp_creation_refuses_unverified_table_rows() {
        use super::*;
        let sample = TcpSample {
            local: "127.0.0.1:1234".parse().unwrap(),
            remote: "127.0.0.1:5678".parse().unwrap(),
            owner: (42, 100),
            first_seen: 200,
        };
        let row = delete_tcb_row(sample.local, sample.remote);
        let good = MIB_TCPROW_OWNER_MODULE {
            dwState: 5, // ESTABLISHED
            dwLocalAddr: row.dwLocalAddr,
            dwLocalPort: row.dwLocalPort,
            dwRemoteAddr: row.dwRemoteAddr,
            dwRemotePort: row.dwRemotePort,
            dwOwningPid: 42,
            liCreateTimestamp: 150,
            ..Default::default()
        };
        assert_eq!(tcp_creation(sample, &row, [good]), Some(150));
        assert_eq!(tcp_creation(sample, &row, []), None);
        assert_eq!(tcp_creation(sample, &row, [good, good]), None);
        for (pid, timestamp, state) in [
            (43, 150, 5),
            (42, 0, 5),
            (42, -1, 5),
            (42, 99, 5),
            (42, 201, 5),
            (42, 150, 11), // TIME_WAIT
        ] {
            let stale = MIB_TCPROW_OWNER_MODULE {
                dwOwningPid: pid,
                liCreateTimestamp: timestamp,
                dwState: state,
                ..good
            };
            assert_eq!(tcp_creation(sample, &row, [stale]), None);
        }
    }

    /// Only uses sockets created by this test, even when running elevated.
    #[test]
    fn closes_an_ipv4_tcp_connection() {
        use super::*;
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(server).unwrap();
        let (mut accepted, _) = listener.accept().unwrap();
        let (SocketAddr::V4(local), SocketAddr::V4(remote)) =
            (client.local_addr().unwrap(), server)
        else {
            unreachable!("bound to 127.0.0.1")
        };
        let lang = Language::English;
        let pid = std::process::id();
        let created = query::create_time_of(&query::open_limited(pid).unwrap()).unwrap();
        let sample = TcpSample {
            local,
            remote,
            owner: (pid, created),
            first_seen: crate::util::now(),
        };
        let row = delete_tcb_row(local, remote);
        let (created, _) = verify_tcp(sample, &row, lang).expect("live loopback TCP identity");
        let target = TcpTarget { sample, created };
        assert!(verify_tcp_target(target, lang).is_ok());
        // Same tuple and owner, wrong pinned TCP timestamp: refuse before deletion.
        let mut stale = target;
        stale.created += 1;
        assert!(verify_tcp_target(stale, lang).is_err());
        stale = target;
        stale.sample.owner.1 += 1;
        assert!(verify_tcp_target(stale, lang).is_err());

        let mut buf = [0u8; 1];
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        accepted.write_all(b"x").unwrap();
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"x");
        if crate::win::is_elevated() {
            let target = identify_tcp(sample, lang).unwrap();
            close_tcp(target, lang).expect("close as administrator");
            match client.read(&mut buf) {
                Ok(0) => {}
                Err(e) if matches!(e.raw_os_error(), Some(10053 | 10054)) => {}
                other => panic!("expected the socket to close or reset: {other:?}"),
            }
            assert!(close_tcp(target, lang).is_err());
        } else {
            let e = identify_tcp(sample, lang)
                .err()
                .expect("refuses unelevated");
            assert!(e.contains("administrator"), "{e}");
        }
    }

    #[test]
    fn termination_requires_a_successful_noncritical_result() {
        use super::*;
        let lang = Language::English;
        assert!(require_noncritical(Ok(false), lang).is_ok());
        assert!(require_noncritical(Ok(true), lang).is_err());
        assert!(require_noncritical(Err(ERROR_ACCESS_DENIED), lang).is_err());
    }

    #[test]
    fn terminates_only_the_exact_instance() {
        use crate::process::query;
        let mut child = std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn ping");
        let pid = child.id();
        let created = query::open_limited(pid)
            .and_then(|h| query::create_time_of(&h))
            .expect("creation time");
        // The PID now belonging to a different instance (wrong creation time) is refused.
        let lang = super::Language::English;
        assert!(super::terminate_process(pid, 0, lang).is_err());
        assert!(child.try_wait().unwrap().is_none(), "still running");
        assert!(super::terminate_process(pid, created + 1, lang).is_err());
        assert!(child.try_wait().unwrap().is_none(), "still running");
        super::terminate_process(pid, created, lang).expect("terminate");
        assert_eq!(child.wait().unwrap().code(), Some(1));
        // It is gone now.
        assert!(super::terminate_process(pid, created, lang).is_err());
    }

    #[test]
    fn explorer_select_argument() {
        assert_eq!(
            super::select_arg(r"C:\Program Files\Microsoft Office\WINWORD.EXE"),
            r#"/select,"C:\Program Files\Microsoft Office\WINWORD.EXE""#
        );
    }

    #[test]
    fn argument_quoting() {
        assert_eq!(quote_arg("--gui"), "--gui");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg("C:\\My Logs\\"), "\"C:\\My Logs\\\\\"");
        assert_eq!(quote_arg("say \"hi\""), "\"say \\\"hi\\\"\"");
    }
}

#[test]
fn pr4b_distinct_save_targets() {
    let paths = [0xd800, 0xd801, 0xfffd].map(|unit| dialog_path(&[67, 58, 92, unit, 0]));
    assert_ne!(paths[0], paths[1]);
    assert_ne!(paths[0], paths[2]);
}
#[test]
fn pr4b_wide_quoted_argument() {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let arg = std::ffi::OsString::from_wide(&[97, 32, 0xd800, 92]);
    assert_eq!(
        quote_native(&arg).encode_wide().collect::<Vec<_>>(),
        [34, 97, 32, 0xd800, 92, 92, 34]
    );
}

#[test]
fn pr5_relaunch_settings_replace_old_values() {
    let mut settings = super::Settings::default();
    let first = relaunch_args(std::iter::empty(), &settings);
    settings.hide_noise = !settings.hide_noise;
    let next = relaunch_args(first.into_iter(), &settings);
    assert_eq!(next.len(), 2);
    assert_eq!(next[1], "--gui");
    assert_eq!(
        next[0],
        std::ffi::OsString::from(format!("--gui-settings={}", settings.transfer()))
    );
}
