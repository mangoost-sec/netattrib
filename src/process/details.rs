//! Read-only, on-demand inspection of one identified process instance.

mod peb;
mod service;

use std::mem::size_of;
use std::sync::Arc;

use windows_sys::Wdk::System::SystemServices::VM_COUNTERS_EX;
use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessVmCounters, PROCESSINFOCLASS,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, STATUS_ACCESS_DENIED,
    STATUS_PROCESS_IS_PROTECTED, STATUS_PROCESS_IS_TERMINATING, STILL_ACTIVE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessHandleCount, GetProcessIoCounters, GetProcessTimes, OpenProcess,
    WaitForSingleObject, IO_COUNTERS, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE,
};

use super::Process;
use crate::util::{filetime_to_u64, FileTime};
use crate::win::{last_error, Handle};

pub use service::Service;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Denied,
    Exited,
    Unavailable,
    UnsupportedPeb,
    EnvironmentTooLarge,
}

pub type Value<T> = Result<T, Failure>;

impl Failure {
    fn win32(code: u32) -> Self {
        if code == ERROR_ACCESS_DENIED {
            Self::Denied
        } else {
            Self::Unavailable
        }
    }

    fn last() -> Self {
        Self::win32(last_error())
    }
}

pub struct Launch {
    pub command: Value<String>,
    pub directory: Value<String>,
    pub services: Vec<Service>,
}

pub struct Resources {
    pub cpu: Value<Cpu>,
    pub memory: Value<Memory>,
    pub io: Value<IO_COUNTERS>,
    pub handles: Value<u32>,
    pub threads: Value<u32>,
}

#[derive(Clone, Copy)]
pub struct Cpu {
    pub kernel: FileTime,
    pub user: FileTime,
    /// Monotonic sample time for computing CPU deltas.
    pub sampled: std::time::Instant,
}

pub struct Memory {
    pub resident: usize,
    pub private: usize,
    pub virtual_size: usize,
}

fn launch(p: &Process, services: &[String]) -> Launch {
    let (command, directory) = match with_live(p, |h| {
        (peb::command_line(&h.handle), peb::directory(p, &h.handle))
    }) {
        Ok(values) => values,
        Err(e) => (Err(e), Err(e)),
    };
    Launch {
        command,
        directory,
        services: service::metadata(services),
    }
}

fn environment(p: &Process) -> Value<Vec<String>> {
    with_live(p, |h| peb::environment(p, &h.handle))?
}

fn resources(p: &Process) -> Value<Resources> {
    with_live(p, |h| {
        let process = &h.handle;
        Resources {
            cpu: times(process).map(|(_, kernel, user)| Cpu {
                kernel,
                user,
                sampled: std::time::Instant::now(),
            }),
            memory: memory(p, process),
            io: win32_value(IO_COUNTERS::default(), |out| unsafe {
                GetProcessIoCounters(process.0, out)
            }),
            handles: win32_value(0, |out| unsafe { GetProcessHandleCount(process.0, out) }),
            threads: thread_count(p.pid),
        }
    })
}

pub enum Request {
    Launch(Option<Arc<[String]>>),
    Resources,
    Environment,
}

pub enum Sample {
    Launch(Launch),
    Resources(Value<Resources>),
    Environment(Value<Vec<String>>),
}

impl Request {
    pub fn collect(self, p: &Process) -> Sample {
        match self {
            Self::Launch(names) => Sample::Launch(launch(p, names.as_deref().unwrap_or_default())),
            Self::Resources => Sample::Resources(resources(p)),
            Self::Environment => Sample::Environment(environment(p)),
        }
    }
}

struct Live {
    handle: Handle,
    can_wait: bool,
}

fn with_live<T>(p: &Process, collect: impl FnOnce(&Live) -> T) -> Value<T> {
    if !p.is_alive() {
        return Err(Failure::Exited);
    }
    // Unknown creation times cannot protect against PID reuse.
    if p.create_time == 0 {
        return Err(Failure::Unavailable);
    }
    let (handle, can_wait) = match open(
        p.pid,
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
    ) {
        Ok(handle) => (handle, true),
        Err(Failure::Denied) => (open(p.pid, PROCESS_QUERY_LIMITED_INFORMATION)?, false),
        Err(e) => return Err(e),
    };
    let live = Live { handle, can_wait };
    check_instance(
        p.create_time,
        times(&live.handle).map(|(created, _, _)| created),
    )?;
    live.check_running(p)?;
    let result = collect(&live);
    live.check_running(p)?;
    Ok(result)
}

impl Live {
    fn check_running(&self, p: &Process) -> Value<()> {
        if !p.is_alive() {
            return Err(Failure::Exited);
        }
        if self.can_wait {
            return match unsafe { WaitForSingleObject(self.handle.0, 0) } {
                WAIT_TIMEOUT => Ok(()),
                WAIT_OBJECT_0 => Err(Failure::Exited),
                _ => Err(Failure::last()),
            };
        }
        let code = win32_value(0, |out| unsafe { GetExitCodeProcess(self.handle.0, out) })?;
        if code == STILL_ACTIVE as u32 {
            Ok(())
        } else {
            Err(Failure::Exited)
        }
    }
}

fn open(pid: u32, access: u32) -> Value<Handle> {
    Handle::new(unsafe { OpenProcess(access, 0, pid) }).ok_or_else(|| {
        // PID 0 is rejected before inspection; for a known instance this means no such PID.
        let code = last_error();
        if code == ERROR_INVALID_PARAMETER {
            Failure::Exited
        } else {
            Failure::win32(code)
        }
    })
}

fn check_instance(expected: FileTime, actual: Value<FileTime>) -> Value<()> {
    if actual? == expected {
        Ok(())
    } else {
        Err(Failure::Exited)
    }
}

fn times(h: &Handle) -> Value<(FileTime, FileTime, FileTime)> {
    let (mut created, mut exit, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    if unsafe { GetProcessTimes(h.0, &mut created, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(Failure::last());
    }
    Ok((
        filetime_to_u64(&created),
        filetime_to_u64(&kernel),
        filetime_to_u64(&user),
    ))
}

fn win32_value<T>(mut value: T, f: impl FnOnce(&mut T) -> i32) -> Value<T> {
    if f(&mut value) == 0 {
        Err(Failure::last())
    } else {
        Ok(value)
    }
}

// The caller must provide a writable, suitably aligned output buffer of `len` bytes.
unsafe fn query(
    h: &Handle,
    class: PROCESSINFOCLASS,
    buffer: *mut std::ffi::c_void,
    len: usize,
) -> Value<usize> {
    let mut used = 0;
    let status = unsafe { NtQueryInformationProcess(h.0, class, buffer, len as u32, &mut used) };
    match status {
        STATUS_PROCESS_IS_TERMINATING => Err(Failure::Exited),
        STATUS_ACCESS_DENIED | STATUS_PROCESS_IS_PROTECTED => Err(Failure::Denied),
        s if s < 0 => Err(Failure::Unavailable),
        _ if used as usize <= len => Ok(used as usize),
        _ => Err(Failure::Unavailable),
    }
}

fn memory(p: &Process, h: &Handle) -> Value<Memory> {
    let read = |h: &Handle| {
        let mut counters = VM_COUNTERS_EX::default();
        if unsafe {
            query(
                h,
                ProcessVmCounters,
                (&mut counters as *mut VM_COUNTERS_EX).cast(),
                size_of::<VM_COUNTERS_EX>(),
            )?
        } != size_of::<VM_COUNTERS_EX>()
        {
            return Err(Failure::Unavailable);
        }
        Ok(Memory {
            resident: counters.WorkingSetSize,
            private: counters.PrivateUsage,
            virtual_size: counters.VirtualSize,
        })
    };
    // The limited handle remains usable for times and I/O if this right is denied.
    match read(h) {
        Err(Failure::Denied) => read(&open(p.pid, PROCESS_QUERY_INFORMATION)?),
        result => result,
    }
}

fn thread_count(pid: u32) -> Value<u32> {
    // Toolhelp reports counts in basic process entries; no per-thread or remote-memory queries.
    let snap = Handle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })
        .ok_or_else(Failure::last)?;
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap.0, &mut entry) } == 0 {
        return Err(Failure::last());
    }
    loop {
        if entry.th32ProcessID == pid {
            return Ok(entry.cntThreads);
        }
        if unsafe { Process32NextW(snap.0, &mut entry) } == 0 {
            return Err(Failure::Unavailable);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn own_process(pid: u32, handle: &Handle) -> Process {
        Process {
            pid,
            ppid: 0,
            create_time: times(handle).unwrap().0,
            exit_time: Default::default(),
            name: Default::default(),
            path: Default::default(),
            native_path: Default::default(),
            key: Default::default(),
            session_id: 0,
            included: true.into(),
            attribution: crate::model::Attribution::Exact,
            placeholder: false,
            user: Default::default(),
            sha256: Default::default(),
            signature: Default::default(),
        }
    }

    #[test]
    fn access_failure_is_not_exit_and_reused_pid_is_not_read() {
        assert_eq!(Failure::win32(ERROR_ACCESS_DENIED), Failure::Denied);
        assert_eq!(Failure::win32(299), Failure::Unavailable); // ERROR_PARTIAL_COPY
        assert_eq!(
            check_instance(20, Err(Failure::Denied)),
            Err(Failure::Denied)
        );
        assert_eq!(check_instance(20, Ok(21)), Err(Failure::Exited));
        assert_eq!(check_instance(20, Ok(20)), Ok(()));
    }

    #[test]
    fn limited_handle_reads_own_times_and_io() {
        let pid = std::process::id();
        let handle = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).unwrap();
        assert!(times(&handle).unwrap().0 > 0);
        assert!(win32_value(IO_COUNTERS::default(), |out| unsafe {
            GetProcessIoCounters(handle.0, out)
        })
        .is_ok());
        assert!(thread_count(pid).unwrap() > 0);
        let process = own_process(pid, &handle);
        let sample = resources(&process).ok().unwrap();
        let memory = sample.memory.ok().unwrap();
        assert!(memory.virtual_size >= memory.resident && memory.private > 0);
        process.mark_exited(crate::util::now());
        assert!(matches!(resources(&process), Err(Failure::Exited)));
        assert_eq!(environment(&process), Err(Failure::Exited));
    }
}
