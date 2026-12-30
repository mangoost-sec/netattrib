//! PID -> hosted Windows services, so traffic from shared `svchost.exe` instances can be
//! attributed to e.g. `Dnscache` or `wuauserv` instead of an anonymous host process.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};

use crate::process::Process;
use crate::util::{from_wide_ptr, now, FileTime};

#[derive(Default)]
struct Sample {
    started: FileTime,
    finished: FileTime,
    by_pid: HashMap<u32, Hosted>,
}

struct Hosted {
    names: Arc<[String]>,
    joined: Arc<str>,
}

#[derive(Default)]
pub struct ServiceMap {
    map: RwLock<Sample>,
}

impl ServiceMap {
    pub fn joined_for_instance(&self, proc: &Process) -> Option<Arc<str>> {
        self.hosted(proc, |host| host.joined.clone())
    }

    pub fn for_instance(&self, proc: &Process) -> Option<Arc<[String]>> {
        self.hosted(proc, |host| host.names.clone())
    }

    /// The SCM reports PIDs, not process instances. Don't attach its sample to a
    /// generation that wasn't known to span the enumeration.
    fn hosted<T>(&self, proc: &Process, select: impl FnOnce(&Hosted) -> T) -> Option<T> {
        let sample = self.map.read().unwrap();
        if proc.create_time == 0
            || proc.create_time > sample.started
            || proc.exit_time().is_some_and(|t| t <= sample.finished)
        {
            return None;
        }
        sample.by_pid.get(&proc.pid).map(select)
    }

    pub fn refresh(&self) {
        let started = now();
        if let Some(by_pid) = enumerate() {
            *self.map.write().unwrap() = Sample {
                started,
                finished: now(),
                by_pid,
            };
        }
    }
}

struct Manager(windows_sys::Win32::System::Services::SC_HANDLE);
impl Drop for Manager {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn enumerate() -> Option<HashMap<u32, Hosted>> {
    let scm = unsafe {
        OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        )
    };
    if scm.is_null() {
        return None;
    }
    let scm = Manager(scm);
    pages(|buf, resume| {
        let (mut needed, mut count) = (0, 0);
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr().cast(),
                std::mem::size_of_val(buf) as u32,
                &mut needed,
                &mut count,
                resume,
                std::ptr::null(),
            )
        };
        (if ok == 0 { crate::win::last_error() } else { 0 }, count)
    })
}
fn pages(mut page: impl FnMut(&mut [u64], &mut u32) -> (u32, u32)) -> Option<HashMap<u32, Hosted>> {
    let mut buf: Vec<u64> = vec![0; 32 * 1024];
    let mut by_pid: HashMap<u32, Vec<String>> = HashMap::new();
    let mut resume = 0u32;
    // 256 KiB is the API maximum. Resume handles are opaque; reject cycles.
    let mut seen = std::collections::HashSet::new();
    loop {
        if seen.len() >= 64 || !seen.insert(resume) {
            return None;
        }
        buf.fill(u64::MAX);
        let (error, count) = page(&mut buf, &mut resume);
        let more = error == windows_sys::Win32::Foundation::ERROR_MORE_DATA;
        let bytes = buf.len() * 8;
        if error != 0 && !more
            || count == 0
            || count as usize > bytes / std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>()
            || (more && seen.contains(&resume))
        {
            return None;
        }
        let entries = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                count as usize,
            )
        };
        for e in entries {
            let pid = e.ServiceStatusProcess.dwProcessId;
            if pid != 0 {
                let start = (e.lpServiceName as usize).checked_sub(buf.as_ptr() as usize)?;
                if start < std::mem::size_of_val(entries) || !start.is_multiple_of(2) {
                    return None;
                }
                let units = bytes.checked_sub(start)? / 2;
                let name =
                    unsafe { from_wide_ptr(buf.as_ptr().cast::<u16>().add(start / 2), units) }?;
                by_pid.entry(pid).or_default().push(name);
            }
        }
        if !more {
            break;
        }
    }
    Some(
        by_pid
            .into_iter()
            .map(|(pid, mut names)| {
                names.sort();
                let joined = Arc::from(names.join(","));
                (
                    pid,
                    Hosted {
                        names: names.into(),
                        joined,
                    },
                )
            })
            .collect(),
    )
}

#[cfg(test)]
#[test]
fn pr2a_cli_service_label_requires_instance_spanning_sample() {
    use crate::{
        dns::Dns,
        model::Attribution,
        output::Enricher,
        process::{ProcessTable, Seed},
    };
    let enr = Enricher {
        dns: Dns::new(false, 0),
        services: Arc::new(ServiceMap::default()),
    };
    *enr.services.map.write().unwrap() = Sample {
        started: 10,
        finished: 11,
        by_pid: HashMap::from([(
            300,
            Hosted {
                names: Arc::from(["LaterSvc".into()]),
                joined: Arc::from("LaterSvc"),
            },
        )]),
    };
    for (created, exit, expected) in [
        (2, Some(3), None),
        (10, Some(11), None),
        (11, None, None),
        (10, Some(12), Some("LaterSvc")),
    ] {
        let mut table = ProcessTable::new(Default::default(), std::sync::mpsc::sync_channel(1).0);
        let p = table.insert(Seed {
            pid: 300,
            ppid: 0,
            create_time: created,
            session_id: 0,
            name: "svchost.exe".into(),
            path: Default::default(),
            attribution: Attribution::Exact,
            exit_time: exit,
        });
        assert_eq!(enr.services(&p).as_deref(), expected);
    }
}

#[test]
fn pr2b_incomplete_scm_page_is_not_a_sample() {
    for (code, count) in [(5, 0), (234, 0), (234, 1)] {
        let mut calls = 0;
        let sample = pages(|_, _| {
            calls += 1;
            if calls == 1 {
                (code, count)
            } else {
                (0, 0)
            }
        });
        assert!(sample.is_none());
        assert_eq!(calls, 1);
    }
}

#[test]
fn pr2b_scm_bounds_count_and_terminator() {
    assert!(pages(|_, _| (0, u32::MAX)).is_none());
    for terminated in [false, true] {
        let got = pages(|buf, _| {
            let base = buf.as_mut_ptr();
            let name = unsafe { base.add(buf.len() - 1).cast::<u16>() };
            unsafe {
                (*base.cast::<ENUM_SERVICE_STATUS_PROCESSW>()).lpServiceName = name;
                *name = 65;
                if terminated {
                    *name.add(1) = 0;
                }
            }
            (0, 1)
        });
        assert_eq!(got.is_some(), terminated);
    }
}
