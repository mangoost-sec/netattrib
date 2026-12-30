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
    let mut buf: Vec<u64> = vec![0; 32 * 1024];
    let mut by_pid: HashMap<u32, Vec<String>> = HashMap::new();
    let mut resume = 0u32;
    loop {
        let (mut needed, mut count) = (0u32, 0u32);
        let ok = unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr() as *mut u8,
                (buf.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                std::ptr::null(),
            )
        };
        let more =
            ok == 0 && crate::win::last_error() == windows_sys::Win32::Foundation::ERROR_MORE_DATA;
        if ok == 0 && !more {
            break;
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
                by_pid
                    .entry(pid)
                    .or_default()
                    .push(unsafe { from_wide_ptr(e.lpServiceName) });
            }
        }
        if !more {
            break;
        }
        if count == 0 {
            if (needed as usize) <= buf.len() * 8 {
                break;
            }
            buf.resize(needed as usize / 8 + 1, 0);
        }
    }
    unsafe { CloseServiceHandle(scm) };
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
        let mut table = ProcessTable::new(Default::default(), std::sync::mpsc::channel().0);
        let p = table.insert(Seed {
            pid: 300,
            ppid: 0,
            create_time: created,
            session_id: 0,
            name: "svchost.exe".into(),
            path: String::new(),
            attribution: Attribution::Exact,
            exit_time: exit,
        });
        assert_eq!(enr.services(&p).as_deref(), expected);
    }
}
