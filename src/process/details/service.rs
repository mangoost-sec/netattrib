//! Current SCM configuration for the service names already observed for an instance.

use std::mem::size_of;
use std::ptr::null;

use windows_sys::Win32::System::Services::{
    CloseServiceHandle, GetServiceDisplayNameW, OpenSCManagerW, OpenServiceW, QueryServiceConfig2W,
    SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CONFIG_DESCRIPTION, SERVICE_DESCRIPTIONW,
    SERVICE_QUERY_CONFIG,
};

use super::{Failure, Value};
use crate::util::{from_wide, wide};

pub struct Service {
    pub name: String,
    pub display: Value<String>,
    pub description: Value<String>,
}

struct ScHandle(SC_HANDLE);

impl ScHandle {
    fn new(raw: SC_HANDLE) -> Value<Self> {
        if raw.is_null() {
            Err(Failure::last())
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

pub(super) fn metadata(names: &[String]) -> Vec<Service> {
    if names.is_empty() {
        return Vec::new();
    }
    let manager = ScHandle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) });
    names
        .iter()
        .map(|name| {
            let w = wide(name);
            let (display, description) = match &manager {
                Ok(scm) => (display(scm, &w), description(scm, &w)),
                Err(e) => (Err(*e), Err(*e)),
            };
            Service {
                name: name.to_owned(),
                display,
                description,
            }
        })
        .collect()
}

fn display(scm: &ScHandle, name: &[u16]) -> Value<String> {
    let mut buffer = [0; 257];
    let mut chars = buffer.len() as u32;
    if unsafe { GetServiceDisplayNameW(scm.0, name.as_ptr(), buffer.as_mut_ptr(), &mut chars) } == 0
    {
        return Err(Failure::last());
    }
    Ok(from_wide(&buffer))
}

fn description(scm: &ScHandle, name: &[u16]) -> Value<String> {
    let service =
        ScHandle::new(unsafe { OpenServiceW(scm.0, name.as_ptr(), SERVICE_QUERY_CONFIG) })?;
    // QueryServiceConfig2W allows a buffer of up to 8 KiB. The result contains a
    // pointer into that buffer; validate it before decoding.
    let mut buffer = [0usize; 8192 / size_of::<usize>()];
    let base = buffer.as_mut_ptr();
    let mut needed = 0;
    if unsafe {
        QueryServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            base.cast(),
            8192,
            &mut needed,
        )
    } == 0
    {
        return Err(Failure::last());
    }
    let ptr = unsafe { (*base.cast::<SERVICE_DESCRIPTIONW>()).lpDescription };
    if ptr.is_null() {
        return Ok(String::new());
    }
    let offset = (ptr as usize)
        .checked_sub(base as usize)
        .filter(|&n| (size_of::<SERVICE_DESCRIPTIONW>()..8192).contains(&n) && n.is_multiple_of(2))
        .ok_or(Failure::Unavailable)?;
    let text = unsafe {
        std::slice::from_raw_parts(base.cast::<u16>().add(offset / 2), (8192 - offset) / 2)
    };
    Ok(from_wide(text))
}
