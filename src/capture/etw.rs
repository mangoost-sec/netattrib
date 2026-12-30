//! Event Tracing for Windows real-time consumer.
//!
//! One private real-time session (not the singleton "NT Kernel Logger", so it coexists with
//! Process Monitor / System Informer / WPR) with three manifest providers:
//!
//! | Provider                          | Events                          | Purpose                        |
//! |-----------------------------------|---------------------------------|--------------------------------|
//! | Microsoft-Windows-Kernel-Network  | TCP/UDP send/recv/connect/...   | per-socket activity + bytes    |
//! | Microsoft-Windows-Kernel-Process  | 1 ProcessStart, 2 ProcessStop   | PID generations (reuse safety) |
//! | Microsoft-Windows-DNS-Client      | 3008 query completed            | passive name <- IP mapping     |
//!
//! Overhead control happens in the kernel, before events reach us: keyword masks plus an
//! `EVENT_FILTER_TYPE_EVENT_ID` allow-list (drops e.g. the TCPCopy events that would double
//! count bytes). The callback enforces the same policy. Known v0 network descriptors are
//! decoded at fixed offsets on the hot path; the low-rate process and DNS events, whose
//! layouts change across Windows builds (Kernel-Process start is v0..v4), are decoded by
//! property name through TDH.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

use windows_sys::core::{w, GUID, PCWSTR};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_BUSY, ERROR_CANCELLED, ERROR_CTX_CLOSE_PENDING,
    ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NOT_SUPPORTED, ERROR_SUCCESS,
    ERROR_WMI_INSTANCE_NOT_FOUND,
};
use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP, MB_ERR_INVALID_CHARS};
#[cfg(not(test))]
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, QueryAllTracesW, StartTraceW,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EnableTraceEx2, OpenTraceW, ProcessTrace, TdhGetProperty, TdhGetPropertySize,
    CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, ENABLE_TRACE_PARAMETERS_VERSION_2,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_FILTER_DESCRIPTOR, EVENT_FILTER_TYPE_EVENT_ID,
    EVENT_RECORD, EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR,
    WNODE_FLAG_TRACED_GUID,
};
#[cfg(test)]
mod regression;
#[cfg(test)]
use regression::{
    close as CloseTrace, control as ControlTraceW, enumerate as QueryAllTracesW,
    start as StartTraceW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL,
};

use crate::aggregate::Engine;
use crate::console;
use crate::dns::parse_query_results;
use crate::model::{canonical, DnsAnswer, FlowKey, Proto};
use crate::process::query::normalize_nt_path;
use crate::process::Seed;
use crate::util::{wide, FileTime};

pub const KERNEL_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
pub const KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
pub const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);

const KN_KEYWORD_IPV4: u64 = 0x10;
const KN_KEYWORD_IPV6: u64 = 0x20;
const KP_KEYWORD_PROCESS: u64 = 0x10;
const LEVEL_INFO: u8 = 4;
const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;

pub const SESSION_PREFIX: &str = "NetAttrib-";

/// Kernel-Network event IDs (TCPv4 10-18, TCPv6 26-34, UDPv4 42/43, UDPv6 58/59).
/// Excluded on purpose: 17/49 (connect failure, carries no tuple/PID) and 18/34 (TCPCopy:
/// bytes already counted by the receive event).
const KN_LIFECYCLE: [u16; 10] = [12, 13, 15, 16, 14, 28, 29, 31, 32, 30];
const KN_TCP_DATA: [u16; 4] = [10, 11, 26, 27];
const KN_UDP_DATA: [u16; 4] = [42, 43, 58, 59];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetOp {
    Send,
    Recv,
    Connect,
    Accept,
    Disconnect,
    Reconnect,
    Retransmit,
}

#[derive(Clone, Copy, Debug)]
pub struct NetEvent {
    pub ts: FileTime,
    pub pid: u32,
    pub op: NetOp,
    pub key: FlowKey,
    pub size: u32,
}

/// Full sizes from the local Kernel-Network manifest. IPv6 reuses the IPv4
/// opcodes, not the event IDs. Only the endpoint prefix is needed below.
fn network_v0_size(id: u16, version: u8, opcode: u8) -> Option<usize> {
    match (id, version, opcode) {
        (10, 0, 10) => Some(36),
        (26, 0, 10) => Some(60),
        (12, 0, 12) | (15, 0, 15) => Some(44),
        (28, 0, 12) | (31, 0, 15) => Some(68),
        (11, 0, 11) | (13, 0, 13) | (14, 0, 14) | (16, 0, 16) | (42, 0, 42) | (43, 0, 43) => {
            Some(28)
        }
        (27, 0, 11) | (29, 0, 13) | (30, 0, 14) | (32, 0, 16) | (58, 0, 42) | (59, 0, 43) => {
            Some(52)
        }
        _ => None,
    }
}

/// Decodes a Kernel-Network payload. Layout (all v0):
/// `PID u32 | size u32 | daddr (4|16) | saddr (4|16) | dport u16be | sport u16be | ...`
/// `saddr/sport` are always the local endpoint and `daddr/dport` the remote one, for both
/// directions.
fn parse_kernel_network(id: u16, data: &[u8], ts: FileTime) -> Option<NetEvent> {
    use NetOp::*;
    let (op, proto, v6) = match id {
        10 => (Send, Proto::Tcp, false),
        11 => (Recv, Proto::Tcp, false),
        12 => (Connect, Proto::Tcp, false),
        13 => (Disconnect, Proto::Tcp, false),
        14 => (Retransmit, Proto::Tcp, false),
        15 => (Accept, Proto::Tcp, false),
        16 => (Reconnect, Proto::Tcp, false),
        26 => (Send, Proto::Tcp, true),
        27 => (Recv, Proto::Tcp, true),
        28 => (Connect, Proto::Tcp, true),
        29 => (Disconnect, Proto::Tcp, true),
        30 => (Retransmit, Proto::Tcp, true),
        31 => (Accept, Proto::Tcp, true),
        32 => (Reconnect, Proto::Tcp, true),
        42 => (Send, Proto::Udp, false),
        43 => (Recv, Proto::Udp, false),
        58 => (Send, Proto::Udp, true),
        59 => (Recv, Proto::Udp, true),
        _ => return None,
    };
    let u32_at = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let be16_at = |o: usize| u16::from_be_bytes([data[o], data[o + 1]]);
    let (local, remote) = if v6 {
        if data.len() < 44 {
            return None;
        }
        let d: [u8; 16] = data[8..24].try_into().ok()?;
        let s: [u8; 16] = data[24..40].try_into().ok()?;
        (
            SocketAddr::from((Ipv6Addr::from(s), be16_at(42))),
            SocketAddr::from((Ipv6Addr::from(d), be16_at(40))),
        )
    } else {
        if data.len() < 20 {
            return None;
        }
        let d: [u8; 4] = data[8..12].try_into().ok()?;
        let s: [u8; 4] = data[12..16].try_into().ok()?;
        (
            SocketAddr::from((Ipv4Addr::from(s), be16_at(18))),
            SocketAddr::from((Ipv4Addr::from(d), be16_at(16))),
        )
    };
    Some(NetEvent {
        ts,
        pid: u32_at(0),
        op,
        key: FlowKey {
            proto,
            local: canonical(local),
            remote: canonical(remote),
        },
        size: u32_at(4),
    })
}

// ---------------------------------------------------------------------------------------
// Session control
// ---------------------------------------------------------------------------------------

/// `EVENT_TRACE_PROPERTIES` followed by room for the logger and log file names.
#[repr(C)]
struct Props {
    header: EVENT_TRACE_PROPERTIES,
    logger: [u16; 1024],
    file: [u16; 1024],
}

impl Props {
    // Inline storage: the forced console/panic path must not allocate.
    fn new() -> Self {
        let mut p = Self {
            header: EVENT_TRACE_PROPERTIES::default(),
            logger: [0; 1024],
            file: [0; 1024],
        };
        p.header.Wnode.BufferSize = std::mem::size_of::<Self>() as u32;
        p.header.LoggerNameOffset = std::mem::offset_of!(Self, logger) as u32;
        p.header.LogFileNameOffset = std::mem::offset_of!(Self, file) as u32;
        p
    }

    fn ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        std::ptr::from_mut(self).cast()
    }

    fn logger_name(&self) -> Option<String> {
        // Accept only the aligned inline logger field we supplied. Never base a
        // pointer on an offset written back by the provider.
        let start = std::mem::offset_of!(Self, logger);
        let bytes = self.header.Wnode.BufferSize as usize;
        let next = self.header.LogFileNameOffset as usize;
        if self.header.LoggerNameOffset as usize != start
            || bytes > std::mem::size_of::<Self>()
            || (next != 0 && (next > bytes || !next.is_multiple_of(2)))
        {
            return None;
        }
        let limit = if next == 0 { bytes } else { next };
        let units = (limit.checked_sub(start)? / 2).min(self.logger.len());
        let end = self.logger[..units].iter().position(|&c| c == 0)?;
        String::from_utf16(&self.logger[..end]).ok()
    }
}

#[derive(Clone, Copy)]
pub struct SessionStats {
    pub events_lost: u32,
    pub realtime_buffers_lost: u32,
}

pub struct EtwSession {
    name: String,
    handle: CONTROLTRACE_HANDLE,
    stop_result: OnceLock<Result<Option<SessionStats>, u32>>,
}

// A single controller per process. Never stop by name, including in the panic hook.
static ACTIVE_SESSION: AtomicU64 = AtomicU64::new(0);
const STARTING: u64 = u64::MAX;
const STOPPING: u64 = u64::MAX - 1;

// A PID-shaped name alone is not evidence that we created a logger. Leave older,
// unmarked sessions alone. Each concurrent netattrib PID needs its own session GUID.
fn session_guid(pid: u32) -> GUID {
    GUID::from_u128(0x378c98f1_5b8d_43c6_a169_263a00000000 | u128::from(pid))
}

fn control(handle: CONTROLTRACE_HANDLE, op: u32) -> Result<SessionStats, u32> {
    let mut props = Props::new();
    let rc = unsafe { ControlTraceW(handle, std::ptr::null(), props.ptr(), op) };
    if rc != ERROR_SUCCESS {
        return Err(rc);
    }
    Ok(SessionStats {
        events_lost: props.header.EventsLost,
        realtime_buffers_lost: props.header.RealTimeBuffersLost,
    })
}

/// Claim STOP exclusively. Retain the emergency target only on unconfirmed failure.
fn stop_owned(handle: CONTROLTRACE_HANDLE) -> Result<Option<SessionStats>, u32> {
    match ACTIVE_SESSION.compare_exchange(
        handle.Value,
        STOPPING,
        Ordering::SeqCst,
        Ordering::SeqCst,
    ) {
        Ok(_) => {}
        Err(0) => return Ok(None), // already stopped by the console handler
        Err(_) => return Err(ERROR_BUSY),
    }
    let result = match control(handle, EVENT_TRACE_CONTROL_STOP) {
        Ok(stats) => Ok(Some(stats)),
        Err(ERROR_WMI_INSTANCE_NOT_FOUND) => Ok(None),
        Err(code) => Err(code),
    };
    ACTIVE_SESSION.store(
        if result.is_ok() { 0 } else { handle.Value },
        Ordering::SeqCst,
    );
    result
}

impl EtwSession {
    /// Starts a real-time session. Fails with `ERROR_ACCESS_DENIED` (5) unless the caller is
    /// an administrator or a member of *Performance Log Users*.
    pub fn start(name: &str) -> Result<Self, u32> {
        fn session_props() -> Props {
            let cpus = std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(4);
            let mut props = Props::new();
            let p = &mut props.header;
            p.Wnode.Guid = session_guid(std::process::id());
            p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            p.Wnode.ClientContext = 1; // QPC timestamps (converted to FILETIME on delivery)
            p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            p.LogFileNameOffset = 0; // real-time only: no log file
                                     // A deep pool absorbs bursts (every TCP send/receive is an event) while the consumer
                                     // catches up. Per-CPU buffering needs >= 2 buffers per processor. Kernel memory:
                                     // 4 MB up front, at most 32 MB (128 KB x 256) up to 64 logical CPUs.
            p.BufferSize = 128; // KB
            p.MinimumBuffers = (2 * cpus).max(32);
            p.MaximumBuffers = (4 * cpus).max(256);
            p.FlushTimer = 1; // seconds; bounds delivery latency when traffic is light
            props
        }
        let name_w = wide(name);
        let mut props = session_props();
        let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
        ACTIVE_SESSION
            .compare_exchange(0, STARTING, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| ERROR_ALREADY_EXISTS)?;
        if console::stop_requested() {
            ACTIVE_SESSION.store(0, Ordering::SeqCst);
            return Err(ERROR_CANCELLED);
        }
        let rc = unsafe { StartTraceW(&mut handle, name_w.as_ptr(), props.ptr()) };
        if rc != ERROR_SUCCESS {
            // In particular, a name collision is NOT permission to stop the other session.
            ACTIVE_SESSION.store(0, Ordering::SeqCst);
            return Err(rc);
        }
        ACTIVE_SESSION.store(handle.Value, Ordering::SeqCst);
        let session = EtwSession {
            name: name.to_string(),
            handle,
            stop_result: OnceLock::new(),
        };
        // The handler may have signalled while StartTraceW was in flight, even
        // if its bounded wait expired before the handle became available.
        if console::stop_requested() {
            session.stop()?;
            return Err(ERROR_CANCELLED);
        }
        Ok(session)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Enables a provider, with an event-ID allow-list applied in the kernel when supported.
    pub fn enable(&self, provider: &GUID, keywords: u64, event_ids: &[u16]) -> Result<(), u32> {
        let mut filter_buf: Vec<u8> = Vec::with_capacity(4 + 2 * event_ids.len());
        filter_buf.push(1); // FilterIn = TRUE
        filter_buf.push(0); // Reserved
        filter_buf.extend_from_slice(&(event_ids.len() as u16).to_le_bytes());
        for id in event_ids {
            filter_buf.extend_from_slice(&id.to_le_bytes());
        }
        let mut desc = EVENT_FILTER_DESCRIPTOR {
            Ptr: filter_buf.as_ptr() as u64,
            Size: filter_buf.len() as u32,
            Type: EVENT_FILTER_TYPE_EVENT_ID,
        };
        let mut params: ENABLE_TRACE_PARAMETERS = unsafe { std::mem::zeroed() };
        params.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
        if !event_ids.is_empty() {
            params.EnableFilterDesc = &mut desc;
            params.FilterDescCount = 1;
        }
        let call = |p: &ENABLE_TRACE_PARAMETERS| unsafe {
            EnableTraceEx2(
                self.handle,
                provider,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                LEVEL_INFO,
                keywords,
                0,
                0,
                p,
            )
        };
        Self::enable_filtered(params, call)
    }

    fn enable_filtered(
        mut params: ENABLE_TRACE_PARAMETERS,
        call: impl Fn(&ENABLE_TRACE_PARAMETERS) -> u32,
    ) -> Result<(), u32> {
        let rc = call(&params);
        if rc == ERROR_SUCCESS {
            return Ok(());
        }
        if params.FilterDescCount == 0
            || !matches!(rc, ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
        {
            return Err(rc);
        }
        crate::note(format!(
            "warning: ETW ID filter rejected (error {rc}); retrying with callback filtering only"
        ));
        params.EnableFilterDesc = std::ptr::null_mut();
        params.FilterDescCount = 0;
        match call(&params) {
            ERROR_SUCCESS => Ok(()),
            e => Err(e),
        }
    }

    pub fn stats(&self) -> Option<SessionStats> {
        control(self.handle, EVENT_TRACE_CONTROL_QUERY).ok()
    }

    /// Deliver non-empty buffers before the next timer tick.
    pub fn flush(&self) -> Result<(), u32> {
        control(self.handle, EVENT_TRACE_CONTROL_FLUSH).map(|_| ())
    }

    /// Final properties on success; None means the session was already absent.
    pub fn stop(&self) -> Result<Option<SessionStats>, u32> {
        *self.stop_result.get_or_init(|| stop_owned(self.handle))
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        if self.stop_result.get().is_none() {
            let _ = self.stop();
        }
    }
}

/// Signal intent before checking the handle. If StartTrace is in progress give it a
/// bounded opportunity to publish the result; never take a lock in the handler.
pub fn emergency_stop() {
    console::request_stop();
    let start = std::time::Instant::now();
    loop {
        match ACTIVE_SESSION.load(Ordering::SeqCst) {
            0 => return,
            STARTING | STOPPING => {
                if start.elapsed() >= std::time::Duration::from_millis(250) {
                    return;
                }
                std::thread::yield_now();
            }
            value => {
                let _ = stop_owned(CONTROLTRACE_HANDLE { Value: value });
                return;
            }
        }
    }
}

pub fn cleanup_stale_sessions() -> Vec<String> {
    use crate::process::query;
    sweep(query::snapshot(), |pid| {
        query::open_limited(pid)
            .map(|_| ())
            .ok_or_else(crate::win::last_error)
    })
}

fn enumerate_traces() -> Result<Vec<Props>, u32> {
    let mut capacity = 64u32;
    for _ in 0..5 {
        let mut storage: Vec<_> = (0..capacity).map(|_| Props::new()).collect();
        let mut ptrs: Vec<_> = storage.iter_mut().map(Props::ptr).collect();
        let mut count = 0;
        match unsafe { QueryAllTracesW(ptrs.as_mut_ptr(), capacity, &mut count) } {
            ERROR_SUCCESS if count <= capacity => {
                storage.truncate(count as usize);
                return Ok(storage);
            }
            ERROR_SUCCESS => return Err(windows_sys::Win32::Foundation::ERROR_INVALID_DATA),
            ERROR_MORE_DATA if count <= 1024 && capacity < 1024 => {
                capacity = count.max(capacity * 2).min(1024)
            }
            e => return Err(e),
        }
    }
    Err(ERROR_MORE_DATA)
}

fn sweep(
    snap: std::io::Result<Vec<crate::process::query::SnapEntry>>,
    recheck: impl Fn(u32) -> Result<(), u32>,
) -> Vec<String> {
    let Ok(snap) = snap else { return Vec::new() };
    // A full system snapshot must include System and the caller itself.
    if !snap.iter().any(|e| e.pid == 4) || !snap.iter().any(|e| e.pid == std::process::id()) {
        return Vec::new();
    }
    let storage = match enumerate_traces() {
        Ok(v) => v,
        Err(e) => {
            crate::note(format!("warning: QueryAllTraces failed (error {e})"));
            return Vec::new();
        }
    };
    let mut stopped = Vec::new();
    for p in &storage {
        let Some(name) = p.logger_name() else {
            continue;
        };
        let Some(pid) = name
            .strip_prefix(SESSION_PREFIX)
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let value = unsafe { p.header.Wnode.Anonymous1.HistoricalContext };
        if pid <= 4 || name != format!("{SESSION_PREFIX}{pid}")
            || !guid_eq(&p.header.Wnode.Guid, &session_guid(pid))
            || p.header.LogFileMode != EVENT_TRACE_REAL_TIME_MODE
            || matches!(value, 0 | STARTING | STOPPING)
            || snap.iter().any(|e| e.pid == pid)
            // Only a definitive 'no such PID' after enumeration permits cleanup.
            || recheck(pid) != Err(ERROR_INVALID_PARAMETER)
        {
            continue;
        }
        match control(
            CONTROLTRACE_HANDLE { Value: value },
            EVENT_TRACE_CONTROL_STOP,
        ) {
            Ok(_) => stopped.push(name),
            Err(ERROR_WMI_INSTANCE_NOT_FOUND) => {}
            Err(code) => crate::note(format!("warning: STOP {name} failed (error {code})")),
        }
    }
    stopped
}

// ---------------------------------------------------------------------------------------
// Consumer
// ---------------------------------------------------------------------------------------

pub struct Consumer {
    pub tcp_data: bool,
    pub engine: Arc<Engine>,
}

struct TraceExit {
    status: u32,
    requested: bool,
}

pub struct ConsumerThread {
    handle: PROCESSTRACE_HANDLE,
    join: JoinHandle<TraceExit>,
    _ctx: Arc<Consumer>,
}

fn close_trace(handle: PROCESSTRACE_HANDLE) -> Result<(), String> {
    match unsafe { CloseTrace(handle) } {
        // PENDING transfers completion to ProcessTrace; it is not permission to detach.
        ERROR_SUCCESS | ERROR_CTX_CLOSE_PENDING => Ok(()),
        code => Err(format!("CloseTrace failed (error {code})")),
    }
}

impl ConsumerThread {
    fn after_open(
        handle: PROCESSTRACE_HANDLE,
        ctx: Arc<Consumer>,
        join: std::io::Result<JoinHandle<TraceExit>>,
    ) -> Result<Self, String> {
        match join {
            Ok(join) => Ok(Self {
                handle,
                join,
                _ctx: ctx,
            }),
            Err(e) => {
                let mut error = format!("cannot spawn ETW consumer: {e}");
                if let Err(close) = close_trace(handle) {
                    error.push_str("; ");
                    error.push_str(&close);
                }
                Err(error)
            }
        }
    }

    pub fn close(self) -> Result<(), String> {
        let close = close_trace(self.handle);
        if let Err(e) = &close {
            // If STOP also failed there may be no wakeup. Make this observable
            // before joining; a close error is not permission to abandon the worker.
            if ACTIVE_SESSION.load(Ordering::SeqCst) != 0 && !self.join.is_finished() {
                crate::note(format!("STOP unconfirmed; {e}; waiting for ProcessTrace"));
            }
        }
        let worker = match self.join.join() {
            Err(_) => Err("ETW consumer panicked".into()),
            Ok(TraceExit {
                status,
                requested: false,
            }) => Err(format!(
                "ProcessTrace returned unexpectedly (status {status})"
            )),
            Ok(TraceExit {
                status: ERROR_SUCCESS | ERROR_CANCELLED,
                ..
            }) => Ok(()),
            Ok(exit) => Err(format!("ProcessTrace failed (status {})", exit.status)),
        };
        crate::combine(close, worker)
    }
}

pub fn enable_providers(s: &EtwSession, bytes: bool) -> Result<bool, (String, u32)> {
    let mut net_ids: Vec<u16> = KN_LIFECYCLE.to_vec();
    net_ids.extend_from_slice(&KN_UDP_DATA);
    if bytes {
        net_ids.extend_from_slice(&KN_TCP_DATA);
    }
    s.enable(&KERNEL_PROCESS, KP_KEYWORD_PROCESS, &[1, 2])
        .map_err(|e| ("Microsoft-Windows-Kernel-Process".to_string(), e))?;
    s.enable(&KERNEL_NETWORK, KN_KEYWORD_IPV4 | KN_KEYWORD_IPV6, &net_ids)
        .map_err(|e| ("Microsoft-Windows-Kernel-Network".to_string(), e))?;
    // DNS-Client is optional enrichment; failure is not fatal.
    Ok(dns_enabled(s.enable(&DNS_CLIENT, u64::MAX, &[3008])))
}
fn dns_enabled(result: Result<(), u32>) -> bool {
    if let Err(e) = result {
        crate::note(format!(
            "warning: DNS-Client provider not enabled (error {e}); passive DNS unavailable"
        ));
        return false;
    }
    true
}

pub fn start_consumer(session: &EtwSession, ctx: Arc<Consumer>) -> Result<ConsumerThread, String> {
    let mut name_w = wide(session.name());
    let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
    logfile.LoggerName = name_w.as_mut_ptr();
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(on_event);
    logfile.Context = Arc::as_ptr(&ctx) as *mut _;
    let handle = unsafe { OpenTraceW(&mut logfile) };
    if handle.Value == INVALID_PROCESSTRACE_HANDLE {
        return Err(format!(
            "OpenTrace failed (error {})",
            crate::win::last_error()
        ));
    }
    let h = handle.Value;
    let join = spawn_trace(&ctx, move || {
        // A consumer starved by the UI or other busy threads is the other way to lose
        // real-time buffers; the callback itself only holds the engine lock briefly.
        unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL) };
        let handles = [PROCESSTRACE_HANDLE { Value: h }];
        unsafe { ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null()) }
    });
    ConsumerThread::after_open(handle, ctx, join)
}

fn spawn_trace(
    ctx: &Arc<Consumer>,
    run: impl FnOnce() -> u32 + Send + 'static,
) -> std::io::Result<JoinHandle<TraceExit>> {
    // OpenTraceW borrowed precisely this allocation. Controller lifetime (including
    // CloseTrace returning CLOSE_PENDING) is not a barrier to callback delivery.
    let ctx = Arc::clone(ctx);
    std::thread::Builder::new()
        .name("etw-consumer".into())
        .spawn(move || {
            let _notify = console::StopOnExit;
            let status = run();
            let requested = console::stop_requested();
            drop(ctx);
            TraceExit { status, requested }
        })
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

unsafe extern "system" fn on_event(rec: *mut EVENT_RECORD) {
    if console::capture_failed() {
        return;
    }
    #[cfg(panic = "unwind")]
    if std::panic::catch_unwind(|| dispatch(&*rec)).is_err() {
        console::fail_capture();
    }
    #[cfg(panic = "abort")]
    dispatch(&*rec);
}

unsafe fn dispatch(rec: &EVENT_RECORD) {
    if rec.UserContext.is_null() {
        return;
    }
    let ctx = &*(rec.UserContext as *const Consumer);
    let hdr = &rec.EventHeader;
    let id = hdr.EventDescriptor.Id;
    let ts = hdr.TimeStamp as u64;
    ctx.engine
        .counters
        .etw_events
        .fetch_add(1, Ordering::Relaxed);

    if guid_eq(&hdr.ProviderId, &KERNEL_NETWORK) {
        if !ctx.tcp_data && KN_TCP_DATA.contains(&id) {
            return;
        }
        let d = &hdr.EventDescriptor;
        let Some(full) = network_v0_size(id, d.Version, d.Opcode) else {
            ctx.engine
                .counters
                .rejected_descriptors
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let data = if rec.UserData.is_null() {
            &[][..]
        } else {
            std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize)
        };
        if data.len() < full {
            ctx.engine
                .counters
                .short_network_records
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Some(ev) = parse_kernel_network(id, data, ts) {
            ctx.engine.on_net(ev);
        }
    } else if guid_eq(&hdr.ProviderId, &KERNEL_PROCESS) {
        match id {
            1 => {
                let (Some(pid), Some(ct)) = (
                    tdh_u32(rec, w!("ProcessID")),
                    tdh_u64(rec, w!("CreateTime")),
                ) else {
                    return;
                };
                let ppid = tdh_u32(rec, w!("ParentProcessID")).unwrap_or(0);
                let session_id = tdh_u32(rec, w!("SessionID")).unwrap_or(0);
                let nt = tdh_raw(rec, w!("ImageName"))
                    .and_then(|b| decode_os(&b))
                    .unwrap_or_default();
                let path = normalize_nt_path(&nt);
                if console::capture_failed() {
                    return;
                }
                let name = std::path::Path::new(&path)
                    .file_name()
                    .unwrap_or_default()
                    .to_owned();
                ctx.engine.on_process_start(Seed {
                    pid,
                    ppid,
                    create_time: ct,
                    session_id,
                    name,
                    path,
                    attribution: crate::model::Attribution::Exact,
                    exit_time: None,
                });
            }
            2 => {
                let Some(pid) = tdh_u32(rec, w!("ProcessID")) else {
                    return;
                };
                let ct = tdh_u64(rec, w!("CreateTime")).unwrap_or(0);
                let name = tdh_astr(rec, w!("ImageName")).unwrap_or_else(|| {
                    ctx.engine
                        .counters
                        .stop_name_failures
                        .fetch_add(1, Ordering::Relaxed);
                    String::new()
                });
                ctx.engine.on_process_stop(pid, ct, ts, &name);
            }
            _ => {}
        }
    } else if guid_eq(&hdr.ProviderId, &DNS_CLIENT) && id == 3008 {
        let (Some(name), Some(results), Some(status)) = (
            tdh_wstr(rec, w!("QueryName")),
            tdh_wstr(rec, w!("QueryResults")),
            query_status(tdh_raw(rec, w!("QueryStatus"))),
        ) else {
            ctx.engine
                .counters
                .dns_decode_failures
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let addrs: Vec<IpAddr> = parse_query_results(&results);
        ctx.engine.on_dns(
            hdr.ProcessId,
            ts,
            DnsAnswer {
                query: name.trim_end_matches('.').to_string(),
                status,
                addrs,
            },
        );
    }
}

// ---------------------------------------------------------------------------------------
// TDH property access (low-rate events only)
// ---------------------------------------------------------------------------------------

unsafe fn tdh_raw(rec: &EVENT_RECORD, name: PCWSTR) -> Option<Vec<u8>> {
    let desc = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut size = 0u32;
    if TdhGetPropertySize(rec, 0, std::ptr::null(), 1, &desc, &mut size) != ERROR_SUCCESS
        || size == 0
    {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    if TdhGetProperty(rec, 0, std::ptr::null(), 1, &desc, size, buf.as_mut_ptr()) != ERROR_SUCCESS {
        return None;
    }
    Some(buf)
}

fn query_status(raw: Option<Vec<u8>>) -> Option<u32> {
    Some(u32::from_le_bytes(raw?.try_into().ok()?))
}

unsafe fn tdh_u32(rec: &EVENT_RECORD, name: PCWSTR) -> Option<u32> {
    decode_u32(&tdh_raw(rec, name)?)
}
fn decode_u32(b: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

unsafe fn tdh_u64(rec: &EVENT_RECORD, name: PCWSTR) -> Option<u64> {
    decode_u64(&tdh_raw(rec, name)?)
}
fn decode_u64(b: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

unsafe fn tdh_wstr(rec: &EVENT_RECORD, name: PCWSTR) -> Option<String> {
    decode_wstr(&tdh_raw(rec, name)?)
}
fn decode_wstr(b: &[u8]) -> Option<String> {
    decode_os(b)?.into_string().ok()
}
fn decode_os(b: &[u8]) -> Option<std::ffi::OsString> {
    use std::os::windows::ffi::OsStringExt;
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let w: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(std::ffi::OsString::from_wide(
        &w[..w.iter().position(|&u| u == 0).unwrap_or(w.len())],
    ))
}

unsafe fn tdh_astr(rec: &EVENT_RECORD, name: PCWSTR) -> Option<String> {
    let b = tdh_raw(rec, name)?;
    // The local Kernel-Process provider uses the system ANSI code page.
    decode_ansi(&b, CP_ACP)
}

fn decode_ansi(b: &[u8], code_page: u32) -> Option<String> {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    if end == 0 {
        return None;
    }
    // Strict conversion: never substitute replacement characters into an identity.
    let n = i32::try_from(end).ok()?;
    let mut wide = vec![0u16; end];
    let written = unsafe {
        MultiByteToWideChar(
            code_page,
            MB_ERR_INVALID_CHARS,
            b.as_ptr(),
            n,
            wide.as_mut_ptr(),
            n,
        )
    };
    if written == 0 {
        return None;
    }
    String::from_utf16(&wide[..written as usize]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_payload(
        pid: u32,
        size: u32,
        daddr: [u8; 4],
        saddr: [u8; 4],
        dport: u16,
        sport: u16,
    ) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&pid.to_le_bytes());
        v.extend_from_slice(&size.to_le_bytes());
        v.extend_from_slice(&daddr);
        v.extend_from_slice(&saddr);
        v.extend_from_slice(&dport.to_be_bytes());
        v.extend_from_slice(&sport.to_be_bytes());
        v.extend_from_slice(&[0u8; 16]); // startime/endtime/seqnum/connid
        v
    }

    #[test]
    fn tcpv4_send() {
        let p = v4_payload(4512, 1460, [52, 109, 8, 21], [192, 168, 1, 5], 443, 50123);
        let ev = parse_kernel_network(10, &p, 7).unwrap();
        assert_eq!(ev.pid, 4512);
        assert_eq!(ev.size, 1460);
        assert_eq!(ev.op, NetOp::Send);
        assert_eq!(ev.key.proto, Proto::Tcp);
        assert_eq!(ev.key.local, "192.168.1.5:50123".parse().unwrap());
        assert_eq!(ev.key.remote, "52.109.8.21:443".parse().unwrap());
    }

    #[test]
    fn udpv6_recv_and_mapped_v4() {
        let mut p = Vec::new();
        p.extend_from_slice(&77u32.to_le_bytes());
        p.extend_from_slice(&512u32.to_le_bytes());
        let remote: Ipv6Addr = "::ffff:8.8.8.8".parse().unwrap();
        let local: Ipv6Addr = "::ffff:10.0.0.2".parse().unwrap();
        p.extend_from_slice(&remote.octets());
        p.extend_from_slice(&local.octets());
        p.extend_from_slice(&53u16.to_be_bytes());
        p.extend_from_slice(&61000u16.to_be_bytes());
        p.extend_from_slice(&[0u8; 8]);
        let ev = parse_kernel_network(59, &p, 1).unwrap();
        assert_eq!(ev.op, NetOp::Recv);
        assert_eq!(ev.key.proto, Proto::Udp);
        assert_eq!(ev.key.remote, "8.8.8.8:53".parse().unwrap());
        assert_eq!(ev.key.local, "10.0.0.2:61000".parse().unwrap());
    }

    #[test]
    fn rejects_truncated_and_unknown() {
        assert!(parse_kernel_network(10, &[0u8; 10], 0).is_none());
        assert!(parse_kernel_network(26, &[0u8; 30], 0).is_none());
        assert!(parse_kernel_network(18, &[0u8; 64], 0).is_none()); // TCPCopy ignored
    }
}

#[test]
fn pr5_dns_disabled() {
    assert!(!dns_enabled(Err(5)));
}
