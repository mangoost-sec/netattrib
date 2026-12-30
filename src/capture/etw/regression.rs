//! No live ETW. The session API imports in the parent module are replaced in test builds.
use super::*;
use crate::console;
use crate::dns::Dns;
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::mpsc::channel;

const PID: u32 = 1234567;
const HANDLE: u64 = 123;
static INTERRUPT_START: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static START: AtomicU32 = AtomicU32::new(0);
static CONTROL: AtomicU32 = AtomicU32::new(0);
static CLOSE: AtomicU32 = AtomicU32::new(0);
static STOPS: AtomicU32 = AtomicU32::new(0);
static CLOSES: AtomicU32 = AtomicU32::new(0);
static STOP_HANDLE: AtomicU64 = AtomicU64::new(0);
static REQUIRED: AtomicU32 = AtomicU32::new(0);
static ENUMERATED: AtomicU32 = AtomicU32::new(0);

fn setup() -> std::sync::MutexGuard<'static, ()> {
    let guard = console::test_lock();
    ACTIVE_SESSION.store(0, Ordering::SeqCst);
    for v in [
        &START,
        &CONTROL,
        &CLOSE,
        &STOPS,
        &CLOSES,
        &ENUMERATED,
        &REQUIRED,
    ] {
        v.store(0, Ordering::SeqCst);
    }
    STOP_HANDLE.store(0, Ordering::SeqCst);
    guard
}

pub(super) unsafe fn start(
    h: &mut CONTROLTRACE_HANDLE,
    _: PCWSTR,
    _: *mut EVENT_TRACE_PROPERTIES,
) -> u32 {
    assert_eq!(ACTIVE_SESSION.load(Ordering::SeqCst), STARTING);
    if INTERRUPT_START.swap(false, Ordering::SeqCst) {
        console::request_stop();
    }
    h.Value = HANDLE;
    START.load(Ordering::SeqCst)
}

pub(super) unsafe fn control(
    h: CONTROLTRACE_HANDLE,
    _: PCWSTR,
    _: *mut EVENT_TRACE_PROPERTIES,
    op: u32,
) -> u32 {
    if op == EVENT_TRACE_CONTROL_STOP {
        STOPS.fetch_add(1, Ordering::SeqCst);
        STOP_HANDLE.store(h.Value, Ordering::SeqCst);
    }
    CONTROL.load(Ordering::SeqCst)
}

pub(super) unsafe fn close(_: PROCESSTRACE_HANDLE) -> u32 {
    CLOSES.fetch_add(1, Ordering::SeqCst);
    CLOSE.load(Ordering::SeqCst)
}

pub(super) unsafe fn enumerate(
    ptrs: *mut *mut EVENT_TRACE_PROPERTIES,
    capacity: u32,
    count: &mut u32,
) -> u32 {
    ENUMERATED.fetch_add(1, Ordering::SeqCst);
    *count = REQUIRED.load(Ordering::SeqCst);
    if capacity < *count {
        return 234;
    }
    // A name match with no application marker must never be stopped, even if
    // the encoded PID is gone. Only the second entry belongs to netattrib.
    *count = 2;
    for i in 0..2 {
        let p = *ptrs.add(i);
        if i == 1 {
            (*p).Wnode.Guid = session_guid(PID);
        }
        (*p).Wnode.Anonymous1.HistoricalContext = HANDLE;
        (*p).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        let name = wide(&format!("{SESSION_PREFIX}{PID}"));
        let dst = p
            .cast::<u8>()
            .add((*p).LoggerNameOffset as usize)
            .cast::<u16>();
        std::ptr::copy_nonoverlapping(name.as_ptr(), dst, name.len());
    }
    0
}

fn ctx() -> Arc<Consumer> {
    let dns = Dns::new(false, 0);
    let cfg = crate::EngineConfig {
        coverage: crate::model::Coverage::Full,
        include_loopback: false,
        listening: false,
        inspect_binds: false,
        udp_idle: 1,
        poll_interval: 1,
        states: false,
        dns_events: false,
        etw: true,
    };
    let table = crate::ProcessTable::new(Default::default(), std::sync::mpsc::sync_channel(1).0);
    Arc::new(Consumer {
        tcp_data: true,
        engine: Arc::new(Engine::new(cfg, table, None, dns)),
    })
}

#[test]
fn trace_worker_owns_context_until_return() {
    let _guard = setup();
    let controller = ctx();
    let weak = Arc::downgrade(&controller);
    let (entered, ready) = channel();
    let (release, wait) = channel();
    let worker = spawn_trace(&controller, move || {
        entered.send(()).unwrap();
        wait.recv().unwrap();
        0
    })
    .unwrap();
    ready.recv().unwrap();
    drop(controller);
    let live = weak.upgrade().is_some();
    console::request_stop();
    release.send(()).unwrap();
    worker.join().unwrap();
    assert!(live);
    assert!(weak.upgrade().is_none());
}

#[test]
fn failed_consumer_spawn_closes_the_open_trace_once() {
    let _guard = setup();
    CLOSE.store(6, Ordering::SeqCst);
    let err = ConsumerThread::after_open(
        PROCESSTRACE_HANDLE { Value: 7 },
        ctx(),
        Err(std::io::Error::other("spawn")),
    )
    .err()
    .unwrap();
    assert_eq!(CLOSES.load(Ordering::SeqCst), 1);
    assert!(err.contains("spawn") && err.contains("CloseTrace") && err.contains('6'));
}

fn consumer(run: impl FnOnce() -> u32 + Send + 'static) -> ConsumerThread {
    let controller = ctx();
    let worker = spawn_trace(&controller, run);
    ConsumerThread::after_open(PROCESSTRACE_HANDLE { Value: 7 }, controller, worker).unwrap()
}

#[test]
fn unexpected_trace_return_stops_capture_even_on_success() {
    for code in [0, 5] {
        let _guard = setup();
        let session = Arc::new(EtwSession::start("test").unwrap());
        let c = consumer(move || code);
        while !c.join.is_finished() {
            std::thread::yield_now();
        }
        let stopped = console::stop_requested();
        let mut capture = crate::Capture {
            session: Some(session),
            consumer: Some(c),
            poller: None,
        };
        let result = capture.shutdown();
        assert!(stopped);
        assert_eq!(STOPS.load(Ordering::SeqCst), 1);
        assert_eq!(CLOSES.load(Ordering::SeqCst), 1);
        let error = result.unwrap_err();
        assert!(error.contains("ProcessTrace") && error.contains(&code.to_string()));
    }
}

#[test]
fn requested_close_distinguishes_pending_from_error_and_joins() {
    for code in [ERROR_CTX_CLOSE_PENDING, 6] {
        let _guard = setup();
        console::request_stop();
        CLOSE.store(code, Ordering::SeqCst);
        let (finished, done) = channel();
        let c = consumer(move || {
            while CLOSES.load(Ordering::SeqCst) == 0 {
                std::thread::yield_now();
            }
            finished.send(()).unwrap();
            0
        });
        let result = c.close();
        done.try_recv().expect("joined after close");
        assert_eq!(CLOSES.load(Ordering::SeqCst), 1);
        if code == ERROR_CTX_CLOSE_PENDING {
            assert!(result.is_ok());
        } else {
            assert!(result.unwrap_err().contains("CloseTrace"));
        }
    }
}

#[test]
fn guard_cleans_up_on_group_open_and_poller_spawn_errors() {
    for poller_spawned in [true, false] {
        let _guard = setup();
        let (joined, done) = channel();
        let result = (|| -> Result<(), String> {
            let mut capture = crate::Capture {
                session: Some(Arc::new(EtwSession::start("test").unwrap())),
                consumer: Some(consumer(move || {
                    while CLOSES.load(Ordering::SeqCst) == 0 && !console::stop_requested() {
                        std::thread::yield_now();
                    }
                    let _ = joined.send(());
                    0
                })),
                poller: None,
            };
            if !poller_spawned {
                return Err("poller spawn".into());
            }
            capture.poller = Some(std::thread::spawn(|| Ok(())));
            crate::open_append(&std::path::PathBuf::new(), crate::output::Format::Table, "")
                .map_err(|e| e.to_string())?;
            Ok(())
        })();
        let stopped = console::stop_requested();
        console::request_stop();
        assert!(result.is_err());
        assert!(stopped);
        assert_eq!(STOPS.load(Ordering::SeqCst), 1);
        assert_eq!(CLOSES.load(Ordering::SeqCst), 1);
        done.try_recv().expect("worker joined before propagation");
    }
}

#[test]
fn shutdown_collects_poller_stop_close_and_consumer_failures() {
    let _guard = setup();
    let mut capture = crate::Capture {
        session: Some(Arc::new(EtwSession::start("test").unwrap())),
        consumer: Some(consumer(|| panic!("consumer failed"))),
        poller: Some(std::thread::spawn(|| panic!("poller failed"))),
    };
    CONTROL.store(5, Ordering::SeqCst);
    CLOSE.store(6, Ordering::SeqCst);
    let error = capture.shutdown().unwrap_err();
    for what in [
        "poller panicked",
        "STOP failed (error 5)",
        "CloseTrace failed (error 6)",
        "consumer panicked",
    ] {
        assert!(error.contains(what), "{error}");
    }
    assert_eq!(STOPS.load(Ordering::SeqCst), 1);
    assert_eq!(CLOSES.load(Ordering::SeqCst), 1);
    assert_eq!(ACTIVE_SESSION.load(Ordering::SeqCst), HANDLE);
}

#[test]
fn stop_during_start_is_handed_the_new_handle() {
    let _guard = setup();
    INTERRUPT_START.store(true, Ordering::SeqCst);
    assert!(matches!(EtwSession::start("test"), Err(ERROR_CANCELLED)));
    assert_eq!(STOP_HANDLE.load(Ordering::SeqCst), HANDLE);
    assert_eq!(STOPS.load(Ordering::SeqCst), 1);
    assert_eq!(ACTIVE_SESSION.load(Ordering::SeqCst), 0);
}

#[test]
fn colliding_session_is_never_stopped() {
    let _guard = setup();
    START.store(ERROR_ALREADY_EXISTS, Ordering::SeqCst);
    assert!(matches!(
        EtwSession::start("test"),
        Err(ERROR_ALREADY_EXISTS)
    ));
    assert_eq!(STOPS.load(Ordering::SeqCst), 0);
}

#[test]
fn stale_sweep_requires_complete_snapshot_and_confirmed_absence_after_enumeration() {
    use crate::process::query::SnapEntry;
    let _guard = setup();
    let entry = |pid| SnapEntry {
        pid,
        ppid: 0,
        create_time: 1,
        session_id: 0,
        name: "renamed.exe".into(),
    };
    let snap = vec![entry(4), entry(std::process::id())];
    for incomplete in [
        Err(std::io::Error::other("no snapshot")),
        Ok(vec![]),
        Ok(vec![entry(4)]),
    ] {
        sweep(incomplete, |_| Err(ERROR_INVALID_PARAMETER));
    }
    assert_eq!(ENUMERATED.load(Ordering::SeqCst), 0);
    let mut live = snap.clone();
    live.push(entry(PID));
    sweep(Ok(live), |_| Err(ERROR_INVALID_PARAMETER));
    for recheck in [Ok(()), Err(5), Err(1234), Err(0)] {
        sweep(Ok(snap.clone()), |_| recheck);
    }
    assert_eq!(STOPS.load(Ordering::SeqCst), 0);
    let before = ENUMERATED.load(Ordering::SeqCst);
    sweep(Ok(snap), |pid| {
        assert_eq!(pid, PID);
        assert!(ENUMERATED.load(Ordering::SeqCst) > before);
        Err(ERROR_INVALID_PARAMETER)
    });
    assert_eq!(STOPS.load(Ordering::SeqCst), 1);
}

#[test]
fn stop_and_flush_errors_are_reported_without_double_stop() {
    let _guard = setup();
    let s = EtwSession::start("test").unwrap();
    CONTROL.store(5, Ordering::SeqCst);
    let flush = s.flush();
    let stop = s.stop();
    drop(s);
    assert_eq!(STOPS.load(Ordering::SeqCst), 1);
    assert_eq!(flush, Err(5));
    assert!(matches!(stop, Err(5)));
}

#[test]
fn emergency_uses_acquired_handle_and_disarms_after_stop_or_absence() {
    for code in [0, ERROR_WMI_INSTANCE_NOT_FOUND] {
        let _guard = setup();
        let s = EtwSession::start("test").unwrap();
        CONTROL.store(code, Ordering::SeqCst);
        emergency_stop();
        drop(s);
        emergency_stop();
        assert_eq!(STOP_HANDLE.load(Ordering::SeqCst), HANDLE);
        assert_eq!(STOPS.load(Ordering::SeqCst), 1);
    }
}

fn network(ctx: &Consumer, id: u16, version: u8, opcode: u8, len: usize) {
    let mut rec = EVENT_RECORD {
        UserContext: std::ptr::from_ref(ctx).cast_mut().cast(),
        ..Default::default()
    };
    rec.EventHeader.ProviderId = KERNEL_NETWORK;
    let d = &mut rec.EventHeader.EventDescriptor;
    d.Id = id;
    d.Version = version;
    d.Opcode = opcode;
    let mut data = [0u8; 68];
    data[4] = 73;
    rec.UserData = data.as_mut_ptr().cast();
    rec.UserDataLength = len as u16;
    unsafe { dispatch(&rec) };
}

#[test]
fn pr2a_no_bytes_is_enforced_by_callback() {
    let mut c = ctx();
    Arc::get_mut(&mut c).unwrap().tcp_data = false;
    for (id, op) in [
        (10, 10),
        (11, 11),
        (26, 10),
        (27, 11),
        (42, 42),
        (59, 43),
        (28, 12),
    ] {
        network(&c, id, 0, op, 68);
    }
    assert_eq!(c.engine.counters.net_events.load(Ordering::Relaxed), 3);
}

#[test]
fn pr2a_filter_retry_is_specific_to_filter_errors() {
    for (code, retry) in [(5, false), (87, true), (50, true), (8, false)] {
        let params = ENABLE_TRACE_PARAMETERS {
            FilterDescCount: 1,
            ..Default::default()
        };
        let result =
            EtwSession::enable_filtered(params, |p| if p.FilterDescCount == 1 { code } else { 0 });
        assert_eq!(result, if retry { Ok(()) } else { Err(code) });
    }
}

#[test]
fn pr2a_network_requires_manifest_v0_descriptor_and_only_reads_prefix() {
    let c = ctx();
    let mut n = 0;
    for (op, full) in [
        (10, 36),
        (11, 28),
        (12, 44),
        (13, 28),
        (14, 28),
        (15, 44),
        (16, 28),
        (42, 28),
        (43, 28),
    ] {
        for (id, prefix, full) in [(op, 20, full), (op + 16, 44, full + 24)] {
            for len in [prefix - 1, prefix, full - 1, full] {
                network(&c, id, 0, op as u8, len);
            }
            network(&c, id, 1, op as u8, full);
            network(&c, id, 0, op as u8 + 1, full);
            n += 3;
            assert_eq!(
                c.engine.counters.net_events.load(Ordering::Relaxed),
                n,
                "id {id}"
            );
        }
    }
    assert_eq!(
        c.engine
            .counters
            .rejected_descriptors
            .load(Ordering::Relaxed),
        36
    );
    assert_eq!(
        c.engine
            .counters
            .short_network_records
            .load(Ordering::Relaxed),
        54
    );
}

#[test]
fn pr2a_dns_status_must_be_present_and_exactly_four_bytes() {
    for raw in [None, Some(vec![0; 3]), Some(vec![0; 5])] {
        assert_eq!(query_status(raw), None);
    }
    for code in [0u32, 9003] {
        assert_eq!(query_status(Some(code.to_le_bytes().to_vec())), Some(code));
    }
}

#[test]
fn pr2a_stop_name_uses_provider_ansi_and_bounded_terminator() {
    assert_eq!(
        decode_ansi(b"caf\xe9.exe\0tail", 1252).as_deref(),
        Some("café.exe")
    );
    assert_eq!(decode_ansi(b"abc", 1252).as_deref(), Some("abc"));
    assert_eq!(decode_ansi(b"\xff", 65001), None);
}

#[test]
fn pr2b_more_than_64_sessions() {
    let _guard = setup();
    let snap = [4, std::process::id()].map(|pid| crate::process::query::SnapEntry {
        pid,
        ppid: 0,
        create_time: 1,
        session_id: 0,
        name: Default::default(),
    });
    REQUIRED.store(65, Ordering::SeqCst);
    let stopped = sweep(Ok(snap.to_vec()), |_| Err(ERROR_INVALID_PARAMETER));
    assert_eq!(stopped.len(), 1);
    assert_eq!(STOPS.load(Ordering::SeqCst), 1);
}
#[test]
fn pr2b_logger_must_end_inside_declared_field() {
    let mut p = Props::new();
    p.logger[0] = 65;
    p.header.LogFileNameOffset = p.header.LoggerNameOffset + 2;
    assert_eq!(p.logger_name(), None);
    p.header.LogFileNameOffset = 0;
    p.header.Wnode.BufferSize = p.header.LoggerNameOffset + 2;
    assert_eq!(p.logger_name(), None);
    p.header.LoggerNameOffset += 1;
    assert_eq!(p.logger_name(), None);
}
#[test]
fn pr2b_exact_tdh_layouts() {
    assert_eq!(decode_u32(&[0; 5]), None);
    assert_eq!(decode_u64(&[0; 9]), None);
    assert_eq!(decode_wstr(&[65, 0, 1]), None);
    assert_eq!(decode_wstr(&[65, 0]).as_deref(), Some("A"));
}

#[test]
fn pr2b_unreasonable_session_count_is_an_error() {
    let _guard = setup();
    REQUIRED.store(u32::MAX, Ordering::SeqCst);
    assert!(matches!(enumerate_traces(), Err(ERROR_MORE_DATA)));
    assert_eq!(STOPS.load(Ordering::SeqCst), 0);
}
