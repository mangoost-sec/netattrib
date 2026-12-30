//! Synthetic records and injected I/O failures. No capture session or network access.
use super::*;
use crate::aggregate::{Engine, EngineConfig, SortKey};
use crate::capture::etw::{NetEvent, NetOp};
use crate::model::{Attribution, FlowKey, Proto};
use crate::process::{ProcessTable, Seed};
use std::io::{self, ErrorKind};
use std::path::Path;
use std::sync::mpsc::{channel, sync_channel};

fn fixture() -> (Arc<Engine>, Receiver<Record>, Arc<Enricher>) {
    let (tx, rx) = sync_channel(8);
    let dns = Dns::new(false, 0);
    let enr = Arc::new(Enricher {
        dns: dns.clone(),
        services: Arc::default(),
    });
    let cfg = EngineConfig {
        coverage: crate::model::Coverage::Full,
        include_loopback: true,
        listening: false,
        inspect_binds: false,
        udp_idle: 1,
        poll_interval: 1,
        states: false,
        dns_events: false,
        etw: false,
    };
    let table = ProcessTable::new(Default::default(), std::sync::mpsc::sync_channel(1).0);
    let engine = Arc::new(Engine::new(cfg, table, Some(tx), dns));
    engine.on_process_start(Seed {
        pid: 333,
        ppid: 0,
        create_time: 1,
        session_id: 0,
        name: "app.exe".into(),
        path: Default::default(),
        attribution: Attribution::Exact,
        exit_time: None,
    });
    engine.on_net(NetEvent {
        pid: 333,
        ts: 2,
        op: NetOp::Connect,
        size: 0,
        key: FlowKey {
            proto: Proto::Tcp,
            local: "10.0.0.2:5050".parse().unwrap(),
            remote: "192.0.2.1:443".parse().unwrap(),
        },
    });
    (engine, rx, enr)
}

struct Fault {
    kind: ErrorKind,
    flush_only: bool,
    short: bool,
}
impl Write for Fault {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.flush_only {
            return Ok(buf.len());
        }
        if std::mem::take(&mut self.short) {
            return Ok(1);
        }
        Err(io::Error::new(self.kind, "write fault"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(self.kind, "flush fault"))
    }
}
fn fault(kind: ErrorKind, flush_only: bool) -> Fault {
    Fault {
        kind,
        flush_only,
        short: true,
    }
}
fn opts() -> WriterOpts {
    WriterOpts {
        dns_wait: Duration::ZERO,
        group: None,
    }
}

#[test]
fn stream_failures_preserve_first_error_and_drain_siblings() {
    let _guard = crate::console::test_lock();
    let (engine, rx, enr) = fixture();
    engine.shutdown(3);
    drop(engine);
    let bad_write = Destination::new("-o", Some(Path::new("primary")));
    let bad_flush = Destination::new("--log", Some(Path::new("audit")));
    let healthy = Destination::new("stdout", None);
    let writer = spawn_writer(
        rx,
        vec![
            (
                bad_write.clone(),
                Sink::JsonLines(Box::new(fault(ErrorKind::BrokenPipe, false))),
            ),
            (
                bad_flush.clone(),
                Sink::JsonLines(Box::new(fault(ErrorKind::Other, true))),
            ),
            (healthy.clone(), Sink::JsonLines(Box::new(io::sink()))),
        ],
        enr,
        opts(),
    )
    .unwrap();
    let result = writer.join(3); // two records delivered to the writer, one upstream drop
    assert!(result.is_err());
    let error = result.unwrap_err();
    assert!(
        error.contains("primary") && error.contains("audit"),
        "{error}"
    );
    assert!(bad_write.result().unwrap_err().contains("write fault"));
    assert!(bad_flush.result().unwrap_err().contains("flush fault"));
    assert_eq!(bad_write.counts(3), (1, 2, 0));
    assert_eq!(bad_flush.counts(3), (2, 1, 0));
    assert_eq!(healthy.counts(3), (2, 1, 2));
    assert!(!crate::console::stop_requested());
}

#[test]
fn only_stdout_broken_pipe_is_clean() {
    let _guard = crate::console::test_lock();
    for kind in [ErrorKind::BrokenPipe, ErrorKind::PermissionDenied] {
        for flush in [true, false] {
            let (engine, rx, enr) = fixture();
            drop(engine);
            let stdout = Destination::new("stdout", None);
            let log = Destination::new("--log", Some(Path::new("ok")));
            let result = spawn_writer(
                rx,
                vec![
                    (
                        stdout.clone(),
                        Sink::JsonLines(Box::new(fault(kind, flush))),
                    ),
                    (log.clone(), Sink::JsonLines(Box::new(io::sink()))),
                ],
                enr,
                opts(),
            )
            .unwrap()
            .join(1);
            assert_eq!(result.is_ok(), kind == ErrorKind::BrokenPipe);
            assert!(stdout.closed());
            assert_eq!(log.counts(1), (1, 0, 1));
            assert!(!crate::console::stop_requested());
        }
    }
}

#[test]
fn aggregate_and_summary_propagate_write_and_flush_errors() {
    let _guard = crate::console::test_lock();
    let (engine, _rx, enr) = fixture();
    let snap = engine.snapshot(&top::frame_opts(SortKey::Activity, 50));
    assert_eq!(snap.rows.len(), 1);
    for (kind, format) in [("summary", Format::JsonLines), ("aggregate", Format::Csv)] {
        for flush in [false, true] {
            for (file, code) in [
                (true, ErrorKind::BrokenPipe),
                (false, ErrorKind::Other),
                (false, ErrorKind::BrokenPipe),
            ] {
                let target = Destination::new(kind, file.then_some(Path::new("report")));
                let result = crate::write_aggregates(
                    &snap,
                    kind,
                    3,
                    format,
                    &target,
                    &mut fault(code, flush),
                    &enr,
                    &mut true,
                );
                assert_eq!(result.is_ok(), !file && code == ErrorKind::BrokenPipe);
                assert_eq!(target.counts(1).2, 0);
            }
        }
    }
}

#[test]
fn writer_join_failure_names_the_destination() {
    let _guard = crate::console::test_lock();
    struct Panics;
    impl Write for Panics {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("writer fault")
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (engine, rx, enr) = fixture();
    drop(engine);
    let log = Destination::new("--log", Some(Path::new("audit")));
    let result = spawn_writer(
        rx,
        vec![(log, Sink::JsonLines(Box::new(Panics)))],
        enr,
        opts(),
    )
    .unwrap()
    .join(1);
    assert!(result.unwrap_err().contains("audit"));
}

#[test]
fn late_summary_error_still_joins_feed_and_flushes_shutdown_close() {
    let _guard = crate::console::test_lock();
    struct Gate(Receiver<()>);
    impl Write for Gate {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.recv_timeout(Duration::from_secs(10)).unwrap();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (engine, rx, enr) = fixture();
    let (tx, log_rx) = sync_channel(2);
    let feed = crate::gui::Feed::spawn(rx, Some(tx)).unwrap();
    let (release, wait) = channel();
    let log = Destination::new("--log", Some(Path::new("audit")));
    let writer = spawn_writer(
        log_rx,
        vec![(log.clone(), Sink::JsonLines(Box::new(Gate(wait))))],
        enr,
        opts(),
    )
    .unwrap();
    engine.shutdown(3);
    let weak = Arc::downgrade(&engine);
    let drain = std::thread::spawn(move || {
        let error = crate::open_append(Path::new(""), Format::JsonLines, "")
            .map(|_| ())
            .map_err(|e| format!("summary: {e}"));
        crate::finish_output(engine, Some(feed), Some(writer), error)
    });
    let start = Instant::now();
    while weak.strong_count() != 0 {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "engine not dropped before joining feed"
        );
        std::thread::yield_now();
    }
    release.send(()).unwrap();
    release.send(()).unwrap();
    assert!(drain.join().unwrap().unwrap_err().contains("summary"));
    assert_eq!(log.counts(2), (2, 0, 2));
}

#[test]
fn late_output_and_writer_errors_are_combined() {
    let _guard = crate::console::test_lock();
    let (engine, rx, enr) = fixture();
    let log = Destination::new("--log", Some(Path::new("audit")));
    let writer = spawn_writer(
        rx,
        vec![(
            log,
            Sink::JsonLines(Box::new(fault(ErrorKind::Other, true))),
        )],
        enr,
        opts(),
    )
    .unwrap();
    engine.shutdown(3);
    let error =
        crate::finish_output(engine, None, Some(writer), Err("late summary".into())).unwrap_err();
    assert!(
        error.contains("late summary") && error.contains("audit"),
        "{error}"
    );
}

#[test]
fn cli_reserves_primary_group_log_and_summary_before_capture() {
    use clap::Parser;
    for options in [
        vec!["--csv", "-o", "alias", "--log", ".\\ALIAS"],
        vec![
            "--group",
            "--json-lines",
            "-o",
            "alias",
            "--summary",
            "dir\\..\\alias",
        ],
        vec!["--gui", "--log", "alias", "--summary", "alias"],
    ] {
        let cli = crate::Cli::try_parse_from(std::iter::once("netattrib").chain(options)).unwrap();
        let error = crate::reserve_outputs(&cli).err().unwrap();
        assert!(error.contains("conflicts"), "{error}");
    }
}

#[test]
fn pr4_spreadsheet_and_clipboard() {
    for prefix in ["=", "+", "-", "@", "＝", "＋", "－", "＠", "\t", "\r", "\n"] {
        let value = format!(" {prefix}1");
        let mut s = String::new();
        csv_field(&mut s, &value);
        assert!(s.trim_start_matches('"').starts_with('\''), "{s:?}");
        assert!(!clipboard(&value).contains(['\t', '\n', '\r']));
    }
}
#[test]
fn pr4_raw_flag() {
    use clap::Parser;
    assert!(crate::Cli::try_parse_from(["x", "--csv", "--raw-csv"]).is_ok());
}
#[test]
fn pr4_measured_zero_coverage() {
    let (_, rx, enr) = fixture();
    let mut s = String::new();
    json_record(&mut s, &rx.recv().unwrap(), &enr);
    assert!(s.contains(r#""bytes_coverage":"full""#));
    assert!(s.contains(r#""bytes_sent":0"#));
}
#[test]
fn pr4_group_text_and_single_csv_header() {
    let (engine, _rx, enr) = fixture();
    let snap = engine.snapshot(&top::frame_opts(SortKey::Activity, 50));
    let path = std::env::temp_dir().join(format!("netattrib-group-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let emit = |format| {
        crate::emit_aggregates(
            &snap,
            "summary",
            3,
            format,
            &Destination::new("group", Some(&path)),
            &enr,
            &mut true,
        )
    };
    emit(Format::Table).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    emit(Format::Csv).unwrap();
    emit(Format::Csv).unwrap();
    let csv = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(text.contains("app.exe") && !text.contains("\"process\":"));
    assert_eq!(csv.matches(CSV_AGG_HEADER).count(), 1);
}
#[test]
fn pr4_reject_bad_append() {
    let (engine, _rx, enr) = fixture();
    let snap = engine.snapshot(&top::frame_opts(SortKey::Activity, 50));
    let path = std::env::temp_dir().join(format!("netattrib-tail-{}", std::process::id()));
    for (format, tail) in [
        (Format::Csv, "wrong,schema\n"),
        (Format::JsonLines, "{\"x\":"),
        (Format::JsonLines, "{}"),
    ] {
        std::fs::write(&path, tail).unwrap();
        let result = crate::emit_aggregates(
            &snap,
            "summary",
            3,
            format,
            &Destination::new("report", Some(&path)),
            &enr,
            &mut true,
        );
        std::fs::remove_file(&path).unwrap();
        assert!(result.is_err());
    }
}
#[test]
fn pr4_untrusted_terminal_data() {
    let (engine, _, enr) = fixture();
    let mut s = engine.snapshot(&top::frame_opts(SortKey::Activity, 50));
    s.rows[0].name = "a\r\n\x1b[2J".into();
    let text = top::render_summary(&s, &enr, 160);
    assert!(!text.contains(['\r', '\x1b']));
}
#[test]
fn pr4_worker_failures_are_fallible() {
    for src in [
        include_str!("../gui/snapshot.rs"),
        include_str!("../dns.rs"),
        include_str!("../process/enrich.rs"),
        include_str!("mod.rs"),
    ] {
        assert!(!src.contains(".expect(\"spawn"));
    }
}

#[test]
fn pr4_unavailable_counts_are_not_zero() {
    let (_, rx, enr) = fixture();
    let mut r = rx.recv().unwrap();
    r.coverage = crate::model::Coverage::Unavailable;
    r.bytes_recv = None;
    r.bytes_sent = None;
    let mut json = String::new();
    json_record(&mut json, &r, &enr);
    assert!(json.contains(r#""bytes_sent":null"#));
    let mut csv = String::new();
    csv_record(&mut csv, &r, &enr, false);
    assert!(csv.contains(",unavailable,,,"));
}
