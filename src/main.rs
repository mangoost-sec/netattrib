//! netattrib - per-executable network connection attribution for Windows.
//!
//! Data flow (see README.md for the full diagram):
//!
//! ```text
//!  ETW real-time session ──► etw-consumer ──┐
//!  (Kernel-Network/Process, DNS-Client)     │          ┌─► writer ──► console table / JSONL / CSV
//!                                           ├─► Engine ┤
//!  IP Helper tables ───────► poller ────────┘ (mutex)  ├─► Mode B frame renderer (main thread)
//!                                 │                    └─► GUI: gui-sampler ─► window (main thread)
//!                           ProcessTable ──► enrich (user) ──► enrich-files (sha256, signature)
//!  rdns-N (PTR) ◄── Dns cache ◄── DNS-Client events
//! ```

mod aggregate;
mod capture;
mod console;
mod dns;
mod filter;
mod gui;
mod model;
mod output;
mod process;
mod util;
mod win;

use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::mpsc::sync_channel;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};

use aggregate::{Engine, EngineConfig, SnapshotOpts, SortKey};
use capture::etw::{self, EtwSession};
use capture::iphlp::IpHelper;
use output::{Destination, Enricher, Format, Reservations, Sink};
use process::services::ServiceMap;
use process::ProcessTable;
use util::{TICKS_PER_MS, TICKS_PER_SEC};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SortArg {
    Activity,
    Conns,
    Active,
    Tx,
    Rx,
    Remotes,
    Name,
}

impl From<SortArg> for SortKey {
    fn from(s: SortArg) -> Self {
        match s {
            SortArg::Activity => SortKey::Activity,
            SortArg::Conns => SortKey::Conns,
            SortArg::Active => SortKey::Active,
            SortArg::Tx => SortKey::Tx,
            SortArg::Rx => SortKey::Rx,
            SortArg::Remotes => SortKey::Remotes,
            SortArg::Name => SortKey::Name,
        }
    }
}

/// Per-executable network connection attribution (ETW + IP Helper).
///
/// Without filters every process is monitored. Run elevated for event-driven ETW capture
/// (short-lived sockets, byte counters, DNS names); otherwise netattrib falls back to
/// IP Helper polling automatically. Started without arguments it opens the desktop GUI.
#[derive(Parser, Debug)]
#[command(name = "netattrib", version, about, long_about = None, after_help = EXAMPLES)]
struct Cli {
    /// Open the desktop GUI (the default when started without arguments). Combines with the
    /// capture options (filters, --no-etw, --include-loopback, --log, --summary, ...).
    #[arg(long, conflicts_with_all = ["group", "json_lines", "csv", "output", "duration"])]
    gui: bool,
    #[arg(long, hide = true, require_equals = true, requires = "gui")]
    gui_settings: Option<gui::Settings>,

    /// Stay in the console even without other arguments (live table of all connections).
    #[arg(long = "no-gui", conflicts_with = "gui")]
    no_gui: bool,

    /// Mode A: only processes whose image file name matches (glob, case-insensitive,
    /// repeatable; ".exe" optional). Microsoft Word is WINWORD.EXE.
    #[arg(short = 'e', long = "filter-exe", value_name = "NAME")]
    filter_exe: Vec<std::ffi::OsString>,

    /// Match an instance found at startup (repeatable). If absent, match the bare PID.
    #[arg(short = 'p', long = "filter-pid", value_name = "PID")]
    filter_pid: Vec<u32>,

    /// Mode A: only images whose full path matches (glob, case-insensitive, repeatable),
    /// e.g. "*\Microsoft Office\*".
    #[arg(long = "filter-path", value_name = "GLOB")]
    filter_path: Vec<std::ffi::OsString>,

    /// Also include child processes of matched processes.
    #[arg(long)]
    tree: bool,

    /// Mode B: aggregated live view grouped by executable path.
    #[arg(short = 'g', long)]
    group: bool,

    /// Emit JSON Lines (one object per event; per executable with --group).
    #[arg(long = "json-lines", conflicts_with = "csv")]
    json_lines: bool,

    /// Emit CSV with a header row.
    #[arg(long)]
    csv: bool,
    /// Allow raw text cells for machine readers. Prefer --json-lines for lossless data.
    #[arg(long, requires = "csv")]
    raw_csv: bool,

    /// Write the primary output to FILE (appends) instead of stdout.
    #[arg(short = 'o', long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Additionally stream every event as JSON Lines to FILE (works with any mode).
    #[arg(long, value_name = "FILE")]
    log: Option<PathBuf>,

    /// On exit, write a per-executable summary (JSON Lines) to FILE.
    #[arg(long, value_name = "FILE")]
    summary: Option<PathBuf>,

    /// Do not use ETW; poll IP Helper tables only (no elevation needed).
    #[arg(long = "no-etw")]
    no_etw: bool,

    /// Table poll interval in ms [default: 5000 with ETW (1000 while the session reports
    /// lost events), 250 polling-only].
    #[arg(long = "poll-ms", value_name = "MS", value_parser = clap::value_parser!(u64).range(50..=60_000))]
    poll_ms: Option<u64>,

    /// Skip per-packet TCP send/receive events (lowest overhead; no TCP byte counters).
    #[arg(long = "no-bytes")]
    no_bytes: bool,

    /// Disable reverse DNS (PTR) lookups; names observed via DNS-Client ETW are still used.
    #[arg(long = "no-rdns")]
    no_rdns: bool,

    /// Max time a record may wait for an in-flight PTR lookup before being written without
    /// a domain (0 = never wait). Output order is always preserved.
    #[arg(long = "dns-wait-ms", value_name = "MS", default_value_t = 400, value_parser = clap::value_parser!(u64).range(0..=10_000))]
    dns_wait_ms: u64,

    /// Emit DNS query records made by monitored processes (ETW only).
    #[arg(long = "dns-events")]
    dns_events: bool,

    /// Compute SHA-256 of each monitored executable (background, cached).
    #[arg(long)]
    hash: bool,

    /// Include listening TCP sockets and bound UDP sockets.
    #[arg(long)]
    listening: bool,

    /// Include loopback (127.0.0.0/8, ::1) traffic. Always on in the GUI and with a process
    /// filter, so applications behind a local proxy (127.0.0.1:10808 ...) stay visible.
    #[arg(long = "include-loopback")]
    include_loopback: bool,

    /// Do not emit TCP state-transition records.
    #[arg(long = "no-states")]
    no_states: bool,

    /// Close UDP flows after this many idle seconds.
    #[arg(long = "udp-idle", value_name = "SECS", default_value_t = 60, value_parser=seconds)]
    udp_idle: u64,

    /// Stop after SECS seconds.
    #[arg(long, value_name = "SECS",value_parser=seconds)]
    duration: Option<u64>,

    /// Mode B refresh / export interval in ms.
    #[arg(long, value_name = "MS", default_value_t = 1000, value_parser = clap::value_parser!(u64).range(100..=3_600_000))]
    interval: u64,

    /// Mode B sort order.
    #[arg(long, value_enum, default_value = "activity")]
    sort: SortArg,

    /// Disable ANSI colors (also honored: NO_COLOR environment variable).
    #[arg(long = "no-color")]
    no_color: bool,
}

const EXAMPLES: &str = "\
Examples (elevated prompt recommended):
  netattrib                                          desktop GUI (same as --gui)
  netattrib --no-gui                                 live table of every connection in the console
  netattrib --filter-exe winword.exe                 live Word connections
  netattrib -e winword --tree --dns-events           Word, its children, and its DNS lookups
  netattrib --filter-pid 4512 --json-lines -o w.jsonl
  netattrib --group                                  live per-executable view
  netattrib --group --json-lines --interval 10000    aggregate records every 10 s (SIEM)
  netattrib --csv --duration 60 > conns.csv          one-minute capture of everything";

type WriterBox = Box<dyn Write + Send>;
fn open_append(
    p: &std::path::Path,
    format: Format,
    schema: &str,
) -> std::io::Result<(WriterBox, bool)> {
    use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
    let mut f = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(p)?;
    let len = f.metadata()?.len();
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "incompatible schema or incomplete append record",
        )
    };
    if len != 0 {
        f.seek(SeekFrom::End(-1))?;
        let mut byte = [0];
        f.read_exact(&mut byte)?;
        if byte[0] != b'\n' {
            return Err(invalid());
        }
        match format {
            Format::Csv | Format::RawCsv => {
                f.rewind()?;
                let mut reader = BufReader::new(&mut f);
                let mut line = String::new();
                reader.read_line(&mut line)?;
                if line.trim_end_matches(['\r', '\n']) != schema {
                    return Err(invalid());
                }
                // Quoted fields can contain line breaks. Validate logical row boundaries,
                // not just the final byte, before allowing any append.
                let columns = schema.split(',').count();
                let mut quoted = false;
                let mut count = 1;
                loop {
                    line.clear();
                    if reader.read_line(&mut line)? == 0 {
                        break;
                    }
                    for c in line.bytes() {
                        match c {
                            b'"' => quoted = !quoted,
                            b',' if !quoted => count += 1,
                            _ => (),
                        }
                    }
                    if !quoted {
                        if count != columns {
                            return Err(invalid());
                        }
                        count = 1;
                    }
                }
                if quoted {
                    return Err(invalid());
                }
            }
            Format::JsonLines => {
                // Our JSONL writer emits compact objects, terminated by LF or CRLF.
                let mut tail = [0; 3];
                if len < 3 {
                    return Err(invalid());
                }
                f.seek(SeekFrom::End(-3))?;
                f.read_exact(&mut tail)?;
                if !tail.ends_with(b"}\n") && !tail.ends_with(b"}\r\n") {
                    return Err(invalid());
                }
            }
            Format::Table => {}
        }
    }
    Ok((Box::new(BufWriter::with_capacity(64 * 1024, f)), len != 0))
}

fn note(msg: impl AsRef<str>) {
    let _ = writeln!(
        std::io::stderr(),
        "netattrib: {}",
        output::plain(msg.as_ref())
    );
}

fn main() -> ExitCode {
    // First, before any thread starts or library loads on demand.
    win::restrict_dll_search();
    // No arguments at all (e.g. double-clicked in Explorer): open the GUI.
    let bare = std::env::args_os().len() <= 1;
    let mut cli = Cli::parse();
    cli.gui |= bare;
    let gui = cli.gui;
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            note(format!("error: {}", e));
            if gui {
                gui::error_box(&format!("netattrib: {}", e));
            }
            ExitCode::FAILURE
        }
    }
}

/// Preserve both the triggering error and any failures encountered shutting down.
fn combine(first: Result<(), String>, second: Result<(), String>) -> Result<(), String> {
    match (first, second) {
        (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        (Err(e), _) | (_, Err(e)) => Err(e),
        _ => Ok(()),
    }
}

/// Own each resource as it is acquired, including during partial startup.
struct Capture {
    session: Option<Arc<EtwSession>>,
    consumer: Option<etw::ConsumerThread>,
    poller: Option<std::thread::JoinHandle<Result<(), String>>>,
}

impl Capture {
    fn start_workers(
        &mut self,
        engine: Arc<Engine>,
        enricher: &Enricher,
        poll_ms: u64,
        inspect_binds: bool,
        tcp_data: bool,
    ) -> Result<(), String> {
        if let Some(session) = &self.session {
            let ctx = Arc::new(etw::Consumer {
                tcp_data,
                engine: engine.clone(),
            });
            self.consumer = Some(etw::start_consumer(session, ctx)?);
        }
        let session = self.session.clone();
        let services = enricher.services.clone();
        self.poller = Some(
            std::thread::Builder::new()
                .name("poller".into())
                .spawn(move || {
                    let _notify = console::StopOnExit;
                    poll_loop(engine, services, session, poll_ms, inspect_binds)
                })
                .map_err(|e| format!("cannot spawn poller: {e}"))?,
        );
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), String> {
        self.stop_workers(None)
    }
    fn stop_workers(&mut self, engine: Option<&Engine>) -> Result<(), String> {
        console::request_stop();
        let mut result = Ok(());
        if let Some(poller) = self.poller.take() {
            result = poller
                .join()
                .unwrap_or_else(|_| Err("poller panicked".into()));
        }
        if let Some(session) = self.session.take() {
            let stopped = session.stop();
            if let Some(engine) = engine {
                observe_loss(engine, stopped.ok().flatten());
            }
            if let Err(code) = stopped {
                result = combine(
                    result,
                    Err(format!("ControlTrace STOP failed (error {code})")),
                );
            }
        }
        if let Some(consumer) = self.consumer.take() {
            result = combine(result, consumer.close());
        }
        if console::capture_failed() {
            result = combine(result, Err("capture callback or cache failed".into()));
        }
        result
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        // Explicit shutdown normally returns errors to run(). Still stop and join
        // on early propagation (e.g. snapshot/sink failure) or unwinding.
        if self.session.is_some() || self.poller.is_some() || self.consumer.is_some() {
            if let Err(e) = self.shutdown() {
                note(e);
            }
        }
    }
}

fn reserve_outputs(cli: &Cli) -> Result<Reservations, String> {
    Reservations::new([&cli.output, &cli.log, &cli.summary].into_iter().flatten())
        .map_err(|e| format!("output destinations: {e}"))
}

fn seconds(input: &str) -> Result<u64, String> {
    let secs = input.parse::<u64>().map_err(|e| e.to_string())?;
    if secs.checked_mul(TICKS_PER_SEC).is_none()
        || Instant::now()
            .checked_add(Duration::from_secs(secs))
            .is_none()
    {
        return Err("timeout out of range".into());
    }
    Ok(secs)
}

fn run(cli: Cli) -> Result<(), String> {
    let udp_idle = cli
        .udp_idle
        .max(1)
        .checked_mul(TICKS_PER_SEC)
        .ok_or("--udp-idle out of range")?;
    // Check names and existing file identities before any capture or sink opens.
    let mut reserved = reserve_outputs(&cli)?;
    let format = if cli.json_lines {
        Format::JsonLines
    } else if cli.raw_csv {
        Format::RawCsv
    } else if cli.csv {
        Format::Csv
    } else {
        Format::Table
    };
    let stdout_console = cli.output.is_none() && console::stdout_is_console();
    let (color, tui) = display_modes(
        cli.no_color || std::env::var_os("NO_COLOR").is_some(),
        cli.group && format == Format::Table && stdout_console,
        console::enable_vt,
    );
    let gui = cli.gui;
    if gui {
        gui::detach_private_console();
    }

    std::panic::set_hook({
        let default = std::panic::take_hook();
        Box::new(move |info| {
            etw::emergency_stop();
            console::restore_tui();
            default(info);
            // The release build aborts right after this; a GUI started from Explorer has no
            // console to show why.
            if gui {
                use windows_sys::core::w;
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    MessageBoxW, MB_ICONERROR, MB_OK,
                };
                unsafe {
                    MessageBoxW(
                        std::ptr::null_mut(),
                        w!("netattrib stopped unexpectedly."),
                        w!("netattrib"),
                        MB_OK | MB_ICONERROR,
                    );
                }
            }
        })
    });
    console::install_ctrl_handler(gui)?;

    let elevated = win::is_elevated();
    let debug_priv = elevated && win::enable_debug_privilege();

    let services = Arc::new(ServiceMap::default());
    services.refresh();
    let dns = dns::Dns::new(!cli.no_rdns, 4);
    let enricher = Arc::new(Enricher {
        dns: dns.clone(),
        services: services.clone(),
    });

    // ETW first, snapshot second: any process born in between shows up in both and is
    // de-duplicated by (pid, create_time) - there is no blind window.
    use gui::EtwUnavailable;
    let mut dns_client = false;
    let mut etw_reason = EtwUnavailable::default();
    let session = if cli.no_etw {
        etw_reason = EtwUnavailable::Disabled;
        None
    } else {
        let stale = etw::cleanup_stale_sessions();
        if !stale.is_empty() {
            note(format!(
                "stopped {} stale ETW session(s): {}",
                stale.len(),
                stale.join(", ")
            ));
        }
        let name = format!("{}{}", etw::SESSION_PREFIX, std::process::id());
        use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_CANCELLED};
        match EtwSession::start(&name) {
            Ok(s) => match etw::enable_providers(&s, !cli.no_bytes) {
                Ok(enabled) => {
                    dns_client = enabled;
                    Some(Arc::new(s))
                }
                Err((prov, e)) => {
                    s.stop().map_err(|code| format!("{prov} enable failed (error {e}); ControlTrace STOP failed (error {code})"))?;
                    etw_reason = EtwUnavailable::Provider(prov, e);
                    None
                }
            },
            Err(ERROR_CANCELLED) if console::stop_requested() => return Ok(()),
            Err(code) if console::stop_requested() => {
                return Err(format!("ETW startup or STOP failed (error {code})"));
            }
            Err(ERROR_ALREADY_EXISTS) => {
                return Err(format!("ETW session {name} already exists; left untouched"));
            }
            Err(5) => {
                etw_reason = EtwUnavailable::AccessDenied;
                None
            }
            Err(e) => {
                etw_reason = EtwUnavailable::StartTrace(e);
                None
            }
        }
    };
    let etw_on = session.is_some();
    let mut capture = Capture {
        session,
        consumer: None,
        poller: None,
    };
    // With ETW, table polls only reconcile TCP states and closes ETW may not report, so a
    // slow cadence suffices; polling-only mode needs it fast to catch short connections.
    let poll_ms = cli.poll_ms.unwrap_or(if etw_on { 5000 } else { 250 });

    let snap = process::query::snapshot().map_err(|e| format!("process snapshot: {}", e))?;
    let mut filter =
        filter::Filter::new(&cli.filter_exe, &cli.filter_path, &cli.filter_pid, cli.tree);
    for pid in filter.bind_pids(&snap) {
        note(format!(
            "warning: PID {} is not running; it will match a future process with that PID",
            pid
        ));
    }
    for (pat, similar) in filter.suggestions(&snap) {
        if similar.is_empty() {
            note(format!(
                "no running process matches --filter-exe '{}' yet (waiting for it to start)",
                pat
            ));
        } else {
            note(format!(
                "no running process matches --filter-exe '{}'; similar: {} (patterns like '*word*' also work)",
                pat,
                similar.join(", ")
            ));
        }
    }
    let filter_desc = filter.describe();
    // Through a system proxy (v2rayN & co.) an application's only sockets go to 127.0.0.1:
    // dropping loopback would hide the very process being watched.
    let include_loopback = cli.include_loopback || gui || !filter.is_empty();

    let (enrich_tx, enrich_rx) = sync_channel(4096);
    // The GUI flags unsigned processes, so it verifies every image's signature.
    // The enrichment worker exits with the engine sender; never wait for a long hash.
    process::enrich::spawn(enrich_rx, cli.hash, gui);
    let mut table = ProcessTable::new(filter, enrich_tx);
    table.load_snapshot(snap);

    // Sinks: the primary stream (unless the TUI or GUI owns the output) plus an optional
    // JSONL log.
    let group = cli
        .group
        .then(|| Destination::new("--group", cli.output.as_deref()));
    let mut sinks = Vec::new();
    if !cli.group && !gui {
        let (w, header): (WriterBox, bool) = match &cli.output {
            Some(p) => open_append(p, format, output::CSV_HEADER)
                .map_err(|e| format!("{}: {}", p.display(), e))?,
            None => (
                Box::new(BufWriter::with_capacity(64 * 1024, std::io::stdout())),
                false,
            ),
        };
        let sink = match format {
            Format::Table => Sink::Table(output::table::StreamTable::new(stdout_console, color), w),
            Format::JsonLines => Sink::JsonLines(w),
            Format::Csv | Format::RawCsv => Sink::Csv {
                w,
                header,
                raw: cli.raw_csv,
            },
        };
        let label = if cli.output.is_some() { "-o" } else { "stdout" };
        sinks.push((Destination::new(label, cli.output.as_deref()), sink));
    }
    if let Some(p) = &cli.log {
        let (log, _) = open_append(p, Format::JsonLines, "")
            .map_err(|e| format!("--log {}: {e}", p.display()))?;
        sinks.push((Destination::new("--log", Some(p)), Sink::JsonLines(log)));
        if gui {
            // A new log now has an identity too; keep it even if later renamed.
            reserved = reserve_outputs(&cli)?;
        }
    }
    let (out_tx, out_rx) = sync_channel(65_536);
    let writer_opts = output::WriterOpts {
        group: group.clone(),
        dns_wait: Duration::from_millis(if cli.no_rdns { 0 } else { cli.dns_wait_ms }),
    };
    let has_sinks = !sinks.is_empty();
    // GUI: the engine's records go to the window's feed (recently closed connections), which
    // forwards them to the `--log` writer.
    let (out_tx, writer, gui_feed) = if gui {
        let (log_tx, log_rx) = sync_channel(65_536);
        let writer = has_sinks
            .then(|| output::spawn_writer(log_rx, sinks, enricher.clone(), writer_opts))
            .transpose()?;
        let feed = gui::Feed::spawn(out_rx, has_sinks.then_some(log_tx))?;
        (Some(out_tx), writer, Some(feed))
    } else {
        let writer = has_sinks
            .then(|| output::spawn_writer(out_rx, sinks, enricher.clone(), writer_opts))
            .transpose()?;
        (has_sinks.then_some(out_tx), writer, None)
    };

    let cfg = EngineConfig {
        coverage: if !etw_on {
            model::Coverage::Unavailable
        } else if cli.no_bytes {
            model::Coverage::UdpOnly
        } else {
            model::Coverage::Full
        },
        include_loopback,
        listening: cli.listening,
        inspect_binds: gui,
        udp_idle,
        poll_interval: poll_ms * TICKS_PER_MS,
        states: !cli.no_states,
        dns_events: cli.dns_events,
        etw: etw_on,
    };
    let engine = Arc::new(Engine::new(cfg, table, out_tx, dns.clone()));

    let mode = if etw_on { "ETW+poll" } else { "poll-only" };
    note(format!(
        "mode {} | {} | SeDebugPrivilege {} | poll {} ms | filter: {}",
        mode,
        if elevated { "elevated" } else { "not elevated" },
        if debug_priv { "on" } else { "off" },
        poll_ms,
        filter_desc
    ));
    if !etw_on {
        note(format!(
            "ETW unavailable ({}): connections shorter than {} ms may be missed; no byte counters or DNS-observed names",
            etw_reason, poll_ms
        ));
    }

    let startup = capture.start_workers(
        engine.clone(),
        &enricher,
        poll_ms,
        cli.listening || gui,
        !cli.no_bytes,
    );
    let deadline = cli
        .duration
        .map(|s| {
            Instant::now()
                .checked_add(Duration::from_secs(s))
                .ok_or_else(|| "--duration out of range".to_string())
        })
        .transpose();
    let startup = startup.and_then(|_| deadline.as_ref().map(|_| ()).map_err(Clone::clone));
    let deadline = deadline.ok().flatten();
    let timed_out = || deadline.is_some_and(|d| Instant::now() >= d);
    let sort: SortKey = cli.sort.into();
    let mut csv_header = true;
    // Defer all producer/UI/export errors until producers and sinks are drained.
    let result = if let Err(error) = startup {
        Err(error)
    } else if console::stop_requested() {
        Ok(())
    } else if let Some(feed) = &gui_feed {
        let info = gui::Info {
            reserved,
            etw: etw_on,
            dns_client,
            ptr: dns.ptr_enabled(),
            initial_settings: cli.gui_settings,
            tcp_bytes: etw_on && !cli.no_bytes,
            hash_images: cli.hash,
            elevated,
            debug_priv,
            etw_reason,
            poll_ms,
            filter: filter_desc.clone(),
        };
        gui::run(engine.clone(), enricher.clone(), feed, info)
    } else if let Some(dest) = &group {
        if tui {
            run_tui(
                &engine,
                &enricher,
                &filter_desc,
                mode,
                sort,
                cli.interval,
                color,
                &timed_out,
                dest,
            );
        } else {
            run_group_export(
                &engine,
                &enricher,
                format,
                dest,
                sort,
                cli.interval,
                &timed_out,
                &mut csv_header,
            );
        }
        // A failed group sink (including a closed stdout pipe) must not stop a healthy log.
        if dest.closed() && writer.is_some() {
            while !console::stop_requested() && !timed_out() {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        dest.result()
    } else {
        while !console::stop_requested() && !timed_out() {
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    };

    // ---- orderly shutdown -------------------------------------------------------------
    let mut result = combine(result, capture.stop_workers(Some(&engine)));
    let now = util::now();
    engine.tick(now);

    let summary_opts = SnapshotOpts {
        sort,
        max_rows: usize::MAX,
        remotes_per_row: 1000,
        dns_per_row: 1000,
        live_limit: 0,
        changed_since: 0,
    };
    let final_snap = engine.final_snapshot(&summary_opts);
    engine.shutdown(now);

    // Save late output failures. No early return before dropping the engine,
    // draining the GUI feed, and joining the writer (in that order).
    if let Some(path) = &cli.summary {
        let dest = Destination::new("--summary", Some(path));
        let summary = emit_aggregates(
            &final_snap,
            "summary",
            now,
            Format::JsonLines,
            &dest,
            &enricher,
            &mut false,
        );
        dest.report(0);
        result = combine(result, summary);
    }
    if let Some(dest) = group {
        if !dest.closed() {
            let final_group = emit_aggregates(
                &final_snap,
                "summary",
                now,
                format,
                &dest,
                &enricher,
                &mut csv_header,
            );
            result = combine(result, final_group);
        }
        dest.report(0);
    }
    finish_output(engine, gui_feed, writer, result)
}

fn finish_output(
    engine: Arc<Engine>,
    gui_feed: Option<gui::Feed>,
    writer: Option<output::Writer>,
    mut result: Result<(), String>,
) -> Result<(), String> {
    let c = &engine.counters;
    let events = c.etw_events.load(Ordering::Relaxed);
    let lost = *c.loss.lock().unwrap();
    let dns = engine.dns_stats();
    let dropped = c.dropped.load(Ordering::Relaxed);
    let accepted = c.accepted.load(Ordering::Relaxed);
    let unattributed = c.unattributed.load(Ordering::Relaxed);
    for (label, counter) in [
        ("process snapshot failures", &c.snapshot_failures),
        ("unsupported network descriptors", &c.rejected_descriptors),
        ("short v0 network payloads", &c.short_network_records),
        ("DNS decode failures", &c.dns_decode_failures),
        ("unavailable ANSI stop names", &c.stop_name_failures),
        ("unresolved DNS completions", &c.dns_unresolved),
        ("pending DNS overflows", &c.dns_overflow),
    ] {
        let count = counter.load(Ordering::Relaxed);
        if count != 0 {
            note(format!("warning: {label}: {count}"));
        }
    }
    drop(engine);
    let gui = gui_feed.is_some();
    if let Some(feed) = gui_feed {
        result = combine(result, feed.join());
    }
    if let Some(writer) = writer {
        result = combine(result, writer.finish(accepted.saturating_add(dropped), gui));
    }
    for (label, counter) in [
        ("PTR wait high-water releases", &dns.stats.forced),
        ("PTR failures", &dns.stats.ptr_errors),
        ("negative PTR responses", &dns.stats.ptr_negative),
        ("skipped enrichment jobs", &process::enrich::SKIPPED),
    ] {
        let n = counter.load(Ordering::Relaxed);
        if n != 0 {
            note(format!("{label}: {n}"));
        }
    }
    result?;
    note(format!("done: {events} ETW events, {lost} lost in kernel, {accepted} accepted into output queue, {dropped} dropped, {unattributed} unattributed"));
    Ok(())
}

fn poll_loop(
    engine: Arc<Engine>,
    services: Arc<ServiceMap>,
    session: Option<Arc<EtwSession>>,
    poll_ms: u64,
    inspect_binds: bool,
) -> Result<(), String> {
    /// While ETW reports kernel-side losses, polling tightens to this interval for
    /// `DEGRADED_HOLD` so the tables cover for the events that were dropped.
    const DEGRADED_POLL_MS: u64 = 1000;
    const DEGRADED_HOLD: Duration = Duration::from_secs(60);
    let mut iph = IpHelper::default();
    let (mut tcp, mut udp) = (Vec::with_capacity(1024), Vec::new());
    let etw_on = session.is_some();
    let mut last_services = Instant::now();
    let mut last_stats = Instant::now();
    let mut last_snapshot = Instant::now();
    let mut snapper = process::query::Snapshotter::default();
    let mut warned = false;
    let mut retry_snapshot = false;
    let mut udp_warned = [false; 2];
    let mut degraded_until: Option<Instant> = None;
    while !console::stop_requested() {
        let started = Instant::now();
        if let Some(s) = &session {
            // Push buffered events to the consumer before reading the tables, so sockets the
            // tables report are, as far as possible, already known from ETW.
            s.flush()
                .map_err(|code| format!("ControlTrace FLUSH failed (error {code})"))?;
        }
        let t1 = util::now();
        let tcp_ok = iph.tcp(&mut tcp);
        let mut status = aggregate::PollStatus::default();
        if inspect_binds {
            let [v4, v6] = iph.udp(&mut udp);
            status.udp4_error = v4.err();
            status.udp6_error = v6.err();
            for (i, (family, read)) in [(4, v4), (6, v6)].into_iter().enumerate() {
                if let Err(code) = read {
                    if !udp_warned[i] {
                        note(format!("warning: GetExtendedUdpTable IPv{family} failed (error {code}); keeping previous bindings"));
                    }
                }
                udp_warned[i] = read.is_err();
            }
        }
        // Snapshot *after* reading the tables: a PID whose current instance was created
        // after t1 cannot be the owner the table reported (PID reuse in between). It costs
        // milliseconds on busy hosts, so only when a new socket needs attributing (plus a
        // slow periodic refresh for exit bookkeeping).
        if !etw_on
            && tcp_ok.is_ok()
            && (retry_snapshot
                || engine.has_unknown_rows(&tcp, &udp)
                || last_snapshot.elapsed() >= Duration::from_secs(5))
        {
            match snapper.take() {
                Ok(snap) => {
                    engine.on_process_snapshot(&snap, util::now());
                    last_snapshot = Instant::now();
                    retry_snapshot = false;
                }
                Err(err) => {
                    if !retry_snapshot {
                        note(format!(
                            "warning: process snapshot failed: {err}; deferring poll and retrying"
                        ));
                    }
                    status.snapshot_failed = true;
                    retry_snapshot = true;
                }
            }
        }
        match tcp_ok {
            Ok(()) => engine.on_poll(&tcp, &udp, t1, status),
            Err(e) if !warned => {
                warned = true;
                note(format!("warning: GetExtendedTcpTable failed (error {})", e));
            }
            Err(_) => {}
        }
        engine.tick(util::now());
        if last_services.elapsed() >= Duration::from_secs(10) {
            last_services = Instant::now();
            services.refresh();
        }
        if let Some(s) = &session {
            if last_stats.elapsed() >= Duration::from_secs(2) {
                last_stats = Instant::now();
                if observe_loss(&engine, s.stats()) {
                    degraded_until = Some(Instant::now() + DEGRADED_HOLD);
                }
            }
        }
        if degraded_until.is_some_and(|t| Instant::now() >= t) {
            degraded_until = None;
        }
        // Housekeeping (confirmation windows, UDP idle, pending attribution) must run at
        // least once a second even when table polls are infrequent.
        let poll_period = Duration::from_millis(if retry_snapshot {
            poll_ms.min(250)
        } else if degraded_until.is_some() {
            poll_ms.min(DEGRADED_POLL_MS)
        } else {
            poll_ms
        });
        let mut last_tick = Instant::now();
        while started.elapsed() < poll_period && !console::stop_requested() {
            std::thread::sleep(Duration::from_millis(20).min(poll_period));
            if last_tick.elapsed() >= Duration::from_secs(1) {
                last_tick = Instant::now();
                engine.tick(util::now());
                if let Some(s) = &session {
                    if last_stats.elapsed() >= Duration::from_secs(2) {
                        last_stats = Instant::now();
                        if observe_loss(&engine, s.stats()) {
                            degraded_until = Some(Instant::now() + DEGRADED_HOLD);
                            if poll_ms > DEGRADED_POLL_MS {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn write_stdout(dest: &Destination, bytes: &[u8], records: u64) {
    let mut stdout = std::io::stdout().lock();
    dest.write(records, || stdout.write_all(bytes));
    dest.flush(|| stdout.flush());
}

#[allow(clippy::too_many_arguments)]
fn run_tui(
    engine: &Engine,
    enricher: &Enricher,
    filter: &str,
    mode: &'static str,
    sort: SortKey,
    interval_ms: u64,
    color: bool,
    timed_out: &dyn Fn() -> bool,
    dest: &Destination,
) {
    console::TUI_ACTIVE.store(true, Ordering::SeqCst);
    write_stdout(dest, b"\x1b[?1049h\x1b[?25l\x1b[2J", 0);
    let mut last_events = engine.counters.etw_events.load(Ordering::Relaxed);
    let mut last_t = Instant::now();
    let mut rate = 0u64;
    let frame_period = Duration::from_millis(interval_ms);
    while !dest.closed() && !console::stop_requested() && !timed_out() {
        let (w, h) = console::size().unwrap_or((120, 40));
        let ev = engine.counters.etw_events.load(Ordering::Relaxed);
        let dt = last_t.elapsed().as_secs_f64();
        if dt >= 0.5 {
            rate = ((ev - last_events) as f64 / dt) as u64;
            last_events = ev;
            last_t = Instant::now();
        }
        let snap = engine.snapshot(&output::top::frame_opts(sort, h));
        let status = output::top::Status {
            mode,
            now: util::now(),
            started: engine.started,
            events_per_sec: rate,
            lost: *engine.counters.loss.lock().unwrap(),
            dropped: engine.counters.dropped.load(Ordering::Relaxed),
            filter: filter.to_string(),
            sort,
        };
        let frame = output::top::render_frame(&snap, &status, enricher, w, h, color);
        write_stdout(dest, frame.as_bytes(), 1);
        if dest.closed() {
            break;
        }
        let t = Instant::now();
        while t.elapsed() < frame_period && !console::stop_requested() && !timed_out() {
            std::thread::sleep(Duration::from_millis(50));
            // Redraw promptly after a resize instead of waiting for the next tick.
            if console::size().unwrap_or((w, h)) != (w, h) {
                break;
            }
        }
    }
    write_stdout(dest, console::LEAVE_TUI.as_bytes(), 0);
    console::TUI_ACTIVE.store(false, Ordering::SeqCst);
}

fn emit_aggregates(
    snap: &aggregate::TopSnapshot,
    kind: &str,
    ts: util::FileTime,
    format: Format,
    dest: &Destination,
    enricher: &Enricher,
    csv_header: &mut bool,
) -> Result<(), String> {
    let mut slot = dest.direct.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() {
        *slot = Some(match &dest.path {
            Some(p) => match open_append(p, format, output::CSV_AGG_HEADER) {
                Ok((w, nonempty)) => {
                    *csv_header = !nonempty;
                    w
                }
                Err(e) => {
                    dest.open_failed(e, snap.rows.len());
                    return dest.result();
                }
            },
            None => Box::new(std::io::stdout()),
        });
    }
    write_aggregates(
        snap,
        kind,
        ts,
        format,
        dest,
        slot.as_deref_mut().unwrap(),
        enricher,
        csv_header,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_aggregates(
    snap: &aggregate::TopSnapshot,
    kind: &str,
    ts: util::FileTime,
    format: Format,
    dest: &Destination,
    w: &mut dyn Write,
    enricher: &Enricher,
    csv_header: &mut bool,
) -> Result<(), String> {
    if format == Format::Table {
        let width = if dest.path.is_some() {
            160
        } else {
            console::size().map(|(w, _)| w).unwrap_or(160)
        };
        let text = output::top::render_summary(snap, enricher, width);
        dest.write(snap.rows.len() as u64, || w.write_all(text.as_bytes()));
        dest.flush(|| w.flush());
        return dest.result();
    }
    let mut s = String::new();
    for row in &snap.rows {
        s.clear();
        match format {
            Format::Csv | Format::RawCsv => {
                if *csv_header {
                    *csv_header = false;
                    s.push_str(output::CSV_AGG_HEADER);
                    s.push('\n');
                }
                output::csv_aggregate(&mut s, kind, ts, row, enricher, format == Format::RawCsv);
            }
            _ => output::json_aggregate(&mut s, kind, ts, row, enricher),
        }
        s.push('\n');
        dest.write(1, || w.write_all(s.as_bytes()));
    }
    dest.flush(|| w.flush());
    dest.result()
}

/// Mode B without a TUI: periodic incremental aggregate records (only executables with
/// activity since the previous interval), suitable for SIEM ingestion.
#[allow(clippy::too_many_arguments)]
fn run_group_export(
    engine: &Engine,
    enricher: &Enricher,
    format: Format,
    dest: &Destination,
    sort: SortKey,
    interval_ms: u64,
    timed_out: &dyn Fn() -> bool,
    csv_header: &mut bool,
) {
    let mut since = 0u64;
    let period = Duration::from_millis(interval_ms);
    while !dest.closed() && !console::stop_requested() && !timed_out() {
        let t = Instant::now();
        while t.elapsed() < period && !console::stop_requested() && !timed_out() {
            std::thread::sleep(Duration::from_millis(50));
        }
        if format == Format::Table {
            continue; // summary only, printed at exit
        }
        let now = util::now();
        let snap = engine.snapshot(&SnapshotOpts {
            sort,
            max_rows: usize::MAX,
            remotes_per_row: 50,
            dns_per_row: 50,
            live_limit: 0,
            changed_since: since,
        });
        since = snap.mutation;
        // The destination retains the first error for the controller.
        if emit_aggregates(&snap, "aggregate", now, format, dest, enricher, csv_header).is_err() {
            break;
        }
    }
}

#[test]
fn pr2b_unrepresentable_times_rejected_at_parse() {
    for flag in ["--udp-idle", "--duration"] {
        assert!(
            Cli::try_parse_from(["netattrib", flag, "18446744073709551615"]).is_err(),
            "{flag}"
        );
    }
}

#[derive(Default, Clone, Copy)]
pub struct Loss {
    pub counts: Option<(u64, u64)>,
    pub stale: bool,
}
impl std::fmt::Display for Loss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.counts {
            Some((e, b)) => write!(
                f,
                "{e} events / {b} buffers{}",
                if self.stale { " (stale)" } else { "" }
            ),
            None => f.write_str("unavailable"),
        }
    }
}
fn loss_counts(st: etw::SessionStats) -> (u64, u64) {
    (st.events_lost as u64, st.realtime_buffers_lost as u64)
}
fn observe_loss(engine: &Engine, stats: Option<etw::SessionStats>) -> bool {
    let mut loss = engine.counters.loss.lock().unwrap();
    let Some(st) = stats else {
        loss.stale = loss.counts.is_some();
        return false;
    };
    let (events, buffers) = loss_counts(st);
    let (old_e, old_b) = loss.counts.unwrap_or_default();
    *loss = Loss {
        counts: Some((events, buffers)),
        stale: false,
    };
    drop(loss);
    if events > old_e || buffers > old_b {
        note(format!("warning: ETW loss increased to {events} events, {buffers} real-time buffers; degraded for 60 s"));
        true
    } else {
        false
    }
}
#[test]
fn pr3_loss_units() {
    assert_eq!(
        loss_counts(etw::SessionStats {
            events_lost: 3,
            realtime_buffers_lost: 2
        }),
        (3, 2)
    );
}

#[test]
fn pr4b_wide_path_filter() {
    use std::os::windows::ffi::OsStringExt;
    let arg = std::ffi::OsString::from_wide(&[67, 58, 92, 0xd800]);
    let opts = Cli::try_parse_from(["x".into(), "--filter-path".into(), arg.clone()]).unwrap();
    assert_eq!(std::ffi::OsStr::new(&opts.filter_path[0]), arg);
}

fn display_modes(disabled: bool, interactive: bool, vt: impl FnOnce() -> bool) -> (bool, bool) {
    let supported = (interactive || !disabled) && vt();
    (!disabled && supported, interactive && supported)
}
#[test]
fn pr5_nocolor_cursor() {
    assert_eq!(display_modes(true, true, || false), (false, false));
    assert_eq!(display_modes(true, true, || true), (false, true));
}
#[test]
fn pr5_settings_transfer() {
    use clap::Parser;
    assert!(Cli::try_parse_from([
        "x",
        "--gui",
        "--gui-settings=1:0:1:user:ru:210,50,120,75,260,80,90,40,100,60,61"
    ])
    .is_ok());
}
