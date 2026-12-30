//! Output pipeline: a dedicated writer thread drains the record channel in batches and
//! renders each record through every configured sink (console table, JSON Lines, CSV).
//! Domain names, owners, hashes and service names are resolved here, at format time, so
//! enrichment that completed after the event was captured still makes it into the output.

mod paths;
pub use paths::Reservations;
pub mod table;
pub mod top;

use std::collections::VecDeque;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::aggregate::TopRow;
use crate::dns::{Dns, DomainSource};
use crate::model::{EventKind, Record};
use crate::process::services::ServiceMap;
use crate::process::Process;
use crate::util::{iso8601, FileTime, TICKS_PER_MS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Table,
    JsonLines,
    Csv,
    RawCsv,
}

pub struct Enricher {
    pub dns: Arc<Dns>,
    pub services: Arc<ServiceMap>,
}

impl Enricher {
    pub fn domain(&self, r: &Record) -> Option<(Arc<str>, Option<DomainSource>)> {
        if let Some(d) = &r.dns {
            return Some((Arc::from(d.query.as_str()), None));
        }
        let ip = r.key.remote.ip();
        if ip.is_unspecified() {
            return None;
        }
        self.dns.domain(ip, &r.passive).map(|(n, s)| (n, Some(s)))
    }

    pub fn domain_for_ip(
        &self,
        ip: IpAddr,
        passive: &Option<crate::dns::Evidence>,
    ) -> Option<Arc<str>> {
        self.dns.domain(ip, passive).map(|(n, _)| n)
    }

    pub fn services(&self, p: &Process) -> Option<Arc<str>> {
        if p.name.eq_ignore_ascii_case("svchost.exe") {
            self.services.joined_for_instance(p)
        } else {
            None
        }
    }
}

pub fn user_display(p: &Process) -> Option<&str> {
    p.user_info()
        .map(|u| u.account.as_deref().unwrap_or(u.sid.as_str()))
}

pub fn dns_status(code: u32) -> String {
    match code {
        0 => "NOERROR".into(),
        9003 => "NXDOMAIN".into(),
        9501 => "NODATA".into(),
        9002 => "SERVFAIL".into(),
        1460 => "TIMEOUT".into(),
        1214 => "BADNAME".into(),
        n => format!("ERR{}", n),
    }
}

/// Display label for the PROTO column.
pub fn proto_label(r: &Record) -> &'static str {
    if r.kind == EventKind::Dns {
        "DNS"
    } else {
        r.key.proto_label()
    }
}

/// Display label for the STATE column.
pub fn state_label(r: &Record) -> String {
    match &r.dns {
        Some(d) => dns_status(d.status),
        None => r.state.label().to_string(),
    }
}

// ---------------------------------------------------------------------------------------
// JSON / CSV encoding
// ---------------------------------------------------------------------------------------

pub fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub struct Obj<'a> {
    out: &'a mut String,
    first: bool,
}

impl<'a> Obj<'a> {
    pub fn new(out: &'a mut String) -> Self {
        out.push('{');
        Obj { out, first: true }
    }
    fn key(&mut self, k: &str) {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        json_str(self.out, k);
        self.out.push(':');
    }
    pub fn str(&mut self, k: &str, v: &str) -> &mut Self {
        self.key(k);
        json_str(self.out, v);
        self
    }
    pub fn opt(&mut self, k: &str, v: Option<&str>) -> &mut Self {
        self.key(k);
        match v {
            Some(s) => json_str(self.out, s),
            None => self.out.push_str("null"),
        }
        self
    }
    pub fn number(&mut self, k: &str, n: Option<u64>) -> &mut Self {
        match n {
            Some(n) => self.num(k, n),
            None => self.opt(k, None),
        }
    }
    pub fn num(&mut self, k: &str, v: u64) -> &mut Self {
        self.key(k);
        self.out.push_str(&v.to_string());
        self
    }
    fn raw(&mut self, k: &str, v: &str) -> &mut Self {
        self.key(k);
        self.out.push_str(v);
        self
    }
    pub fn end(&mut self) {
        self.out.push('}');
    }
}

pub fn json_record(out: &mut String, r: &Record, e: &Enricher) {
    let p = &r.proc;
    let domain = e.domain(r);
    let services = e.services(p);
    let transport = r.kind != EventKind::Dns;
    let ip_version = if r.key.local.is_ipv4() { 4 } else { 6 };
    let remote_ip =
        (transport && !r.key.remote.ip().is_unspecified()).then(|| r.key.remote.ip().to_string());
    let mut o = Obj::new(out);
    o.str("ts", &iso8601(r.ts))
        .str("event", r.kind.label())
        .num("pid", p.pid as u64)
        .num("ppid", p.ppid as u64)
        .num("session_id", p.session_id as u64)
        .str("process", &p.name)
        .opt("path", (!p.path.is_empty()).then_some(p.path.as_str()))
        .opt("user", user_display(p))
        .opt("sid", p.user_info().map(|u| u.sid.as_str()))
        .opt("sha256", p.sha256())
        .opt("services", services.as_deref())
        .str(
            "proto",
            if r.kind == EventKind::Dns {
                "DNS"
            } else if r.key.proto == crate::model::Proto::Tcp {
                "TCP"
            } else {
                "UDP"
            },
        )
        .number("ip_version", transport.then_some(ip_version))
        .opt(
            "local_ip",
            transport.then(|| r.key.local.ip().to_string()).as_deref(),
        )
        .number("local_port", transport.then_some(r.key.local.port() as u64))
        .opt("remote_ip", remote_ip.as_deref())
        .number(
            "remote_port",
            transport.then_some(r.key.remote.port() as u64),
        )
        .opt("domain", domain.as_ref().map(|d| &*d.0))
        .opt(
            "domain_source",
            domain.as_ref().and_then(|d| d.1).map(|s| s.label()),
        )
        .str("state", &state_label(r))
        .opt("direction", transport.then_some(r.direction.label()))
        .str("bytes_coverage", r.coverage.label())
        .number("bytes_sent", r.bytes_sent)
        .number("bytes_recv", r.bytes_recv)
        .num("retransmits", r.retransmits as u64)
        .num("duration_ms", r.duration / TICKS_PER_MS)
        .str("source", r.source.label())
        .str("attribution", r.attribution.label())
        .opt("reason", r.reason.map(|x| x.label()));
    if let Some(d) = &r.dns {
        let answers: Vec<String> = d
            .addrs
            .iter()
            .map(|a| {
                let mut s = String::new();
                json_str(&mut s, &a.to_string());
                s
            })
            .collect();
        o.num("dns_status", d.status as u64)
            .raw("answers", &format!("[{}]", answers.join(",")));
    }
    o.end();
}

pub const CSV_HEADER: &str = "ts,event,pid,ppid,process,path,user,sid,sha256,services,proto,local_ip,local_port,\
remote_ip,remote_port,domain,domain_source,state,direction,bytes_coverage,bytes_sent,bytes_recv,retransmits,duration_ms,source,\
attribution,reason,dns_status,answers";

pub fn plain(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}
fn dangerous(s: &str) -> bool {
    for c in s.chars() {
        if matches!(
            c,
            '\t' | '\r' | '\n' | '=' | '+' | '-' | '@' | '＝' | '＋' | '－' | '＠'
        ) {
            return true;
        }
        if !c.is_control() && !c.is_whitespace() {
            return false;
        }
    }
    false
}
pub fn clipboard(s: &str) -> String {
    let mut out = String::new();
    if dangerous(s) {
        out.push('\'');
    }
    out.push_str(
        &s.replace('\t', "\\t")
            .replace('\r', "\\r")
            .replace('\n', "\\n"),
    );
    out
}
pub fn csv_num(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_default()
}
pub fn csv_field(out: &mut String, s: &str) {
    if dangerous(s) {
        raw_field(out, &format!("'{s}"));
    } else {
        raw_field(out, s);
    }
}
fn raw_field(out: &mut String, s: &str) {
    if s.contains([',', '"', '\n', '\r']) {
        out.push('"');
        out.push_str(&s.replace('"', "\"\""));
        out.push('"');
    } else {
        out.push_str(s);
    }
}

pub fn csv_record(out: &mut String, r: &Record, e: &Enricher, raw: bool) {
    let p = &r.proc;
    let domain = e.domain(r);
    let remote_ip = if r.key.remote.ip().is_unspecified() {
        String::new()
    } else {
        r.key.remote.ip().to_string()
    };
    let mut fields: [String; 29] = [
        iso8601(r.ts),
        r.kind.label().into(),
        p.pid.to_string(),
        p.ppid.to_string(),
        p.name.clone(),
        p.path.clone(),
        user_display(p).unwrap_or("").into(),
        p.user_info().map(|u| u.sid.clone()).unwrap_or_default(),
        p.sha256().unwrap_or("").into(),
        e.services(p).map(|s| s.to_string()).unwrap_or_default(),
        proto_label(r).into(),
        r.key.local.ip().to_string(),
        r.key.local.port().to_string(),
        remote_ip,
        r.key.remote.port().to_string(),
        domain.as_ref().map(|d| d.0.to_string()).unwrap_or_default(),
        domain
            .as_ref()
            .and_then(|d| d.1)
            .map(|s| s.label().to_string())
            .unwrap_or_default(),
        state_label(r),
        r.direction.label().into(),
        r.coverage.label().into(),
        csv_num(r.bytes_sent),
        csv_num(r.bytes_recv),
        r.retransmits.to_string(),
        (r.duration / TICKS_PER_MS).to_string(),
        r.source.label().into(),
        r.attribution.label().into(),
        r.reason.map(|x| x.label()).unwrap_or("").into(),
        r.dns
            .as_ref()
            .map(|d| d.status.to_string())
            .unwrap_or_default(),
        r.dns
            .as_ref()
            .map(|d| {
                d.addrs
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(";")
            })
            .unwrap_or_default(),
    ];
    if r.kind == EventKind::Dns {
        fields[11..=14].fill(String::new());
        fields[18].clear();
    }
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if raw || matches!(i, 2 | 3 | 12 | 14 | 20..=23) {
            raw_field(out, f);
        } else {
            csv_field(out, f);
        }
    }
}

// ---------------------------------------------------------------------------------------
// Aggregates (Mode B export / --summary)
// ---------------------------------------------------------------------------------------

pub fn json_aggregate(out: &mut String, kind: &str, ts: FileTime, row: &TopRow, e: &Enricher) {
    let p = &row.sample;
    let remotes: Vec<String> = row
        .top_remotes
        .iter()
        .map(|r| {
            let mut s = String::new();
            let domain = e.dns.domain(r.ip, &r.stat.passive);
            Obj::new(&mut s)
                .str("ip", &r.ip.to_string())
                .opt("domain", domain.as_ref().map(|d| &*d.0))
                .opt("domain_source", domain.map(|d| d.1.label()))
                .num("last_port", r.stat.last_port as u64)
                .num("connections", r.stat.conns as u64)
                .str("bytes_coverage", row.coverage.label())
                .number("bytes_sent", row.coverage.measured(r.stat.tx))
                .number("bytes_recv", row.coverage.measured(r.stat.rx))
                .str("last_seen", &iso8601(r.stat.last))
                .end();
            s
        })
        .collect();
    let dns: Vec<String> = row
        .dns_names
        .iter()
        .map(|(n, c)| {
            let mut s = String::new();
            Obj::new(&mut s)
                .str("name", n)
                .num("count", *c as u64)
                .end();
            s
        })
        .collect();
    let pids: Vec<String> = row.pids.iter().map(|p| p.to_string()).collect();
    Obj::new(out)
        .str("ts", &iso8601(ts))
        .str("event", kind)
        .str("process", &row.name)
        .opt("path", (!row.path.is_empty()).then_some(row.path.as_str()))
        .opt("user", user_display(p))
        .opt("sha256", p.sha256())
        .raw("pids", &format!("[{}]", pids.join(",")))
        .raw(
            "pids_truncated",
            if row.pids_truncated { "true" } else { "false" },
        )
        .raw(
            "dns_truncated",
            if row.dns_truncated { "true" } else { "false" },
        )
        .num("dns_omitted", row.dns_omitted as u64)
        .num("active", row.active as u64)
        .num("connections", row.total)
        .num("tcp", row.tcp)
        .num("udp", row.udp)
        .str("bytes_coverage", row.coverage.label())
        .number("bytes_sent", row.tx)
        .number("bytes_recv", row.rx)
        .num("unique_remotes", row.unique_remotes as u64)
        .num("remotes_untracked", row.remotes_overflow)
        .str("first_seen", &iso8601(row.first_seen))
        .str("last_seen", &iso8601(row.last_seen))
        .raw("remotes", &format!("[{}]", remotes.join(",")))
        .raw("dns_queries", &format!("[{}]", dns.join(",")))
        .end();
}

pub const CSV_AGG_HEADER: &str =
    "ts,event,process,path,user,pids,active,connections,tcp,udp,bytes_coverage,bytes_sent,bytes_recv,\
unique_remotes,top_remotes,dns_queries,first_seen,last_seen,pids_truncated,dns_truncated,dns_omitted";

pub fn csv_aggregate(
    out: &mut String,
    kind: &str,
    ts: FileTime,
    row: &TopRow,
    e: &Enricher,
    raw: bool,
) {
    let p = &row.sample;
    let remotes: Vec<String> = row
        .top_remotes
        .iter()
        .map(|r| {
            let d = e
                .dns
                .domain(r.ip, &r.stat.passive)
                .map(|(d, source)| format!("{}:{}|", source.label(), d))
                .unwrap_or_default();
            format!("{}{}({})", d, r.ip, r.stat.conns)
        })
        .collect();
    let dns: Vec<String> = row
        .dns_names
        .iter()
        .map(|(n, c)| format!("{}({})", n, c))
        .collect();
    let fields: [String; 21] = [
        iso8601(ts),
        kind.into(),
        row.name.clone(),
        row.path.clone(),
        user_display(p).unwrap_or("").into(),
        row.pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(";"),
        row.active.to_string(),
        row.total.to_string(),
        row.tcp.to_string(),
        row.udp.to_string(),
        row.coverage.label().into(),
        csv_num(row.tx),
        csv_num(row.rx),
        row.unique_remotes.to_string(),
        remotes.join(";"),
        dns.join(";"),
        iso8601(row.first_seen),
        iso8601(row.last_seen),
        row.pids_truncated.to_string(),
        row.dns_truncated.to_string(),
        row.dns_omitted.to_string(),
    ];
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if raw || matches!(i,6..=9|11..=13) {
            raw_field(out, f);
        } else {
            csv_field(out, f);
        }
    }
}

// ---------------------------------------------------------------------------------------
// Writer thread
// ---------------------------------------------------------------------------------------

/// One writer per destination. Keep the report outside the worker too, so a
/// failed join cannot erase a previous I/O error or claim buffered records.
#[derive(Default)]
pub struct Destination {
    pub direct: std::sync::Mutex<Option<crate::WriterBox>>,
    name: String,
    pub path: Option<PathBuf>,
    first_error: OnceLock<(&'static str, io::Error)>,
    accepted: AtomicU64,
    flushed: AtomicU64,
    skipped: AtomicU64,
}

impl Destination {
    pub fn new(label: &str, path: Option<&Path>) -> Arc<Self> {
        Arc::new(Self {
            name: match path {
                Some(p) => format!("{label} {}", p.display()),
                None if label != "stdout" => format!("{label} stdout"),
                None => label.into(),
            },
            path: path.map(Path::to_owned),
            ..Default::default()
        })
    }

    pub fn closed(&self) -> bool {
        self.first_error.get().is_some()
    }

    fn fail(&self, operation: &'static str, error: io::Error) {
        if self.first_error.set((operation, error)).is_ok() {
            // A healthy sibling may keep capture running indefinitely.
            if let Err(message) = self.result() {
                crate::note(format!("output disabled: {message}"));
            }
        }
    }

    pub fn open_failed(&self, error: io::Error, rows: usize) {
        self.skipped.fetch_add(rows as u64, Ordering::Relaxed);
        self.fail("open", error);
    }

    // Acceptance is dispatch to this sink, not successful delivery. The first
    // failed batch never advances the flushed watermark, even on a later flush.
    pub fn write(&self, records: u64, write: impl FnOnce() -> io::Result<()>) {
        if self.closed() {
            self.skipped.fetch_add(records, Ordering::Relaxed);
            return;
        }
        self.accepted.fetch_add(records, Ordering::Relaxed);
        if let Err(e) = write() {
            self.fail("write", e);
        }
    }

    pub fn flush(&self, flush: impl FnOnce() -> io::Result<()>) {
        if self.closed() {
            return;
        }
        match flush() {
            Ok(()) => self
                .flushed
                .store(self.accepted.load(Ordering::Relaxed), Ordering::Relaxed),
            Err(e) => self.fail("flush", e),
        }
    }

    pub fn result(&self) -> Result<(), String> {
        match self.first_error.get() {
            None => Ok(()),
            Some((_, e)) if self.path.is_none() && e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Some((operation, e)) => Err(format!("{}: {operation} failed: {e}", self.name)),
        }
    }

    // The engine total includes upstream queue drops. Direct output (group,
    // summary) has no queue, so use only its own skipped count.
    fn counts(&self, offered: u64) -> (u64, u64, u64) {
        let accepted = self.accepted.load(Ordering::Relaxed);
        let dropped = offered
            .saturating_sub(accepted)
            .max(self.skipped.load(Ordering::Relaxed));
        (accepted, dropped, self.flushed.load(Ordering::Relaxed))
    }

    pub fn report(&self, offered: u64) {
        let (accepted, dropped, flushed) = self.counts(offered);
        crate::note(format!(
            "{}: {accepted} accepted, {dropped} dropped, {flushed} flushed",
            self.name
        ));
    }
}

pub enum Sink {
    Table(table::StreamTable, Box<dyn Write + Send>),
    JsonLines(Box<dyn Write + Send>),
    Csv {
        w: Box<dyn Write + Send>,
        header: bool,
        raw: bool,
    },
}

impl Sink {
    fn write(&mut self, r: &Record, e: &Enricher, buf: &mut String) -> std::io::Result<()> {
        buf.clear();
        match self {
            Sink::Table(t, w) => {
                t.render(r, e, buf);
                w.write_all(buf.as_bytes())
            }
            Sink::JsonLines(w) => {
                json_record(buf, r, e);
                buf.push('\n');
                w.write_all(buf.as_bytes())
            }
            Sink::Csv { w, header, raw } => {
                if !*header {
                    *header = true;
                    buf.push_str(CSV_HEADER);
                    buf.push('\n');
                }
                csv_record(buf, r, e, *raw);
                buf.push('\n');
                w.write_all(buf.as_bytes())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Sink::Table(_, w) | Sink::JsonLines(w) | Sink::Csv { w, .. } => w.flush(),
        }
    }
}

/// Records wait (in arrival order) at most this long for an in-flight PTR lookup, so the
/// DOMAIN column is filled on the line that opens a connection rather than only on its close.
pub struct WriterOpts {
    pub dns_wait: Duration,
    pub group: Option<Arc<Destination>>,
}

pub struct Writer {
    join: JoinHandle<()>,
    destinations: Vec<Arc<Destination>>,
}

impl Writer {
    pub fn finish(self, offered: u64, gui: bool) -> Result<(), String> {
        if gui {
            let start = Instant::now();
            while !self.join.is_finished() {
                if start.elapsed() > Duration::from_secs(5) {
                    return Err(
                        "GUI log did not drain within 5 seconds; pending records may be lost"
                            .into(),
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        self.join(offered)
    }
    pub fn join(self, offered: u64) -> Result<(), String> {
        let failed = self.join.join().is_err();
        let mut result = Ok(());
        for dest in self.destinations {
            dest.report(offered);
            let status = match dest.result() {
                Ok(()) if failed => Err(format!("{}: writer thread panicked", dest.name)),
                other => other,
            };
            result = crate::combine(result, status);
        }
        result
    }
}

pub fn spawn_writer(
    rx: Receiver<Record>,
    mut sinks: Vec<(Arc<Destination>, Sink)>,
    enr: Arc<Enricher>,
    opts: WriterOpts,
) -> Result<Writer, String> {
    let destinations = sinks.iter().map(|(d, _)| d.clone()).collect();
    let join = std::thread::Builder::new()
        .name("writer".into())
        .spawn(move || {
            let mut buf = String::with_capacity(1024);
            // FIFO hold queue: head-of-line blocking keeps output ordered; latency is bounded
            // by `dns_wait` because every record's deadline is fixed on arrival.
            let mut held: VecDeque<(Instant, Record)> = VecDeque::new();
            let mut disconnected = false;
            let mut bytes = 0;
            while !disconnected || !held.is_empty() {
                if !disconnected {
                    let timeout = held
                        .front()
                        .map(|(d, _)| d.saturating_duration_since(Instant::now()))
                        .unwrap_or(Duration::from_millis(250))
                        .clamp(Duration::from_millis(5), Duration::from_millis(250));
                    let mut push = |r: Record| {
                        bytes += held_size(&r);
                        held.push_back((r.enqueued + opts.dns_wait, r));
                        hold_full(held.len(), bytes)
                    };
                    match rx.recv_timeout(timeout) {
                        Ok(r) => {
                            if !push(r) {
                                for r in rx.try_iter() {
                                    if push(r) {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => disconnected = true,
                    }
                }
                let mut wrote = false;
                while let Some((deadline, r)) = held.front() {
                    let waiting = !disconnected
                        && Instant::now() < *deadline
                        && r.dns.is_none()
                        && enr.dns.in_flight(&r.key.remote.ip())
                        && enr.domain(r).is_none();
                    if waiting {
                        if !hold_full(held.len(), bytes) {
                            break;
                        }
                        enr.dns.stats.forced.fetch_add(1, Ordering::Relaxed);
                    }
                    bytes -= held_size(r);
                    let (_, r) = held.pop_front().unwrap();
                    for (dest, sink) in &mut sinks {
                        dest.write(1, || sink.write(&r, &enr, &mut buf));
                    }
                    wrote = true;
                }
                // Batch: one flush per burst instead of per line.
                if wrote {
                    for (dest, sink) in &mut sinks {
                        dest.flush(|| sink.flush());
                    }
                }
                if sinks.iter().all(|(d, _)| d.closed())
                    && opts.group.as_ref().is_none_or(|d| d.closed())
                {
                    crate::console::request_stop();
                    // Still drain until the engine and GUI feed release their senders.
                }
            }
            for (dest, sink) in &mut sinks {
                dest.flush(|| sink.flush());
            }
        })
        .map_err(|e| format!("cannot start writer: {e}"))?;
    Ok(Writer { join, destinations })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escaping() {
        let mut s = String::new();
        json_str(&mut s, "C:\\Program Files\\\"x\"\n");
        assert_eq!(s, "\"C:\\\\Program Files\\\\\\\"x\\\"\\n\"");
    }

    #[test]
    fn csv_quoting() {
        let mut s = String::new();
        csv_field(&mut s, "a,b \"c\"");
        assert_eq!(s, "\"a,b \"\"c\"\"\"");
        let mut s = String::new();
        csv_field(&mut s, "plain");
        assert_eq!(s, "plain");
    }

    #[test]
    fn csv_header_matches_field_count() {
        assert_eq!(CSV_HEADER.split(',').count(), 29);
        assert_eq!(CSV_AGG_HEADER.split(',').count(), 21);
    }
}

#[cfg(test)]
mod regression;

// Charge referenced strings conservatively even when shared between records.
fn held_size(r: &Record) -> usize {
    std::mem::size_of::<Record>()
        + r.proc.path.len()
        + r.proc.name.len()
        + r.proc.key.len()
        + r.passive.as_ref().map_or(0, |p| p.0.len())
        + r.dns
            .as_ref()
            .map_or(0, |d| d.query.len() + std::mem::size_of_val(&d.addrs[..]))
}
fn hold_full(records: usize, bytes: usize) -> bool {
    records >= 1024 || bytes >= 4 * 1024 * 1024
}
#[test]
fn pr3_hold_high_water() {
    assert!(!hold_full(1, 100));
    assert!(hold_full(1024, 100));
    assert!(hold_full(1, 4 * 1024 * 1024));
}
