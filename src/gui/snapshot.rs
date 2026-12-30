//! Background half of the GUI.
//!
//! The sampler thread turns engine state into an immutable [`Snapshot`] once a second and
//! publishes it through an `Arc<RwLock<Arc<Snapshot>>>`. The UI thread only clones the inner
//! `Arc`, so rendering never contends for the engine mutex the ETW consumer needs.
//!
//! The feed thread drains the engine's record stream. `close` records keep short-lived
//! connections in the table (a 1 Hz sample alone would never show a 50 ms connection): for
//! [`CLOSED_RETENTION`], or up to [`HISTORY_CAP`] rows while "Keep closed history" is on.
//! Every record is also forwarded to the `--log` writer.
//!
//! Both ends of a loopback connection belong to local processes. They are paired here, so an
//! application behind a system proxy shows *which* process it talks to on `127.0.0.1`.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use eframe::egui;

use crate::aggregate::{BindOwner, Engine, SnapshotOpts, SortKey};
use crate::console;
use crate::dns::DomainSource;
use crate::model::{
    fmt_endpoint, Attribution, Direction, EventKind, FlowKey, Proto, Record, Source,
};
use crate::output::Enricher;
use crate::process::Process;
use crate::util::{self, FileTime, TICKS_PER_SEC};

/// How long a closed connection stays visible while history is off.
pub const CLOSED_RETENTION: u64 = 10 * TICKS_PER_SEC;
/// Most closed connections kept, oldest dropped first.
pub const HISTORY_CAP: usize = 2_000;
/// Closes waiting between the feed and the sampler.
const QUEUE_CAP: usize = 5_000;
const SAMPLE_PERIOD: Duration = Duration::from_secs(1);

/// Display states for loopback rows, replacing the TCP state (kept in [`Conn::tcp_state`]).
pub const STATE_PROXY: &str = "PROXY/LOCAL";
pub const STATE_LOCAL_IN: &str = "LOCAL/IN";

/// Settings the window changes and the sampler applies; any change wakes the sampler so the
/// table reflects it at once.
pub struct Control {
    keep_history: AtomicBool,
    sequence: Arc<AtomicU64>,
    watermark: AtomicU64,
    wake: AtomicBool,
}

impl Control {
    pub fn new(keep_history: bool, sequence: Arc<AtomicU64>) -> Self {
        Control {
            keep_history: AtomicBool::new(keep_history),
            sequence,
            watermark: AtomicU64::new(0),
            wake: AtomicBool::new(false),
        }
    }

    pub fn set_keep_history(&self, keep: bool) {
        self.keep_history.store(keep, Ordering::Relaxed);
        self.wake.store(true, Ordering::Relaxed);
    }

    pub fn clear_history(&self) {
        self.watermark
            .store(self.sequence.load(Ordering::SeqCst), Ordering::SeqCst);
        self.wake.store(true, Ordering::Relaxed);
    }
}

/// Process instance identity: `(pid, create_time)` survives PID reuse.
pub type Ident = (u32, FileTime);

pub fn ident(p: &Process) -> Ident {
    (p.pid, p.create_time)
}

pub struct Conn {
    pub proc: Arc<Process>,
    /// Index of the owning process in [`Snapshot::procs`].
    pub node: usize,
    pub key: FlowKey,
    pub local: String,
    pub remote: String,
    pub domain: Option<(Arc<str>, DomainSource)>,
    /// What the State column shows: the TCP state, [`STATE_PROXY`] / [`STATE_LOCAL_IN`] for
    /// loopback, `CLOSED` for history.
    pub state: &'static str,
    pub tcp_state: &'static str,
    pub dir: Direction,
    pub coverage: crate::model::Coverage,
    pub tx: Option<u64>,
    pub rx: Option<u64>,
    pub last_activity: FileTime,
    pub first_seen: FileTime,
    /// `Some(t)`: closed, and the close was received at `t`.
    pub closed: Option<FileTime>,
    pub source: Source,
    pub attribution: Attribution,
    /// Loopback rows only.
    pub link: Option<LocalLink>,
}

/// The local end a loopback row talks to.
pub struct LocalLink {
    /// This row is the accepting side (the proxy / service), not the client.
    pub inbound: bool,
    /// The process owning the other end, when both ends are tracked.
    pub peer: Option<Arc<Process>>,
}

impl LocalLink {
    pub fn label(&self, lang: super::locale::Language) -> String {
        use super::locale::tr;
        match (&self.peer, self.inbound) {
            (Some(p), false) => tr!(lang, "via {} ({})", "через {} ({})", p.name, p.pid),
            (Some(p), true) => tr!(lang, "from {} ({})", "от {} ({})", p.name, p.pid),
            (None, false) => lang.text("local service", "локальная служба").into(),
            (None, true) => lang.text("local client", "локальный клиент").into(),
        }
    }
}

pub struct Node {
    pub proc: Arc<Process>,
    /// Lower-cased name and hosted services (process filter).
    pub search: String,
    pub services: Option<Arc<[String]>>,
    pub account: Account,
    pub parent: Option<usize>,
    /// Ordered by creation time, like Process Explorer's tree.
    pub children: Vec<usize>,
}

/// Who a process runs as, for the All / User / System scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Account {
    /// The account netattrib runs under (elevation does not change the user SID).
    User,
    /// SYSTEM, LOCAL/NETWORK SERVICE and the per-service, DWM and font-driver accounts.
    System,
    /// Another interactive user.
    Other,
    Unknown,
}

impl Account {
    /// `me` is the current user's SID.
    pub fn of(p: &Process, me: Option<&str>) -> Account {
        match p.user.get() {
            Some(Some(u)) if Some(u.sid.as_str()) == me => Account::User,
            Some(Some(u)) if is_system_sid(&u.sid) => Account::System,
            Some(Some(_)) => Account::Other,
            _ => Account::Unknown,
        }
    }

    pub fn label(&self, lang: super::locale::Language) -> &'static str {
        match self {
            Account::User => lang.text("current user", "текущий пользователь"),
            Account::System => lang.text("system / service", "система / служба"),
            Account::Unknown => lang.text("unknown account", "учётная запись неизвестна"),
            Account::Other => lang.text("other user", "другой пользователь"),
        }
    }
}

/// SYSTEM, LOCAL SERVICE, NETWORK SERVICE, and the NT SERVICE, IIS APPPOOL, NT VIRTUAL MACHINE,
/// Window Manager (DWM-n) and Font Driver Host (UMFD-n) account families.
fn is_system_sid(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        || [
            "S-1-5-80-",
            "S-1-5-82-",
            "S-1-5-83-",
            "S-1-5-90-",
            "S-1-5-96-",
        ]
        .iter()
        .any(|prefix| sid.starts_with(prefix))
}

/// The SID netattrib itself runs as.
fn current_user_sid() -> Option<String> {
    let h = crate::process::query::open_limited(std::process::id())?;
    crate::process::query::token_user(&h, &mut HashMap::new()).map(|u| u.sid)
}

#[derive(Default)]
pub struct Stats {
    pub events_per_sec: u64,
    pub etw_lost: crate::Loss,
    pub dropped: u64,
    pub log_dropped: u64,
    pub procs_alive: usize,
    pub uptime: u64,
}

/// One immutable sample of everything the window shows.
#[derive(Default)]
pub struct Snapshot {
    pub seq: u64,
    pub taken: FileTime,
    pub conns: Vec<Conn>,
    pub binds: Vec<BindOwner>,
    /// Live processes, socket owners, and retained ancestors needed to explain them.
    pub procs: Vec<Node>,
    pub roots: Vec<usize>,
    /// Pre-order walk of the forest (parents before children).
    pub preorder: Vec<usize>,
    pub index: HashMap<Ident, usize>,
    pub stats: Stats,
}

pub type Shared = Arc<RwLock<Arc<Snapshot>>>;
type ClosedQueue = Arc<Mutex<VecDeque<Record>>>;

/// Consumer of the engine's record channel while the GUI owns the output.
pub struct Feed {
    closed: ClosedQueue,
    log_dropped: Arc<AtomicU64>,
    join: JoinHandle<()>,
}

impl Feed {
    /// The thread exits once the engine (the channel's sender) is dropped, after forwarding
    /// the final `shutdown` close records to `log`.
    pub fn spawn(rx: Receiver<Record>, log: Option<SyncSender<Record>>) -> Result<Feed, String> {
        let log_dropped = Arc::new(AtomicU64::new(0));
        let losses = log_dropped.clone();
        let closed = ClosedQueue::default();
        let queue = closed.clone();
        let join = std::thread::Builder::new()
            .name("gui-feed".into())
            .spawn(move || {
                while let Ok(r) = rx.recv() {
                    // Listener closes carry no remote endpoint and have no row to keep.
                    if r.kind == EventKind::Close && !r.key.remote.ip().is_unspecified() {
                        let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                        if q.len() >= QUEUE_CAP {
                            q.pop_front();
                        }
                        q.push_back(r.clone());
                    }
                    if let Some(tx) = &log {
                        if tx.try_send(r).is_err() {
                            losses.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
            .map_err(|e| format!("cannot start GUI feed: {e}"))?;
        Ok(Feed {
            closed,
            join,
            log_dropped,
        })
    }

    pub fn join(self) -> Result<(), String> {
        let result = self
            .join
            .join()
            .map_err(|_| "GUI output feed panicked".into());
        let n = self.log_dropped.load(Ordering::Relaxed);
        if n != 0 {
            crate::combine(result, Err(format!("GUI log dropped {n} records")))
        } else {
            result
        }
    }
}

pub fn spawn_sampler(
    engine: Arc<Engine>,
    enr: Arc<Enricher>,
    feed: &Feed,
    shared: Shared,
    control: Arc<Control>,
    repaint: Arc<OnceLock<egui::Context>>,
) -> Result<JoinHandle<()>, String> {
    let losses = feed.log_dropped.clone();
    let queue = feed.closed.clone();
    std::thread::Builder::new()
        .name("gui-sampler".into())
        .spawn(move || {
            let me = current_user_sid();
            // (arrival time, record), oldest first.
            let mut closed: VecDeque<(FileTime, Record)> = VecDeque::new();
            let mut seq = 0u64;
            let mut last = (
                engine.counters.etw_events.load(Ordering::Relaxed),
                Instant::now(),
            );
            while !console::stop_requested() {
                let started = Instant::now();
                let now = util::now();
                retain_closed(
                    &mut closed,
                    &mut queue.lock().unwrap_or_else(|e| e.into_inner()),
                    &control,
                    now,
                );
                let events = engine.counters.etw_events.load(Ordering::Relaxed);
                let dt = last.1.elapsed().as_secs_f64();
                let rate = if dt > 0.0 {
                    (events.saturating_sub(last.0) as f64 / dt) as u64
                } else {
                    0
                };
                last = (events, Instant::now());
                seq += 1;
                let mut snap = build(&engine, &enr, me.as_deref(), &closed, now, seq, rate);
                snap.stats.log_dropped = losses.load(Ordering::Relaxed);
                *shared.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(snap);
                if let Some(ctx) = repaint.get() {
                    ctx.request_repaint();
                }
                while started.elapsed() < SAMPLE_PERIOD
                    && !console::stop_requested()
                    && !control.wake.swap(false, Ordering::Relaxed)
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            // Stopped from outside the window (Ctrl+C in its console, broken --log sink):
            // wake the UI so it notices and closes instead of waiting for input.
            if let Some(ctx) = repaint.get() {
                ctx.request_repaint();
            }
        })
        .map_err(|e| format!("cannot start GUI sampler: {e}"))
}

/// Moves newly closed connections from the feed's queue into `closed` (oldest first) and
/// applies "Clear", the 10 s window (history off) and the history cap.
fn retain_closed(
    closed: &mut VecDeque<(FileTime, Record)>,
    queue: &mut VecDeque<Record>,
    control: &Control,
    now: FileTime,
) {
    let watermark = control.watermark.load(Ordering::SeqCst);
    closed.retain(|(_, r)| r.sequence > watermark);
    queue.retain(|r| r.sequence > watermark);
    // Retention runs from arrival: a `gone`/`idle` close is stamped with the time the flow
    // went quiet, which can be long before it reaches us.
    closed.extend(queue.drain(..).map(|r| (now, r)));
    let keep = control.keep_history.load(Ordering::Relaxed);
    while closed.len() > HISTORY_CAP
        || closed
            .front()
            .is_some_and(|(t, _)| !keep && now.saturating_sub(*t) >= CLOSED_RETENTION)
    {
        closed.pop_front();
    }
}

fn build(
    engine: &Engine,
    enr: &Enricher,
    me: Option<&str>,
    closed: &VecDeque<(FileTime, Record)>,
    now: FileTime,
    seq: u64,
    events_per_sec: u64,
) -> Snapshot {
    let live = engine.snapshot(&SnapshotOpts {
        sort: SortKey::Activity,
        max_rows: 0,
        remotes_per_row: 0,
        dns_per_row: 0,
        live_limit: usize::MAX,
        // No per-executable rows needed.
        changed_since: FileTime::MAX,
    });
    let mut tree = TreeBuilder::new(me);
    let (generations, mut binds) = engine.process_context();
    for p in generations.iter().filter(|p| p.is_alive()) {
        tree.add(p.clone(), enr);
    }
    binds.sort_unstable_by_key(|b| (b.local.port(), b.proto == Proto::Udp, b.local, b.pid));
    for b in &binds {
        if let Some(p) = &b.proc {
            tree.add(p.clone(), enr);
        }
    }
    let mut conns = Vec::with_capacity(live.live.len() + closed.len());
    for c in live.live {
        let mut row = tree.conn(enr, c.proc, c.key);
        row.coverage = c.coverage;
        row.domain = enr.dns.domain(c.key.remote.ip(), &c.passive);
        row.tcp_state = c.state.label();
        row.dir = c.dir;
        (row.tx, row.rx, row.last_activity) = (c.tx, c.rx, c.last_activity);
        row.first_seen = c.first_seen;
        (row.source, row.attribution) = (c.source, c.attribution);
        conns.push(row);
    }
    for (t, r) in closed {
        let mut row = tree.conn(enr, r.proc.clone(), r.key);
        row.coverage = r.coverage;
        row.domain = enr.dns.domain(r.key.remote.ip(), &r.passive);
        row.tcp_state = r.state.label();
        row.dir = r.direction;
        (row.tx, row.rx, row.last_activity) = (r.bytes_sent, r.bytes_recv, r.ts);
        row.first_seen = r.ts.saturating_sub(r.duration);
        row.closed = Some(*t);
        (row.source, row.attribution) = (r.source, r.attribution);
        conns.push(row);
    }
    finish_rows(&mut conns);
    tree.add_retained_parents(&generations, enr);
    let (procs, roots, preorder, index) = tree.finish();
    let c = &engine.counters;
    Snapshot {
        seq,
        taken: now,
        conns,
        binds,
        procs,
        roots,
        preorder,
        index,
        stats: Stats {
            events_per_sec,
            etw_lost: *c.loss.lock().unwrap(),
            log_dropped: 0,
            dropped: c.dropped.load(Ordering::Relaxed),
            procs_alive: live.procs_alive,
            uptime: now.saturating_sub(engine.started),
        },
    }
}

/// Pairs the two ends of each loopback connection (the client's `local -> remote` is the
/// server's `remote -> local`). Only unique reciprocal lifetimes are evidence.
pub(super) fn finish_rows(conns: &mut [Conn]) {
    let mut ends: HashMap<(Proto, SocketAddr, SocketAddr), Vec<usize>> = HashMap::new();
    for (i, c) in conns.iter().enumerate() {
        if c.key.remote.ip().is_loopback() {
            ends.entry((c.key.proto, c.key.local, c.key.remote))
                .or_default()
                .push(i);
        }
    }
    let end = |c: &Conn| {
        if c.closed.is_some() {
            c.last_activity
        } else {
            FileTime::MAX
        }
    };
    let candidates: Vec<_> = conns
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut peers = ends
                .get(&(c.key.proto, c.key.remote, c.key.local))?
                .iter()
                .copied()
                .filter(|&j| {
                    j != i && c.first_seen <= end(&conns[j]) && conns[j].first_seen <= end(c)
                });
            let only = peers.next()?;
            peers.next().is_none().then_some(only)
        })
        .collect();
    let links: Vec<(usize, LocalLink)> = conns
        .iter()
        .enumerate()
        .filter(|(_, c)| c.key.remote.ip().is_loopback())
        .map(|(i, c)| {
            let peer = candidates[i].filter(|&j| candidates[j] == Some(i));
            let inbound = match (c.dir, peer.map(|j| conns[j].dir)) {
                (Direction::Inbound, _) | (Direction::Unknown, Some(Direction::Outbound)) => true,
                (Direction::Outbound, _) | (Direction::Unknown, Some(Direction::Inbound)) => false,
                // Clients connect from an ephemeral (high) port to a fixed service port.
                _ => c.key.local.port() < c.key.remote.port(),
            };
            let peer = peer.map(|j| conns[j].proc.clone());
            (i, LocalLink { inbound, peer })
        })
        .collect();
    for (i, link) in links {
        conns[i].link = Some(link);
    }
    for c in conns.iter_mut() {
        c.state = match &c.link {
            _ if c.closed.is_some() => c.tcp_state,
            Some(l) if l.inbound => STATE_LOCAL_IN,
            Some(_) => STATE_PROXY,
            None => c.tcp_state,
        };
    }
}

#[derive(Default)]
pub(super) struct TreeBuilder {
    nodes: Vec<Node>,
    index: HashMap<Ident, usize>,
    me: Option<String>,
}

impl TreeBuilder {
    pub(super) fn new(me: Option<&str>) -> Self {
        TreeBuilder {
            me: me.map(str::to_string),
            ..Default::default()
        }
    }

    pub(super) fn add(&mut self, p: Arc<Process>, enr: &Enricher) -> usize {
        if let Some(&i) = self.index.get(&ident(&p)) {
            return i;
        }
        let i = self.nodes.len();
        self.index.insert(ident(&p), i);
        let services = enr.services.for_instance(&p);
        let mut search = p.name.to_lowercase();
        for name in services.as_deref().unwrap_or_default() {
            search.push(' ');
            search.push_str(&name.to_lowercase());
        }
        self.nodes.push(Node {
            account: Account::of(&p, self.me.as_deref()),
            proc: p,
            search,
            services,
            parent: None,
            children: Vec::new(),
        });
        i
    }

    /// A row owned by `proc` with the per-sample fields (state, bytes, ...) left zeroed.
    pub(super) fn conn(&mut self, enr: &Enricher, proc: Arc<Process>, key: FlowKey) -> Conn {
        let node = self.add(proc.clone(), enr);
        Conn {
            attribution: proc.attribution,
            proc,
            node,
            key,
            local: fmt_endpoint(&key.local),
            remote: fmt_endpoint(&key.remote),
            domain: None,
            state: "",
            tcp_state: "",
            dir: Direction::Unknown,
            coverage: Default::default(),
            tx: None,
            rx: None,
            last_activity: 0,
            first_seen: 0,
            closed: None,
            source: Source::Snapshot,
            link: None,
        }
    }

    fn add_retained_parents(&mut self, generations: &[Arc<Process>], enr: &Enricher) {
        let mut by_pid: HashMap<u32, Vec<&Arc<Process>>> = HashMap::new();
        for p in generations {
            by_pid.entry(p.pid).or_default().push(p);
        }
        let mut i = 0;
        // Adding a parent also makes its own parent eligible. add() deduplicates instances.
        while i < self.nodes.len() {
            let child = &self.nodes[i].proc;
            if let Some(parent) = by_pid.get(&child.ppid).and_then(|candidates| {
                candidates
                    .iter()
                    .copied()
                    .filter(|p| p.could_parent(child.pid, child.create_time))
                    .max_by_key(|p| p.create_time)
            }) {
                self.add(parent.clone(), enr);
            }
            i += 1;
        }
    }

    pub(super) fn finish(mut self) -> (Vec<Node>, Vec<usize>, Vec<usize>, HashMap<Ident, usize>) {
        let n = self.nodes.len();
        let mut by_pid: HashMap<u32, Vec<usize>> = HashMap::new();
        for (i, node) in self.nodes.iter().enumerate() {
            by_pid.entry(node.proc.pid).or_default().push(i);
        }
        // The parent is the youngest instance of PPID created no later than the child; an
        // older-than-child requirement rejects a PPID that was recycled by a newer process.
        // PID 0 (Idle) is nobody's parent.
        for i in 0..n {
            let p = &self.nodes[i].proc;
            if p.ppid == 0 || p.ppid == p.pid {
                continue;
            }
            self.nodes[i].parent = by_pid.get(&p.ppid).and_then(|cands| {
                cands
                    .iter()
                    .copied()
                    .filter(|&j| self.nodes[j].proc.could_parent(p.pid, p.create_time))
                    .max_by_key(|&j| self.nodes[j].proc.create_time)
            });
        }
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by_key(|&i| (self.nodes[i].proc.create_time, self.nodes[i].proc.pid));
        for &i in &order {
            if let Some(p) = self.nodes[i].parent {
                self.nodes[p].children.push(i);
            }
        }
        let mut roots: Vec<usize> = order
            .iter()
            .copied()
            .filter(|&i| self.nodes[i].parent.is_none())
            .collect();
        let mut seen = vec![false; n];
        let mut preorder = Vec::with_capacity(n);
        walk(&self.nodes, &roots, &mut seen, &mut preorder);
        // Identical creation times could in theory form a parent cycle that no root reaches:
        // cut it at its oldest member and make that a root.
        for &i in &order {
            if !seen[i] {
                if let Some(p) = self.nodes[i].parent.take() {
                    self.nodes[p].children.retain(|&c| c != i);
                }
                roots.push(i);
                walk(&self.nodes, &[i], &mut seen, &mut preorder);
            }
        }
        (self.nodes, roots, preorder, self.index)
    }
}

fn walk(nodes: &[Node], from: &[usize], seen: &mut [bool], out: &mut Vec<usize>) {
    let mut stack: Vec<usize> = from.iter().rev().copied().collect();
    while let Some(i) = stack.pop() {
        if std::mem::replace(&mut seen[i], true) {
            continue;
        }
        out.push(i);
        stack.extend(nodes[i].children.iter().rev());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Dns;
    use crate::filter::Filter;
    use crate::model::Attribution;
    use crate::process::services::ServiceMap;
    use crate::process::{ProcessTable, Seed};

    fn proc(t: &mut ProcessTable, pid: u32, ppid: u32, ct: FileTime, name: &str) -> Arc<Process> {
        t.insert(Seed {
            pid,
            ppid,
            create_time: ct,
            session_id: 1,
            name: name.into(),
            path: Default::default(),
            attribution: Attribution::Exact,
            exit_time: None,
        })
    }

    #[test]
    fn tree_respects_pid_reuse_and_creation_order() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        drop(rx);
        let mut t = ProcessTable::new(Filter::default(), tx);
        let enr = Enricher {
            dns: Dns::new(false, 0),
            services: Arc::new(ServiceMap::default()),
        };
        let mut b = TreeBuilder::default();
        // explorer(10) -> pwsh(20) -> curl(30); "orphan" claims PPID 20 but predates pwsh,
        // so PID 20 was recycled after its real parent died.
        let names = [
            (10, 4, 100, "explorer.exe"),
            (20, 10, 200, "pwsh.exe"),
            (30, 20, 300, "curl.exe"),
            (40, 20, 150, "orphan.exe"),
            (4, 0, 1, "System"),
        ];
        for (pid, ppid, ct, name) in names {
            let p = proc(&mut t, pid, ppid, ct, name);
            b.add(p, &enr);
        }
        let (nodes, roots, preorder, index) = b.finish();
        let name = |i: usize| nodes[i].proc.name.as_str();
        let roots: Vec<&str> = roots.iter().map(|&i| name(i)).collect();
        assert_eq!(roots, ["System", "orphan.exe"]);
        let order: Vec<&str> = preorder.iter().map(|&i| name(i)).collect();
        assert_eq!(
            order,
            [
                "System",
                "explorer.exe",
                "pwsh.exe",
                "curl.exe",
                "orphan.exe"
            ]
        );
        let curl = index[&(30, 300)];
        assert_eq!(nodes[curl].parent, Some(index[&(20, 200)]));
    }

    #[test]
    fn retained_parent_must_have_lived_when_child_started() {
        let (tx, _) = std::sync::mpsc::sync_channel(1);
        let mut t = ProcessTable::new(Filter::default(), tx);
        let enr = Enricher {
            dns: Dns::new(false, 0),
            services: Arc::new(ServiceMap::default()),
        };
        let parent = proc(&mut t, 10, 0, 100, "parent.exe");
        parent.mark_exited(300);
        let child = proc(&mut t, 20, 10, 200, "child.exe");
        let gap = proc(&mut t, 30, 10, 400, "unknown-parent.exe");
        let replacement = proc(&mut t, 10, 0, 500, "replacement.exe");
        let mut b = TreeBuilder::default();
        for p in [child, gap, replacement] {
            b.add(p, &enr);
        }
        b.add_retained_parents(&t.generations(), &enr);
        let (nodes, _, _, index) = b.finish();
        assert_eq!(nodes[index[&(20, 200)]].parent, Some(index[&(10, 100)]));
        assert!(nodes[index[&(30, 400)]].parent.is_none());
    }

    #[test]
    fn closed_history_window_cap_and_clear() {
        use crate::model::{ConnState, Source};
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        drop(rx);
        let mut t = ProcessTable::new(Filter::default(), tx);
        let p = proc(&mut t, 7, 1, 1, "curl.exe");
        let sequence = Arc::new(AtomicU64::new(0));
        let close = |port: u16| Record {
            enqueued: std::time::Instant::now(),
            passive: None,
            ts: 0,
            kind: EventKind::Close,
            proc: p.clone(),
            key: FlowKey {
                proto: Proto::Tcp,
                local: SocketAddr::from(([10, 0, 0, 2], port)),
                remote: "1.1.1.1:443".parse().unwrap(),
            },
            state: ConnState::Closed,
            direction: Direction::Outbound,
            sequence: sequence.fetch_add(1, Ordering::SeqCst) + 1,
            coverage: Default::default(),
            bytes_sent: None,
            bytes_recv: None,
            retransmits: 0,
            duration: 0,
            source: Source::Etw,
            attribution: crate::model::Attribution::Exact,
            reason: None,
            dns: None,
        };
        let (input, rx) = std::sync::mpsc::sync_channel(2);
        let (log, _blocked) = std::sync::mpsc::sync_channel(1);
        input.send(close(1)).unwrap();
        input.send(close(2)).unwrap();
        drop(input);
        let feed = Feed::spawn(rx, Some(log)).unwrap();
        let history = feed.closed.clone();
        assert!(feed.join().unwrap_err().contains("dropped 1"));
        assert_eq!(history.lock().unwrap().len(), 2);
        let s = TICKS_PER_SEC;
        let mut closed = VecDeque::new();
        let mut queue: VecDeque<Record> = (1..=3).map(close).collect();

        // History off: rows expire 10 s after they arrived, however old their timestamps.
        let control = Control::new(false, sequence.clone());
        retain_closed(&mut closed, &mut queue, &control, 100 * s);
        assert_eq!((closed.len(), queue.len()), (3, 0));
        retain_closed(&mut closed, &mut queue, &control, 109 * s);
        assert_eq!(closed.len(), 3);
        retain_closed(&mut closed, &mut queue, &control, 110 * s);
        assert!(closed.is_empty());

        // History on: kept indefinitely, capped to the newest HISTORY_CAP.
        control.set_keep_history(true);
        queue.extend((0..HISTORY_CAP as u16 + 5).map(|i| close(1000 + i)));
        retain_closed(&mut closed, &mut queue, &control, 200 * s);
        retain_closed(&mut closed, &mut queue, &control, 10_000 * s);
        assert_eq!(closed.len(), HISTORY_CAP);
        assert_eq!(closed.front().unwrap().1.key.local.port(), 1005);

        // Clear drops the history and anything still queued.
        let backlog = close(11);
        queue.push_back(close(9));
        control.clear_history();
        retain_closed(&mut closed, &mut queue, &control, 10_001 * s);
        assert!(closed.is_empty() && queue.is_empty());
        queue.push_back(backlog);
        queue.push_back(close(10));
        retain_closed(&mut closed, &mut queue, &control, 10_002 * s);
        assert_eq!(closed.len(), 1, "clearing is one-shot");
    }

    #[test]
    fn loopback_ends_are_paired_with_their_processes() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        drop(rx);
        let mut t = ProcessTable::new(Filter::default(), tx);
        let enr = Enricher {
            dns: Dns::new(false, 0),
            services: Arc::new(ServiceMap::default()),
        };
        let word = proc(&mut t, 40, 1, 400, "WINWORD.EXE");
        let xray = proc(&mut t, 50, 1, 500, "xray.exe");
        let key = |l: &str, r: &str| FlowKey {
            proto: Proto::Tcp,
            local: l.parse().unwrap(),
            remote: r.parse().unwrap(),
        };
        let mut b = TreeBuilder::default();
        let mut conns = vec![
            // Word through the system proxy, and the proxy's accepted end of the same socket.
            b.conn(
                &enr,
                word.clone(),
                key("127.0.0.1:50123", "127.0.0.1:10808"),
            ),
            b.conn(
                &enr,
                xray.clone(),
                key("127.0.0.1:10808", "127.0.0.1:50123"),
            ),
            // A loopback client whose server end is not tracked; direction unknown.
            b.conn(&enr, word.clone(), key("127.0.0.1:50999", "127.0.0.1:8080")),
            b.conn(
                &enr,
                xray.clone(),
                key("10.0.0.2:2892", "203.0.113.10:2052"),
            ),
        ];
        conns[0].dir = Direction::Outbound;
        conns[1].dir = Direction::Inbound;
        finish_rows(&mut conns);
        let client = conns[0].link.as_ref().unwrap();
        assert!(!client.inbound);
        assert_eq!(client.peer.as_ref().unwrap().name, "xray.exe");
        assert_eq!(
            client.label(super::super::locale::Language::English),
            "via xray.exe (50)"
        );
        let server = conns[1].link.as_ref().unwrap();
        assert!(server.inbound);
        assert_eq!(
            server.label(super::super::locale::Language::English),
            "from WINWORD.EXE (40)"
        );
        let lone = conns[2].link.as_ref().unwrap();
        assert!(!lone.inbound && lone.peer.is_none());
        assert!(conns[3].link.is_none());
        conns[0].closed = Some(500);
        conns[0].last_activity = 5;
        conns[1].first_seen = 505;
        finish_rows(&mut conns);
        assert!(conns[0].link.as_ref().unwrap().peer.is_none());
    }
}
