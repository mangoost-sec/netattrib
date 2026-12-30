//! Thread-safe state aggregator.
//!
//! Merges three asynchronous inputs into one consistent flow table:
//! ETW network/process/DNS events (consumer thread), IP Helper polls (poller thread) and
//! housekeeping ticks. All mutation happens under one short-held mutex; records are built
//! into a local outbox and enqueued in commit order under the same lock, with
//! `try_send` so a slow sink can never stall kernel event delivery (drops are counted).

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};

use crate::capture::etw::{NetEvent, NetOp};
use crate::capture::iphlp::{TcpRow, UdpRow};
use crate::dns::{Dns, Evidence};
use crate::model::*;
use crate::process::query::SnapEntry;
use crate::process::{Process, ProcessTable, Seed};
use crate::util::{FileTime, TICKS_PER_MS, TICKS_PER_SEC};

/// How long an ETW event for an unknown PID waits for its ProcessStart to arrive
/// (real-time buffers from different CPUs are not delivered in strict order).
const PENDING_WAIT: u64 = 1500 * TICKS_PER_MS;
const MAX_PENDING: usize = 50_000;
const MAX_PENDING_DNS: usize = 1024;
/// Suppress resurrection of a closed flow by late table rows / late ETW data events.
const MAX_TOMBSTONES: usize = 65_536;
const TOMBSTONE_TTL: u64 = 240 * TICKS_PER_SEC;
const TOMBSTONE_POLL_GUARD: u64 = 5 * TICKS_PER_SEC;
/// ETW mode: how long a socket first seen by a table poll waits for an ETW event before it is
/// announced as poll-sourced. Real-time buffers are delivered at least every FlushTimer
/// (1 s, the documented minimum) and are force-flushed before each poll; 3 s leaves margin
/// for a busy consumer.
pub const ETW_CONFIRM_WINDOW: u64 = 3 * TICKS_PER_SEC;
const MAX_REMOTES_PER_EXE: usize = 4096;
const MAX_DNS_NAMES_PER_EXE: usize = 1024;

#[derive(Clone, Copy)]
pub struct EngineConfig {
    pub coverage: crate::model::Coverage,
    pub include_loopback: bool,
    pub listening: bool,
    pub inspect_binds: bool,
    pub udp_idle: u64,
    pub poll_interval: u64,
    pub states: bool,
    pub dns_events: bool,
    /// An ETW session is feeding the engine: table polls are reconciliation, not discovery.
    pub etw: bool,
}

#[derive(Default)]
pub struct Counters {
    pub sequence: Arc<AtomicU64>,
    pub etw_events: AtomicU64,
    pub net_events: AtomicU64,
    /// Accepted by the shared output queue, not yet flushed by any sink.
    pub accepted: AtomicU64,
    pub dropped: AtomicU64,
    pub unattributed: AtomicU64,
    pub deferred: AtomicU64,
    pub polls: AtomicU64,
    pub loss: Mutex<crate::Loss>,
    pub snapshot_failures: AtomicU64,
    pub rejected_descriptors: AtomicU64,
    pub short_network_records: AtomicU64,
    pub dns_decode_failures: AtomicU64,
    pub stop_name_failures: AtomicU64,
    pub dns_unresolved: AtomicU64,
    pub dns_overflow: AtomicU64,
}

struct Flow {
    coverage: crate::model::Coverage,
    passive: Option<Evidence>,
    state_at: FileTime,
    proc: Arc<Process>,
    exe: Option<usize>,
    state: ConnState,
    dir: Direction,
    first_seen: FileTime,
    last_activity: FileTime,
    last_poll_at: FileTime,
    tx: u64,
    rx: u64,
    retrans: u32,
    source: Source,
    /// `Some(deadline)` while the `open` record is withheld awaiting ETW confirmation.
    announce_by: Option<FileTime>,
    /// ETW mode: first poll in which the socket was absent from the table. The close is
    /// held back so ETW can still deliver its Disconnect and final byte counts.
    missing_since: Option<FileTime>,
    poll_gen: u64,
}

impl Flow {
    fn last_observed(&self) -> FileTime {
        self.last_activity.max(self.last_poll_at)
    }
}

#[derive(Default, Clone)]
pub struct RemoteStat {
    pub passive: Option<Evidence>,
    pub conns: u32,
    pub tx: u64,
    pub rx: u64,
    pub last: FileTime,
    pub last_port: u16,
}

impl RemoteStat {
    fn observe(&mut self, ts: FileTime, port: u16, passive: &Option<Evidence>) {
        if ts >= self.last {
            self.last = ts;
            self.last_port = port;
            self.passive = passive.clone();
        }
    }
}

pub struct ExeStats {
    mutation: u64,
    pub name: String,
    pub path: String,
    pub sample: Arc<Process>,
    pub pids: BTreeSet<u32>,
    pids_truncated: bool,
    dns_truncated: bool,
    pub active: u32,
    pub total: u64,
    pub tcp: u64,
    pub udp: u64,
    pub tx: u64,
    pub rx: u64,
    pub remotes: HashMap<IpAddr, RemoteStat>,
    pub remotes_overflow: u64,
    pub dns_names: HashMap<String, u32>,
    pub first_seen: FileTime,
    pub last_seen: FileTime,
}

#[derive(Default, Clone, Copy)]
pub struct PollStatus {
    pub snapshot_failed: bool,
    pub udp4_error: Option<u32>,
    pub udp6_error: Option<u32>,
}

impl PollStatus {
    fn udp_valid(self, local: SocketAddr) -> bool {
        if local.is_ipv4() {
            self.udp4_error.is_none()
        } else {
            self.udp6_error.is_none()
        }
    }
}

struct PollSample<'a> {
    tcp: &'a [TcpRow],
    udp: &'a [UdpRow],
    t1: FileTime,
    status: PollStatus,
}

struct Listener {
    proc: Option<Arc<Process>>,
    // Membership may change after the poll. Never emit an unpaired close.
    announced: bool,
    first_seen: FileTime,
    poll_gen: u64,
}

impl Listener {
    fn announce(&mut self, proto: Proto, local: SocketAddr, out: &mut Outbox) {
        if !self.announced {
            if let Some(p) = self.proc.as_ref().filter(|p| p.included()) {
                out.push(listener_record(
                    proto,
                    local,
                    p,
                    self.first_seen,
                    EventKind::Listen,
                ));
                self.announced = true;
            }
        }
    }
}

struct PendingDns {
    pid: u32,
    ts: FileTime,
    answer: DnsAnswer,
}

const MAX_EARLY_DNS: usize = 4096;
const EARLY_DNS_TTL: u64 = 300 * TICKS_PER_SEC;
struct EarlyDns {
    key: std::ffi::OsString,
    ts: FileTime,
    name: String,
}

pub struct State {
    coverage: crate::model::Coverage,
    early_dns: VecDeque<EarlyDns>,
    mutation: u64,
    pub procs: ProcessTable,
    scoped_flows: usize,
    flows: HashMap<FlowKey, Flow>,
    tombstones: HashMap<FlowKey, FileTime>,
    exes: Vec<ExeStats>,
    exe_index: HashMap<std::ffi::OsString, usize>,
    listen_ports: HashSet<u16>,
    listeners: HashMap<(Proto, SocketAddr, u32), Listener>,
    pending: HashMap<FlowKey, Vec<NetEvent>>,
    pending_events: usize,
    pending_dns: VecDeque<PendingDns>,
    poll_gen: u64,
    first_poll_done: bool,
    last_gc: FileTime,
}

pub struct Engine {
    #[cfg(test)]
    published_locked: std::sync::atomic::AtomicBool,
    state: Mutex<State>,
    cfg: EngineConfig,
    out: Option<SyncSender<Record>>,
    dns: Arc<Dns>,
    pub counters: Counters,
    pub started: FileTime,
}

type Outbox = Vec<Record>;

#[derive(PartialEq, Eq)]
enum NetOutcome {
    Applied,
    Unattributed,
    Deferred,
}

impl Engine {
    pub fn new(
        cfg: EngineConfig,
        procs: ProcessTable,
        out: Option<SyncSender<Record>>,
        dns: Arc<Dns>,
    ) -> Self {
        let now = crate::util::now();
        Engine {
            #[cfg(test)]
            published_locked: Default::default(),
            state: Mutex::new(State {
                coverage: cfg.coverage,
                early_dns: VecDeque::new(),
                mutation: 0,
                procs,
                scoped_flows: 0,
                flows: HashMap::with_capacity(4096),
                tombstones: HashMap::new(),
                exes: Vec::new(),
                exe_index: HashMap::new(),
                listen_ports: HashSet::new(),
                listeners: HashMap::new(),
                pending: HashMap::new(),
                pending_events: 0,
                pending_dns: VecDeque::new(),
                poll_gen: 0,
                first_poll_done: false,
                last_gc: now,
            }),
            cfg,
            out,
            dns,
            counters: Counters::default(),
            started: now,
        }
    }

    fn flush(&self, outbox: Outbox) {
        #[cfg(test)]
        self.published_locked
            .store(self.state.try_lock().is_err(), Ordering::Relaxed);
        let Some(tx) = &self.out else { return };
        for mut r in outbox {
            r.sequence = self.counters.sequence.fetch_add(1, Ordering::SeqCst) + 1;
            r.enqueued = std::time::Instant::now();
            match tx.try_send(r) {
                Ok(()) => self.counters.accepted.fetch_add(1, Ordering::Relaxed),
                Err(_) => self.counters.dropped.fetch_add(1, Ordering::Relaxed),
            };
        }
    }

    fn with_state(&self, f: impl FnOnce(&mut State, &EngineConfig, &Dns, &mut Outbox)) {
        let mut outbox = Outbox::new();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut st, &self.cfg, &self.dns, &mut outbox);
            // Only try_send here. Receivers never hold a channel lock while
            // entering the engine or performing sink I/O.
            self.flush(outbox);
        }
    }

    pub fn on_net(&self, ev: NetEvent) {
        self.counters.net_events.fetch_add(1, Ordering::Relaxed);
        if !self.cfg.include_loopback
            && (ev.key.remote.ip().is_loopback() || ev.key.local.ip().is_loopback())
        {
            return;
        }
        let c = &self.counters;
        self.with_state(|st, cfg, dns, out| st.net(ev, cfg, dns, c, out));
    }

    pub fn on_process_start(&self, seed: Seed) {
        let pid = seed.pid;
        self.with_state(|st, cfg, dns, out| {
            let started = st.procs.insert(seed);
            let tree = st.procs.tree() && started.included();
            if tree && cfg.listening {
                for (&(proto, local, _), listener) in &mut st.listeners {
                    listener.announce(proto, local, out);
                }
            }
            // Inclusion has propagated through all affected descendants before replay.
            st.retry_dns(None, cfg, dns, &self.counters, out);
            // Events that raced ahead of this ProcessStart can be attributed right away.
            if !st.pending.is_empty() {
                let keys: Vec<FlowKey> = st
                    .pending
                    .iter()
                    .filter(|(_, events)| {
                        let first = events[0];
                        (tree || first.pid == pid)
                            && st.procs.ready_after_start(first.pid, first.ts)
                    })
                    .map(|(k, _)| *k)
                    .collect();
                for k in keys {
                    st.resolve_pending(k, None, cfg, dns, out);
                }
            }
        });
    }

    pub fn on_process_stop(&self, pid: u32, create_time: FileTime, ts: FileTime, name: &str) {
        self.with_state(|st, _, _, _| st.procs.on_exit(pid, create_time, ts, name));
    }

    pub fn on_dns(&self, pid: u32, ts: FileTime, answer: DnsAnswer) {
        self.with_state(|st, cfg, dns, out| {
            let ev = PendingDns { pid, ts, answer };
            if let Some(ev) = st.apply_dns(ev, cfg, dns, out) {
                if st.pending_dns.len() < MAX_PENDING_DNS {
                    st.pending_dns.push_back(ev);
                } else {
                    self.counters.dns_overflow.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }

    /// Polling-mode process tracking (no ETW): reconcile generations from a fresh snapshot.
    pub fn on_process_snapshot(&self, snap: &[SnapEntry], now: FileTime) {
        self.with_state(|st, _, _, _| st.procs.reconcile(snap, now));
    }

    /// Polling mode: true if the tables contain a socket that `on_poll` would have to
    /// attribute. Only then is a (costly) process snapshot needed for PID-reuse safety.
    pub fn has_unknown_rows(&self, tcp: &[TcpRow], udp: &[UdpRow]) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = &self.cfg;
        let now = crate::util::now();
        let inspect_binds = cfg.listening || cfg.inspect_binds;
        let listener_known = |proto, local, pid| {
            st.listeners
                .get(&(proto, local, pid))
                .and_then(|l| l.proc.as_ref())
                .is_some_and(|p| p.is_alive())
        };
        tcp.iter().any(|r| {
            if r.pid == 0 {
                return false;
            }
            if r.state == ConnState::Listen {
                return inspect_binds && !listener_known(Proto::Tcp, r.local, r.pid);
            }
            if !cfg.include_loopback && (r.remote.ip().is_loopback() || r.local.ip().is_loopback())
            {
                return false;
            }
            let key = FlowKey {
                proto: Proto::Tcp,
                local: r.local,
                remote: r.remote,
            };
            if let Some(f) = st.flows.get(&key) {
                tcp_can_reopen(r.state) && (f.proc.pid != r.pid || !f.proc.is_alive())
            } else {
                !st.tombstone_suppresses(&key, r.state, now)
            }
        }) || (inspect_binds
            && udp
                .iter()
                .any(|r| r.pid != 0 && !listener_known(Proto::Udp, r.local, r.pid)))
    }

    /// `t1` must be the time the tables were read (before any process snapshot) so PID
    /// ownership is evaluated at the instant the table reported it.
    pub fn on_poll(&self, tcp: &[TcpRow], udp: &[UdpRow], t1: FileTime, status: PollStatus) {
        self.counters.polls.fetch_add(1, Ordering::Relaxed);
        // The tables and the required refresh form one observation. Don't advance
        // the sweep or replace owners on a sample we couldn't validate.
        if status.snapshot_failed {
            self.counters
                .snapshot_failures
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let sample = PollSample {
            tcp,
            udp,
            t1,
            status,
        };
        self.with_state(|st, cfg, dns, out| st.poll(sample, cfg, dns, out));
    }

    pub fn tick(&self, now: FileTime) {
        self.with_state(|st, cfg, dns, out| {
            st.tick(now, cfg, dns, out);
            st.retry_dns(Some(now), cfg, dns, &self.counters, out);
        });
    }

    fn force_pending(&self) {
        self.with_state(|st, cfg, dns, out| {
            st.retry_dns(Some(FileTime::MAX), cfg, dns, &self.counters, out);
            let keys: Vec<_> = st.pending.keys().copied().collect();
            for k in keys {
                st.resolve_pending(k, Some(FileTime::MAX), cfg, dns, out);
            }
        });
    }

    /// Emits a `close` (reason `shutdown`) for every open flow so exported byte counters are final.
    pub fn shutdown(&self, now: FileTime) {
        self.force_pending();
        self.with_state(|st, _, _, out| {
            let keys: Vec<FlowKey> = st.flows.keys().copied().collect();
            for k in keys {
                st.close(k, now, CloseReason::Shutdown, out);
            }
        });
    }

    pub fn final_snapshot(&self, opts: &SnapshotOpts) -> TopSnapshot {
        self.force_pending();
        self.snapshot(opts)
    }
    pub fn snapshot(&self, opts: &SnapshotOpts) -> TopSnapshot {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.snapshot(opts)
    }

    pub fn dns_stats(&self) -> Arc<Dns> {
        self.dns.clone()
    }

    /// Process instances and current bindings, sampled together for the GUI.
    pub fn process_context(&self) -> (Vec<Arc<Process>>, Vec<BindOwner>) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let binds = st
            .listeners
            .iter()
            .map(|(&(proto, local, pid), l)| BindOwner {
                proto,
                local: canonical(local),
                pid,
                proc: l.proc.clone(),
            })
            .collect();
        (st.procs.generations(), binds)
    }
}

// ---------------------------------------------------------------------------------------
// State transitions
// ---------------------------------------------------------------------------------------

impl State {
    /// A table row for a 4-tuple we already closed is a teardown echo (FIN_WAIT2, LAST_ACK,
    /// CLOSE_WAIT linger for minutes after the ETW disconnect) - unless it is a handshake or
    /// established row old enough to be a new connection that reused the tuple.
    fn tombstone_suppresses(&self, key: &FlowKey, state: ConnState, now: FileTime) -> bool {
        let Some(&t) = self.tombstones.get(key) else {
            return false;
        };
        !tcp_can_reopen(state) || now.saturating_sub(t) < TOMBSTONE_POLL_GUARD
    }

    fn exe_for(&mut self, p: &Arc<Process>, ts: FileTime) -> usize {
        if let Some(&i) = self.exe_index.get(&p.key) {
            return i;
        }
        let i = self.exes.len();
        self.exes.push(ExeStats {
            mutation: 0,
            name: p.name.clone(),
            path: p.path.clone(),
            sample: p.clone(),
            pids: BTreeSet::new(),
            pids_truncated: false,
            dns_truncated: false,
            active: 0,
            total: 0,
            tcp: 0,
            udp: 0,
            tx: 0,
            rx: 0,
            remotes: HashMap::new(),
            remotes_overflow: 0,
            dns_names: HashMap::new(),
            first_seen: ts,
            last_seen: ts,
        });
        self.exe_index.insert(p.key.clone(), i);
        let e = &mut self.exes[i];
        self.early_dns.retain(|d| {
            if ts.saturating_sub(d.ts) > EARLY_DNS_TTL {
                return false;
            }
            if d.key != p.key {
                return true;
            }
            e.add_dns(&d.name, d.ts);
            false
        });
        i
    }

    fn changed(&mut self, i: usize) -> &mut ExeStats {
        self.mutation += 1;
        let e = &mut self.exes[i];
        e.mutation = self.mutation;
        e
    }

    /// Return the completion only if it still needs process evidence. Even the
    /// passive hint must wait for inclusion: other processes can see that cache.
    fn apply_dns(
        &mut self,
        ev: PendingDns,
        cfg: &EngineConfig,
        dns: &Dns,
        out: &mut Outbox,
    ) -> Option<PendingDns> {
        let Some(p) = self.procs.lookup(ev.pid, ev.ts) else {
            return Some(ev);
        };
        if self.procs.awaiting_start(&p) {
            return Some(ev);
        }
        if !p.included() {
            return None;
        }
        let PendingDns { pid, ts, answer } = ev;
        if !dns.observe(pid, p.create_time, ts, &answer.query, &answer.addrs) {
            return None;
        }
        if let Some(&i) = self.exe_index.get(&p.key) {
            self.changed(i).add_dns(&answer.query, ts);
        } else {
            if self.early_dns.len() >= MAX_EARLY_DNS {
                self.early_dns.pop_front();
            }
            self.early_dns.push_back(EarlyDns {
                key: p.key.clone(),
                name: answer.query.clone(),
                ts,
            });
        }
        if cfg.dns_events {
            out.push(Record {
                enqueued: std::time::Instant::now(),
                passive: None,
                ts,
                kind: EventKind::Dns,
                attribution: p.attribution,
                proc: p,
                key: FlowKey {
                    proto: Proto::Udp,
                    // DNS completion carries no observed transport endpoints.
                    local: unspecified(true),
                    remote: unspecified(true),
                },
                state: ConnState::Unknown,
                direction: Direction::Unknown,
                sequence: 0,
                coverage: Default::default(),
                bytes_sent: None,
                bytes_recv: None,
                retransmits: 0,
                duration: 0,
                source: Source::Etw,
                reason: None,
                dns: Some(Arc::new(answer)),
            });
        }
        None
    }

    /// Starts retry immediately. Housekeeping and shutdown make one last
    /// timestamped lookup, never a guess based on the PID's current owner.
    fn retry_dns(
        &mut self,
        now: Option<FileTime>,
        cfg: &EngineConfig,
        dns: &Dns,
        c: &Counters,
        out: &mut Outbox,
    ) {
        for _ in 0..self.pending_dns.len() {
            let ev = self.pending_dns.pop_front().unwrap();
            let due = match now {
                Some(t) => t >= ev.ts.saturating_add(PENDING_WAIT),
                None => self.procs.ready_after_start(ev.pid, ev.ts),
            };
            if !due {
                self.pending_dns.push_back(ev);
            } else if let Some(ev) = self.apply_dns(ev, cfg, dns, out) {
                if now.is_some() {
                    c.dns_unresolved.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.pending_dns.push_back(ev);
                }
            }
        }
    }

    fn net(
        &mut self,
        mut ev: NetEvent,
        cfg: &EngineConfig,
        dns: &Dns,
        c: &Counters,
        out: &mut Outbox,
    ) {
        // Network ETW has no scope fields. Resolve only a unique scoped tuple.
        if ev.key.local.is_ipv6() && self.scoped_flows != 0 {
            let mut candidates = self.flows.keys().filter(|k| unscoped(**k) == ev.key);
            if let Some(&key) = candidates.next() {
                if candidates.next().is_some() {
                    c.unattributed.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                ev.key = key;
            }
        }
        if let Some(events) = self.pending.get_mut(&ev.key) {
            events.push(ev);
            self.pending_events += 1;
            if self.pending_events > MAX_PENDING {
                // Under pressure, resolve this tuple rather than lose its teardown.
                self.resolve_pending(ev.key, Some(FileTime::MAX), cfg, dns, out);
            }
        } else {
            match self.apply_net(ev, false, cfg, dns, out) {
                NetOutcome::Deferred if self.pending_events < MAX_PENDING => {
                    self.pending.insert(ev.key, vec![ev]);
                    self.pending_events += 1;
                    c.deferred.fetch_add(1, Ordering::Relaxed);
                }
                NetOutcome::Deferred | NetOutcome::Unattributed => {
                    c.unattributed.fetch_add(1, Ordering::Relaxed);
                }
                NetOutcome::Applied => {}
            }
        }
    }

    fn same_generation(&self, f: &Flow, owner: Option<&Process>) -> bool {
        if !f.proc.placeholder {
            return owner.is_some_and(|p| p.create_time == f.proc.create_time);
        }
        // Keep the emitted open's identity, but let a late real start confirm which
        // generation owns it. A later generation must still replace it on tuple reuse.
        let opened_by = self.procs.lookup(f.proc.pid, f.first_seen);
        opened_by.as_ref().map(|p| p.create_time) == owner.map(|p| p.create_time)
    }

    fn apply_net(
        &mut self,
        ev: NetEvent,
        force: bool,
        cfg: &EngineConfig,
        dns: &Dns,
        out: &mut Outbox,
    ) -> NetOutcome {
        if self
            .tombstones
            .get(&ev.key)
            .is_some_and(|&closed| ev.ts <= closed)
        {
            return NetOutcome::Applied;
        }
        let owner = (ev.pid != 0)
            .then(|| self.procs.lookup(ev.pid, ev.ts))
            .flatten();
        if let Some(f) = self.flows.get(&ev.key) {
            let tail = owner.is_none()
                && ev.pid == f.proc.pid
                && !matches!(ev.op, NetOp::Connect | NetOp::Accept | NetOp::Reconnect)
                && self.procs.is_tail(&f.proc, ev.ts);
            let owner_changed = ev.pid != 0
                && (ev.pid != f.proc.pid
                    || match owner.as_deref() {
                        Some(p) => !self.same_generation(f, Some(p)),
                        // The previous generation is no longer eligible, but the
                        // successor's ProcessStart may not have arrived yet.
                        None => {
                            !tail
                                && !f.proc.placeholder
                                && f.proc.exit_time().is_some_and(|t| ev.ts >= t)
                        }
                    });
            if owner_changed {
                // A disconnect proves nothing about the current owner. Other mismatched
                // events must be newer than our last observation before they can replace it.
                if ev.op == NetOp::Disconnect || ev.ts <= f.last_observed() {
                    return NetOutcome::Applied;
                }
                self.replace_flow(ev.key, ev.ts, out);
            } else if (ev.ts < f.first_seen
                && (ev.pid == 0 || (ev.op == NetOp::Disconnect && f.source == Source::Etw)))
                || (ev.pid != 0
                    && ((owner.is_none() && !tail && !self.same_generation(f, None))
                        || (ev.op == NetOp::Disconnect && ev.ts < f.proc.create_time)))
            {
                return NetOutcome::Applied;
            }
        }
        if let Some(f) = self.flows.get_mut(&ev.key) {
            promote(f, &ev);
            if ev.op == NetOp::Disconnect {
                self.close(ev.key, ev.ts, CloseReason::Disconnect, out);
                return NetOutcome::Applied;
            }
            let passive = f.passive.clone();
            let exe = f.exe;
            let old = f.state;
            apply_op(f, &ev);
            let (state, dir, included, announced, source) = (
                f.state,
                f.dir,
                f.exe.is_some(),
                f.announce_by.is_none(),
                f.source,
            );
            if let Some(i) = exe {
                account_bytes(self.changed(i), &ev, &passive);
            }
            if !announced && source == Source::Etw {
                // Confirmed by ETW: announce now, with the ETW start time and direction.
                self.announce(ev.key, out);
            } else if announced && included && cfg.states && old != state {
                let f = &self.flows[&ev.key];
                out.push(record(EventKind::State, ev.ts, ev.key, f, state, dir, None));
            }
            return NetOutcome::Applied;
        }
        match ev.op {
            // Teardown of something we never saw open: nothing useful to report.
            NetOp::Disconnect => return NetOutcome::Applied,
            NetOp::Send | NetOp::Recv | NetOp::Retransmit
                if self.tombstones.contains_key(&ev.key) =>
            {
                return NetOutcome::Applied
            }
            _ => {}
        }
        if ev.pid == 0 {
            return NetOutcome::Unattributed;
        }
        let proc = match owner {
            Some(proc) => proc,
            None if force => self.procs.resolve(ev.pid, ev.ts),
            None => return NetOutcome::Deferred,
        };
        if self.procs.awaiting_start(&proc) {
            return if force {
                NetOutcome::Applied
            } else {
                NetOutcome::Deferred
            };
        }
        self.open_from_etw(ev, proc, dns, out);
        NetOutcome::Applied
    }

    fn resolve_pending(
        &mut self,
        key: FlowKey,
        now: Option<FileTime>,
        cfg: &EngineConfig,
        dns: &Dns,
        out: &mut Outbox,
    ) {
        let mut events = self.pending.remove(&key).unwrap();
        // Keep the opening observation first. Order the rest by event time so, for
        // example, a disconnect delivered after a successor's connect closes the old flow.
        events[1..].sort_by_key(|ev| ev.ts);
        let consumed = events
            .iter()
            .take_while(|&&ev| {
                let force = now.is_some_and(|now| ev.ts.saturating_add(PENDING_WAIT) <= now);
                self.apply_net(ev, force, cfg, dns, out) != NetOutcome::Deferred
            })
            .count();
        self.pending_events -= consumed;
        if consumed < events.len() {
            // A successor's start may still be in flight. Keep it and its suffix queued.
            events.drain(..consumed);
            self.pending.insert(key, events);
        }
    }

    fn open_from_etw(&mut self, ev: NetEvent, proc: Arc<Process>, dns: &Dns, out: &mut Outbox) {
        let (state, dir) = match (ev.key.proto, ev.op) {
            (Proto::Tcp, NetOp::Connect) => (ConnState::Established, Direction::Outbound),
            (Proto::Tcp, NetOp::Accept) => (ConnState::Established, Direction::Inbound),
            (Proto::Tcp, NetOp::Reconnect) => (ConnState::SynSent, Direction::Outbound),
            (Proto::Tcp, _) => (ConnState::Established, self.infer_dir(&ev.key)),
            (Proto::Udp, NetOp::Send) => (ConnState::Active, Direction::Outbound),
            (Proto::Udp, _) => (ConnState::Active, Direction::Inbound),
        };
        self.open(ev.key, proc, state, dir, ev.ts, Source::Etw, None, dns, out);
        if let Some(f) = self.flows.get_mut(&ev.key) {
            apply_op(f, &ev);
            f.state = state;
            if let Some(i) = f.exe {
                let passive = f.passive.clone();
                account_bytes(self.changed(i), &ev, &passive);
            }
        }
    }

    fn infer_dir(&self, key: &FlowKey) -> Direction {
        if key.proto == Proto::Tcp && self.listen_ports.contains(&key.local.port()) {
            Direction::Inbound
        } else if key.proto == Proto::Tcp && self.first_poll_done {
            Direction::Outbound
        } else {
            Direction::Unknown
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open(
        &mut self,
        key: FlowKey,
        proc: Arc<Process>,
        state: ConnState,
        dir: Direction,
        ts: FileTime,
        source: Source,
        announce_by: Option<FileTime>,
        dns: &Dns,
        out: &mut Outbox,
    ) {
        let exe = if proc.included() {
            Some(self.exe_for(&proc, ts))
        } else {
            None
        };
        let passive =
            exe.and_then(|_| dns.evidence(key.remote.ip(), proc.pid, proc.create_time, ts));
        if let Some(i) = exe {
            let e = self.changed(i);
            e.total += 1;
            e.active += 1;
            match key.proto {
                Proto::Tcp => e.tcp += 1,
                Proto::Udp => e.udp += 1,
            }
            e.add_pid(proc.pid);
            e.observe(ts);
            let ip = key.remote.ip();
            if e.remotes.len() < MAX_REMOTES_PER_EXE || e.remotes.contains_key(&ip) {
                let r = e.remotes.entry(ip).or_default();
                r.conns += 1;
                r.observe(ts, key.remote.port(), &passive);
            } else {
                e.remotes_overflow += 1;
            }
            dns.prefetch(ip);
        }
        let flow = Flow {
            coverage: self.coverage.for_proto(key.proto),
            state_at: ts,
            passive,
            proc,
            exe,
            state,
            dir,
            first_seen: ts,
            last_activity: ts,
            last_poll_at: 0,
            tx: 0,
            rx: 0,
            retrans: 0,
            source,
            announce_by,
            missing_since: None,
            poll_gen: 0,
        };
        if exe.is_some() && announce_by.is_none() {
            out.push(record(EventKind::Open, ts, key, &flow, state, dir, None));
        }
        self.scoped_flows += usize::from(unscoped(key) != key);
        self.flows.insert(key, flow);
    }

    /// Emits the withheld `open` record of a flow (no-op if already announced).
    fn announce(&mut self, key: FlowKey, out: &mut Outbox) {
        let Some(f) = self.flows.get_mut(&key) else {
            return;
        };
        if f.announce_by.take().is_some() && f.exe.is_some() {
            out.push(record(
                EventKind::Open,
                f.first_seen,
                key,
                f,
                f.state,
                f.dir,
                None,
            ));
        }
    }

    fn close(&mut self, key: FlowKey, ts: FileTime, reason: CloseReason, out: &mut Outbox) {
        // A flow closed inside its confirmation window still gets its open, in order.
        self.announce(key, out);
        let Some(f) = self.flows.remove(&key) else {
            return;
        };
        self.scoped_flows -= usize::from(unscoped(key) != key);
        if key.proto == Proto::Tcp && reason != CloseReason::Shutdown {
            if self.tombstones.len() >= MAX_TOMBSTONES {
                let mut times: Vec<_> = self.tombstones.values().copied().collect();
                let cutoff = *times.select_nth_unstable(MAX_TOMBSTONES / 4).1;
                self.tombstones.retain(|_, t| *t > cutoff);
            }
            self.tombstones.insert(key, ts);
        }
        if let Some(i) = f.exe {
            let e = self.changed(i);
            e.active = e.active.saturating_sub(1);
            e.observe(ts);
            out.push(record(
                EventKind::Close,
                ts,
                key,
                &f,
                ConnState::Closed,
                f.dir,
                Some(reason),
            ));
        }
    }

    fn replace_flow(&mut self, key: FlowKey, ts: FileTime, out: &mut Outbox) {
        // An inferred owner replacement is not evidence of a real disconnect.
        let previous = self.tombstones.remove(&key);
        self.close(key, ts, CloseReason::Gone, out);
        self.tombstones.remove(&key);
        if let Some(t) = previous {
            self.tombstones.insert(key, t);
        }
    }

    fn poll(&mut self, sample: PollSample<'_>, cfg: &EngineConfig, dns: &Dns, out: &mut Outbox) {
        let PollSample {
            tcp,
            udp,
            t1,
            status,
        } = sample;
        self.poll_gen += 1;
        let gen = self.poll_gen;
        let source = if self.first_poll_done {
            Source::Poll
        } else {
            Source::Snapshot
        };

        self.listen_ports.clear();
        self.listen_ports.extend(
            tcp.iter()
                .filter(|r| r.state == ConnState::Listen)
                .map(|r| r.local.port()),
        );

        for r in tcp {
            if r.state == ConnState::Listen {
                if (cfg.listening || cfg.inspect_binds)
                    && (cfg.include_loopback || !r.local.ip().is_loopback())
                {
                    self.listener_seen(Proto::Tcp, r.local, r.pid, t1, cfg, out);
                }
                continue;
            }
            if !cfg.include_loopback && (r.remote.ip().is_loopback() || r.local.ip().is_loopback())
            {
                continue;
            }
            let key = FlowKey {
                proto: Proto::Tcp,
                local: r.local,
                remote: r.remote,
            };
            if let Some(f) = self.flows.get(&key) {
                let owner_changed = r.pid != 0
                    && (r.pid != f.proc.pid
                        || self.procs.lookup(r.pid, t1).is_some_and(|p| {
                            p.attribution != Attribution::Exited
                                && p.create_time <= t1
                                && p.exit_time().is_none_or(|exit| exit > t1)
                                && !self.same_generation(f, Some(&p))
                        }));
                // A poll can race with ETW delivery. An older sample without a
                // matching owner can't replace or update the current flow.
                if (owner_changed || r.pid == 0) && t1 < f.last_observed() {
                    continue;
                }
                if owner_changed {
                    if !tcp_can_reopen(r.state) {
                        continue;
                    }
                    self.replace_flow(key, t1, out);
                }
            }
            if let Some(f) = self.flows.get_mut(&key) {
                f.poll_gen = gen;
                f.last_poll_at = f.last_poll_at.max(t1);
                if f.missing_since.is_some_and(|m| t1 >= m) {
                    f.missing_since = None;
                }
                if t1 < f.state_at {
                    continue;
                }
                f.state_at = t1;
                if f.state != r.state {
                    f.state = r.state;
                    if f.exe.is_some() && cfg.states && f.announce_by.is_none() {
                        let f = &self.flows[&key];
                        out.push(record(EventKind::State, t1, key, f, r.state, f.dir, None));
                    }
                }
                continue;
            }
            // TIME_WAIT rows have no owner; anything closed moments ago is a late echo.
            if r.pid == 0 || self.pending.contains_key(&key) {
                continue;
            }
            if self.tombstone_suppresses(&key, r.state, t1) {
                continue;
            }
            if r.state.is_terminal() && self.first_poll_done {
                continue;
            }
            let proc = self.procs.resolve(r.pid, t1);
            if self.procs.awaiting_start(&proc) {
                continue;
            }
            let dir = if self.listen_ports.contains(&r.local.port()) {
                Direction::Inbound
            } else {
                Direction::Outbound
            };
            // With ETW running, the table poll can see a socket before its ETW events are
            // delivered. Track it now, but let ETW claim (and timestamp) it before announcing.
            let announce_by = cfg.etw.then_some(t1 + ETW_CONFIRM_WINDOW);
            self.open(key, proc, r.state, dir, t1, source, announce_by, dns, out);
            if let Some(f) = self.flows.get_mut(&key) {
                f.poll_gen = gen;
                f.last_poll_at = t1;
            }
        }

        // TCP flows missing from this poll are gone. ETW-born flows that have not shown up
        // in any poll yet get two intervals of grace (they may simply be younger than the poll).
        let grace = 2 * cfg.poll_interval;
        let gone: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(k, f)| {
                k.proto == Proto::Tcp
                    && f.poll_gen != gen
                    && t1 >= f.last_observed()
                    && (f.poll_gen != 0 || t1.saturating_sub(f.last_activity) > grace)
            })
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            if cfg.etw {
                // Its Disconnect and last bytes may still be in flight from ETW; `tick`
                // closes it as gone only if ETW stays silent for the confirmation window.
                if let Some(f) = self.flows.get_mut(&k) {
                    f.missing_since.get_or_insert(t1);
                }
            } else {
                self.close(k, t1, CloseReason::Gone, out);
            }
        }

        if cfg.listening || cfg.inspect_binds {
            for r in udp {
                if !status.udp_valid(r.local)
                    || (!cfg.include_loopback && canonical(r.local).ip().is_loopback())
                {
                    continue;
                }
                self.listener_seen(Proto::Udp, r.local, r.pid, t1, cfg, out);
            }
            self.listeners.retain(|&(proto, local, _), l| {
                if l.poll_gen == gen || (proto == Proto::Udp && !status.udp_valid(local)) {
                    return true;
                }
                if let Some(p) = l.proc.as_ref().filter(|_| l.announced) {
                    out.push(listener_record(proto, local, p, t1, EventKind::Close));
                }
                false
            });
        }
        self.first_poll_done = true;
    }

    fn listener_seen(
        &mut self,
        proto: Proto,
        local: SocketAddr,
        pid: u32,
        ts: FileTime,
        cfg: &EngineConfig,
        out: &mut Outbox,
    ) {
        let k = (proto, local, pid);
        let proc = (pid != 0).then(|| self.procs.resolve(pid, ts)).filter(|p| {
            p.create_time != 0
                && p.create_time <= ts
                && p.exit_time().is_none_or(|exit| exit > ts)
                && p.attribution != Attribution::Exited
        });
        let l = self.listeners.entry(k).or_insert(Listener {
            proc: None,
            announced: false,
            first_seen: ts,
            poll_gen: 0,
        });
        let changed =
            l.proc.as_deref().map(|p| p.create_time) != proc.as_deref().map(|p| p.create_time);
        l.poll_gen = self.poll_gen;
        let previous = std::mem::replace(&mut l.proc, proc);
        if changed {
            if let Some(p) = previous.as_ref().filter(|_| l.announced) {
                out.push(listener_record(proto, local, p, ts, EventKind::Close));
            }
            l.announced = false;
            l.first_seen = ts;
        }
        if cfg.listening {
            l.announce(proto, local, out);
        }
    }

    fn tick(&mut self, now: FileTime, cfg: &EngineConfig, dns: &Dns, out: &mut Outbox) {
        let unconfirmed: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, f)| f.announce_by.is_some_and(|d| d <= now))
            .map(|(k, _)| *k)
            .collect();
        for k in unconfirmed {
            self.announce(k, out);
        }
        let vanished: Vec<(FlowKey, FileTime)> = self
            .flows
            .iter()
            .filter_map(|(k, f)| {
                f.missing_since
                    .filter(|&m| now.saturating_sub(m) >= ETW_CONFIRM_WINDOW)
                    .map(|m| (*k, m))
            })
            .collect();
        for (k, missing_since) in vanished {
            self.close(k, missing_since, CloseReason::Gone, out);
        }
        if !self.pending.is_empty() {
            let due: Vec<FlowKey> = self
                .pending
                .iter()
                .filter(|(_, events)| events[0].ts.saturating_add(PENDING_WAIT) <= now)
                .map(|(k, _)| *k)
                .collect();
            for k in due {
                self.resolve_pending(k, Some(now), cfg, dns, out);
            }
        }
        let idle: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(k, f)| {
                k.proto == Proto::Udp && now.saturating_sub(f.last_activity) > cfg.udp_idle
            })
            .map(|(k, _)| *k)
            .collect();
        for k in idle {
            let ts = self.flows[&k].last_activity;
            self.close(k, ts, CloseReason::Idle, out);
        }
        self.early_dns
            .retain(|d| now.saturating_sub(d.ts) <= EARLY_DNS_TTL);
        if now.saturating_sub(self.last_gc) > 10 * TICKS_PER_SEC {
            self.last_gc = now;
            self.tombstones
                .retain(|_, t| now.saturating_sub(*t) < TOMBSTONE_TTL);
            self.procs.gc(now);
        }
    }
}

fn unscoped(mut key: FlowKey) -> FlowKey {
    for addr in [&mut key.local, &mut key.remote] {
        if let SocketAddr::V6(v) = addr {
            v.set_scope_id(0);
        }
    }
    key
}

fn tcp_can_reopen(state: ConnState) -> bool {
    matches!(
        state,
        ConnState::SynSent | ConnState::SynRcvd | ConnState::Established
    )
}

/// An ETW event for a flow first found by a table poll proves ETW observed the socket:
/// the flow becomes ETW-sourced. While its `open` is still withheld it also adopts the ETW
/// start time and the authoritative direction. A pre-existing (snapshot) connection is only
/// re-labelled by a lifecycle-start event, which proves it was born during monitoring.
fn promote(f: &mut Flow, ev: &NetEvent) {
    let born_now = matches!(ev.op, NetOp::Connect | NetOp::Accept | NetOp::Reconnect);
    let eligible = match f.source {
        Source::Poll => true,
        Source::Snapshot => born_now,
        Source::Etw => false,
    };
    if !eligible {
        return;
    }
    f.source = Source::Etw;
    if f.announce_by.is_some() {
        f.first_seen = f.first_seen.min(ev.ts);
        match ev.op {
            NetOp::Connect | NetOp::Reconnect => f.dir = Direction::Outbound,
            NetOp::Accept => f.dir = Direction::Inbound,
            _ => {}
        }
    }
}

fn apply_op(f: &mut Flow, ev: &NetEvent) {
    if f.missing_since.is_some_and(|m| ev.ts > m) {
        f.missing_since = None;
    }
    if matches!(ev.op, NetOp::Connect | NetOp::Accept | NetOp::Reconnect) {
        if ev.ts < f.state_at {
            return;
        }
        f.state_at = ev.ts;
    }
    match ev.op {
        NetOp::Send => f.tx += ev.size as u64,
        NetOp::Recv => f.rx += ev.size as u64,
        NetOp::Retransmit => f.retrans += 1,
        NetOp::Connect | NetOp::Accept => {
            if f.state == ConnState::SynSent
                || f.state == ConnState::SynRcvd
                || f.state == ConnState::Unknown
            {
                f.state = ConnState::Established;
            }
        }
        NetOp::Reconnect => {
            if f.state == ConnState::Unknown {
                f.state = ConnState::SynSent;
            }
        }
        NetOp::Disconnect => {}
    }
    f.last_activity = f.last_activity.max(ev.ts);
}

impl ExeStats {
    fn add_pid(&mut self, pid: u32) {
        if self.pids.len() < 256 {
            self.pids.insert(pid);
        } else if !self.pids.contains(&pid) {
            self.pids_truncated = true;
        }
    }
    fn observe(&mut self, ts: FileTime) {
        self.first_seen = self.first_seen.min(ts);
        self.last_seen = self.last_seen.max(ts);
    }
    fn add_dns(&mut self, query: &str, ts: FileTime) {
        self.observe(ts);
        if self.dns_names.len() < MAX_DNS_NAMES_PER_EXE || self.dns_names.contains_key(query) {
            *self.dns_names.entry(query.to_owned()).or_default() += 1;
        } else {
            self.dns_truncated = true;
        }
    }
}
fn account_bytes(e: &mut ExeStats, ev: &NetEvent, passive: &Option<Evidence>) {
    e.observe(ev.ts);
    let (tx, rx) = match ev.op {
        NetOp::Send => (ev.size as u64, 0),
        NetOp::Recv => (0, ev.size as u64),
        _ => return,
    };
    e.tx += tx;
    e.rx += rx;
    if let Some(r) = e.remotes.get_mut(&ev.key.remote.ip()) {
        r.tx += tx;
        r.rx += rx;
        r.observe(ev.ts, ev.key.remote.port(), passive);
    }
}

fn record(
    kind: EventKind,
    ts: FileTime,
    key: FlowKey,
    f: &Flow,
    state: ConnState,
    dir: Direction,
    reason: Option<CloseReason>,
) -> Record {
    Record {
        enqueued: std::time::Instant::now(),
        passive: f.passive.clone(),
        ts,
        kind,
        proc: f.proc.clone(),
        key,
        state,
        direction: dir,
        sequence: 0,
        coverage: f.coverage,
        bytes_sent: f.coverage.measured(f.tx),
        bytes_recv: f.coverage.measured(f.rx),
        retransmits: f.retrans,
        duration: ts.saturating_sub(f.first_seen),
        source: f.source,
        attribution: f.proc.attribution,
        reason,
        dns: None,
    }
}

fn listener_record(
    proto: Proto,
    local: SocketAddr,
    proc: &Arc<Process>,
    ts: FileTime,
    kind: EventKind,
) -> Record {
    let local = canonical(local);
    Record {
        enqueued: std::time::Instant::now(),
        passive: None,
        ts,
        kind,
        proc: proc.clone(),
        key: FlowKey {
            proto,
            local,
            remote: unspecified(local.is_ipv4()),
        },
        state: if kind == EventKind::Close {
            ConnState::Closed
        } else if proto == Proto::Tcp {
            ConnState::Listen
        } else {
            ConnState::Bound
        },
        direction: Direction::Inbound,
        sequence: 0,
        coverage: Default::default(),
        bytes_sent: None,
        bytes_recv: None,
        retransmits: 0,
        duration: 0,
        source: Source::Poll,
        attribution: proc.attribution,
        reason: (kind == EventKind::Close).then_some(CloseReason::Gone),
        dns: None,
    }
}

// ---------------------------------------------------------------------------------------
// Snapshots for Mode B (aggregated view) and summary export
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Activity,
    Conns,
    Active,
    Tx,
    Rx,
    Remotes,
    Name,
}

pub struct SnapshotOpts {
    pub sort: SortKey,
    pub max_rows: usize,
    pub remotes_per_row: usize,
    pub dns_per_row: usize,
    pub live_limit: usize,
    /// Exclusive mutation cursor from the preceding full incremental snapshot.
    pub changed_since: u64,
}

pub struct RemoteRow {
    pub ip: IpAddr,
    pub stat: RemoteStat,
}

pub struct TopRow {
    pub name: String,
    pub path: String,
    pub sample: Arc<Process>,
    pub pids: Vec<u32>,
    pub pids_truncated: bool,
    pub dns_truncated: bool,
    /// Additional retained names excluded by this snapshot’s presentation cap.
    pub dns_omitted: usize,
    pub active: u32,
    pub total: u64,
    pub tcp: u64,
    pub udp: u64,
    pub coverage: crate::model::Coverage,
    pub tx: Option<u64>,
    pub rx: Option<u64>,
    pub unique_remotes: usize,
    pub remotes_overflow: u64,
    pub top_remotes: Vec<RemoteRow>,
    pub dns_names: Vec<(String, u32)>,
    pub first_seen: FileTime,
    pub last_seen: FileTime,
}

pub struct BindOwner {
    pub proto: Proto,
    pub local: SocketAddr,
    pub pid: u32,
    pub proc: Option<Arc<Process>>,
}

pub struct LiveConn {
    pub passive: Option<Evidence>,
    pub proc: Arc<Process>,
    pub key: FlowKey,
    pub state: ConnState,
    pub dir: Direction,
    pub coverage: crate::model::Coverage,
    pub tx: Option<u64>,
    pub rx: Option<u64>,
    pub first_seen: FileTime,
    pub last_activity: FileTime,
    pub source: Source,
    pub attribution: Attribution,
}

pub struct TopSnapshot {
    pub mutation: u64,
    pub rows: Vec<TopRow>,
    pub total_rows: usize,
    pub live: Vec<LiveConn>,
    pub live_total: usize,
    pub flows_tracked: usize,
    pub procs_alive: usize,
    pub pending: usize,
}

impl State {
    fn snapshot(&self, o: &SnapshotOpts) -> TopSnapshot {
        let mut idx: Vec<usize> = (0..self.exes.len())
            .filter(|&i| self.exes[i].mutation > o.changed_since && self.exes[i].total > 0)
            .collect();
        let key = |i: &usize| {
            let e = &self.exes[*i];
            match o.sort {
                SortKey::Activity => (e.active as u64, e.tx + e.rx, e.total),
                SortKey::Conns => (e.total, e.active as u64, e.tx + e.rx),
                SortKey::Active => (e.active as u64, e.total, 0),
                SortKey::Tx => (e.tx, e.rx, e.total),
                SortKey::Rx => (e.rx, e.tx, e.total),
                SortKey::Remotes => (e.remotes.len() as u64, e.total, 0),
                SortKey::Name => (0, 0, 0),
            }
        };
        if o.sort == SortKey::Name {
            idx.sort_by(|a, b| {
                self.exes[*a]
                    .name
                    .to_lowercase()
                    .cmp(&self.exes[*b].name.to_lowercase())
            });
        } else {
            idx.sort_by_key(|i| std::cmp::Reverse(key(i)));
        }
        let total_rows = idx.len();
        let rows = idx
            .into_iter()
            .take(o.max_rows)
            .map(|i| {
                let e = &self.exes[i];
                let mut remotes: Vec<RemoteRow> = e
                    .remotes
                    .iter()
                    .map(|(ip, s)| RemoteRow {
                        ip: *ip,
                        stat: s.clone(),
                    })
                    .collect();
                remotes.sort_by_key(|r| std::cmp::Reverse((r.stat.conns, r.stat.tx + r.stat.rx)));
                remotes.truncate(o.remotes_per_row);
                let mut names: Vec<(String, u32)> =
                    e.dns_names.iter().map(|(n, c)| (n.clone(), *c)).collect();
                names.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                names.truncate(o.dns_per_row);
                TopRow {
                    name: e.name.clone(),
                    path: e.path.clone(),
                    sample: e.sample.clone(),
                    pids: e.pids.iter().copied().collect(),
                    pids_truncated: e.pids_truncated,
                    dns_truncated: e.dns_truncated,
                    dns_omitted: e.dns_names.len() - names.len(),
                    active: e.active,
                    total: e.total,
                    tcp: e.tcp,
                    udp: e.udp,
                    coverage: self.coverage,
                    tx: self.coverage.measured(e.tx),
                    rx: self.coverage.measured(e.rx),
                    unique_remotes: e.remotes.len(),
                    remotes_overflow: e.remotes_overflow,
                    top_remotes: remotes,
                    dns_names: names,
                    first_seen: e.first_seen,
                    last_seen: e.last_seen,
                }
            })
            .collect();
        let mut live: Vec<LiveConn> = self
            .flows
            .iter()
            .filter(|(_, f)| f.exe.is_some())
            .map(|(k, f)| LiveConn {
                passive: f.passive.clone(),
                proc: f.proc.clone(),
                key: *k,
                state: f.state,
                dir: f.dir,
                coverage: f.coverage,
                tx: f.coverage.measured(f.tx),
                rx: f.coverage.measured(f.rx),
                first_seen: f.first_seen,
                last_activity: f.last_activity,
                source: f.source,
                attribution: f.proc.attribution,
            })
            .collect();
        let live_total = live.len();
        live.sort_by_key(|c| std::cmp::Reverse(c.last_activity));
        live.truncate(o.live_limit);
        TopSnapshot {
            mutation: self.mutation,
            rows,
            total_rows,
            live,
            live_total,
            flows_tracked: self.flows.len(),
            procs_alive: self.procs.alive_count(),
            pending: self.pending.len() + self.pending_dns.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::Filter;
    use std::sync::mpsc::{sync_channel, Receiver};

    mod pr2a;
    mod pr3;
    #[test]
    fn pr5_loopback_listen() {
        let (mut e, rx) = engine(Filter::default());
        e.cfg.listening = true;
        let local = "127.0.0.1:42".parse().unwrap();
        e.poll_ok(
            &[TcpRow {
                local,
                remote: unspecified(true),
                state: ConnState::Listen,
                pid: 100,
            }],
            &[UdpRow { local, pid: 100 }],
            2 * S,
        );
        assert!(drain(&rx).is_empty());
    }
    #[test]
    fn pr5_dns_not_transport() {
        let (e, rx) = engine(Filter::default());
        e.on_dns(
            100,
            2 * S,
            DnsAnswer {
                query: "name".into(),
                status: 0,
                addrs: vec!["2001:db8::1".parse().unwrap()],
            },
        );
        let enr = crate::output::Enricher {
            dns: e.dns.clone(),
            services: Arc::default(),
        };
        let mut s = String::new();
        let r = rx.try_recv().unwrap();
        crate::output::json_record(&mut s, &r, &enr);
        for key in [
            "local_ip",
            "local_port",
            "remote_ip",
            "remote_port",
            "ip_version",
            "direction",
        ] {
            assert!(s.contains(&format!("\"{key}\":null")), "{key}: {s}");
        }
        assert!(s.contains(r#""answers":["2001:db8::1"]"#));
        s.clear();
        crate::output::csv_record(&mut s, &r, &enr, false);
        let fields: Vec<_> = s.split(',').collect();
        assert_eq!(fields.len(), crate::output::CSV_HEADER.split(',').count());
        assert_eq!(fields.last(), Some(&"2001:db8::1"));
        for i in [11, 12, 13, 14, 18] {
            assert_eq!(fields[i], "");
        }
    }
    #[test]
    fn pr5_partial_evidence() {
        let (e, _) = engine(Filter::default());
        e.on_net(ev(100, NetOp::Connect, key("192.0.2.1:443", 30), 0, 3 * S));
        {
            let mut st = e.state.lock().unwrap();
            let stats = &mut st.exes[0];
            for i in 0..1025 {
                stats.add_dns(&format!("a{i}"), 4 * S);
                stats.add_pid(i);
            }
        }
        let snap = e.snapshot(&opts());
        let enr = crate::output::Enricher {
            dns: e.dns.clone(),
            services: Arc::default(),
        };
        let mut s = String::new();
        crate::output::json_aggregate(&mut s, "summary", 5 * S, &snap.rows[0], &enr);
        assert!(s.contains(r#""pids_truncated":true"#));
        assert!(s.contains(r#""dns_truncated":true"#));
        assert!(s.contains(&format!(
            "\"dns_omitted\":{}",
            MAX_DNS_NAMES_PER_EXE - opts().dns_per_row
        )));
    }

    impl Engine {
        fn poll_ok(&self, tcp: &[TcpRow], udp: &[UdpRow], t: u64) {
            self.on_poll(tcp, udp, t, PollStatus::default());
        }
    }

    const S: u64 = TICKS_PER_SEC;

    fn engine(filter: Filter) -> (Engine, Receiver<Record>) {
        engine_with(filter, false)
    }

    fn engine_with(filter: Filter, etw: bool) -> (Engine, Receiver<Record>) {
        let (etx, _erx) = sync_channel(16);
        let mut procs = ProcessTable::new(filter, etx);
        for (pid, name) in [(100u32, "winword.exe"), (200, "chrome.exe")] {
            procs.insert(Seed {
                pid,
                ppid: 1,
                create_time: S,
                session_id: 1,
                name: name.into(),
                path: format!("C:\\Apps\\{}", name).into(),
                attribution: Attribution::Exact,
                exit_time: None,
            });
        }
        let (tx, rx) = sync_channel(1024);
        let cfg = EngineConfig {
            coverage: crate::model::Coverage::Full,
            include_loopback: false,
            listening: false,
            inspect_binds: false,
            udp_idle: 60 * S,
            poll_interval: S,
            states: true,
            dns_events: true,
            etw,
        };
        (Engine::new(cfg, procs, Some(tx), Dns::new(false, 0)), rx)
    }

    fn key(remote: &str, lport: u16) -> FlowKey {
        FlowKey {
            proto: Proto::Tcp,
            local: SocketAddr::from(([10, 0, 0, 2], lport)),
            remote: remote.parse().unwrap(),
        }
    }

    fn ev(pid: u32, op: NetOp, key: FlowKey, size: u32, ts: u64) -> NetEvent {
        NetEvent {
            ts,
            pid,
            op,
            key,
            size,
        }
    }

    fn drain(rx: &Receiver<Record>) -> Vec<Record> {
        rx.try_iter().collect()
    }

    fn start(e: &Engine, pid: u32, create_time: FileTime) {
        e.on_process_start(Seed {
            pid,
            ppid: 1,
            create_time,
            session_id: 1,
            name: format!("pid{pid}.exe").into(),
            path: Default::default(),
            attribution: Attribution::Exact,
            exit_time: None,
        });
    }

    #[test]
    fn new_etw_and_dns_bindings_require_a_containing_lifetime() {
        let (e, rx) = engine_with(Filter::default(), true);
        let t = 4 * S;
        let m = TICKS_PER_MS;
        let pid = 300;
        start(&e, pid, 3 * S);
        e.on_process_stop(pid, 3 * S, t + m, "a.exe");
        start(&e, pid, t + 5 * m);
        for (port, ts, owner) in [
            (51511, t, Some(3 * S)),
            (51512, t + m, None),
            (51513, t + 2 * m, None),
            (51514, t + 5 * m, Some(t + 5 * m)),
        ] {
            e.on_net(ev(pid, NetOp::Connect, key("192.0.2.1:443", port), 0, ts));
            e.on_dns(
                pid,
                ts,
                DnsAnswer {
                    query: "example.org".into(),
                    status: 0,
                    addrs: vec![],
                },
            );
            let records = drain(&rx);
            assert_eq!(records.len(), if owner.is_some() { 2 } else { 0 });
            for r in records {
                assert_eq!(
                    (Some(r.proc.create_time), r.attribution),
                    (owner, Attribution::Exact)
                );
            }
        }
        assert_eq!(e.state.lock().unwrap().pending_events, 2);
    }

    #[test]
    fn replay_does_not_bind_to_a_future_start_or_an_exited_owner() {
        let (e, rx) = engine_with(Filter::default(), true);
        let pid = u32::MAX;
        let t = 4 * S;
        start(&e, pid, S);
        e.on_process_stop(pid, S, t - 100 * TICKS_PER_MS, "old.exe");
        e.on_net(ev(pid, NetOp::Connect, key("192.0.2.1:443", 51515), 0, t));
        assert!(drain(&rx).is_empty());
        start(&e, pid, t + 1);
        assert!(drain(&rx).is_empty());
        e.tick(t + PENDING_WAIT);
        let records = drain(&rx);
        assert_eq!(records.len(), 1);
        assert!(records[0].proc.placeholder);
    }

    #[test]
    fn new_poll_row_uses_sample_time_not_a_later_snapshot() {
        let (e, rx) = engine(Filter::default());
        let t = 4 * S;
        let pid = u32::MAX;
        e.on_process_snapshot(
            &[SnapEntry {
                pid,
                ppid: 0,
                create_time: t + 1,
                session_id: 1,
                name: "future.exe".into(),
            }],
            t + 2,
        );
        e.poll_ok(
            &[row(
                key("192.0.2.1:443", 51516),
                ConnState::Established,
                pid,
            )],
            &[],
            t,
        );
        let records = drain(&rx);
        assert_eq!(records.len(), 1);
        assert!(records[0].proc.placeholder);
    }

    #[test]
    fn only_a_bound_flow_can_receive_a_tail_after_stop() {
        let (e, rx) = engine_with(Filter::default(), true);
        let k = key("192.0.2.1:443", 51517);
        e.on_net(ev(100, NetOp::Connect, k, 0, 3 * S));
        e.on_process_stop(100, S, 4 * S, "a.exe");
        e.on_net(ev(100, NetOp::Send, k, 37, 4 * S));
        e.on_net(ev(100, NetOp::Disconnect, k, 0, 4 * S + 1));
        e.on_net(ev(100, NetOp::Connect, k, 0, 4 * S + 2));
        let records = drain(&rx);
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].reason, Some(CloseReason::Disconnect));
        assert_eq!(records[1].bytes_sent.unwrap(), 37);
        assert_eq!(e.state.lock().unwrap().pending_events, 1);
    }

    #[test]
    fn gui_binds_keep_all_owners_and_refresh_reused_pids_in_both_modes() {
        for etw in [false, true] {
            let (mut e, rx) = engine_with(Filter::default(), etw);
            e.cfg.inspect_binds = true;
            let local = "0.0.0.0:5353".parse().unwrap();
            let tcp = [TcpRow {
                local,
                remote: unspecified(true),
                state: ConnState::Listen,
                pid: 0,
            }];
            let udp = [100, 200, 200].map(|pid| UdpRow { local, pid });
            e.poll_ok(&tcp, &udp, 2 * S);
            let (_, binds) = e.process_context();
            assert_eq!(binds.len(), 3);
            assert!(binds.iter().any(|b| b.pid == 0 && b.proc.is_none()));
            let old = binds
                .iter()
                .find(|b| b.pid == 100)
                .unwrap()
                .proc
                .as_ref()
                .unwrap();
            assert_eq!(old.create_time, S);
            e.on_process_start(Seed {
                pid: 100,
                ppid: 1,
                create_time: 3 * S,
                session_id: 1,
                name: "replacement.exe".into(),
                path: Default::default(),
                attribution: Attribution::Exact,
                exit_time: None,
            });
            e.poll_ok(&[], &udp[..1], 4 * S);
            let (_, binds) = e.process_context();
            assert_eq!(binds.len(), 1);
            assert_eq!(binds[0].proc.as_ref().unwrap().create_time, 3 * S);
            assert!(
                drain(&rx).is_empty(),
                "GUI discovery must not enable --listening output"
            );
        }
    }

    #[test]
    fn etw_lifecycle_counts_bytes_and_closes() {
        let (e, rx) = engine(Filter::new(&["winword.exe".into()], &[], &[], false));
        let k = key("52.109.8.21:443", 50000);
        e.on_net(ev(100, NetOp::Connect, k, 0, 2 * S));
        e.on_net(ev(100, NetOp::Send, k, 1000, 2 * S + 1));
        e.on_net(ev(100, NetOp::Recv, k, 5000, 2 * S + 2));
        e.on_net(ev(100, NetOp::Disconnect, k, 0, 3 * S));
        let recs = drain(&rx);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].kind, EventKind::Open);
        assert_eq!(recs[0].direction, Direction::Outbound);
        assert_eq!(recs[1].kind, EventKind::Close);
        assert_eq!(
            (recs[1].bytes_sent.unwrap(), recs[1].bytes_recv.unwrap()),
            (1000, 5000)
        );
        assert_eq!(recs[1].reason, Some(CloseReason::Disconnect));
        // Late data after close is suppressed by the tombstone.
        e.on_net(ev(100, NetOp::Recv, k, 10, 3 * S + 5));
        assert!(drain(&rx).is_empty());
    }

    #[test]
    fn filter_excludes_other_processes() {
        let (e, rx) = engine(Filter::new(&["winword.exe".into()], &[], &[], false));
        e.on_net(ev(200, NetOp::Connect, key("1.1.1.1:443", 50001), 0, 2 * S));
        assert!(drain(&rx).is_empty());
        let snap = e.snapshot(&opts());
        assert_eq!(snap.rows.len(), 0);
    }

    #[test]
    fn unknown_pid_is_deferred_until_process_start() {
        let (e, rx) = engine(Filter::default());
        let k = key("8.8.4.4:443", 50002);
        e.on_net(ev(300, NetOp::Connect, k, 0, 5 * S));
        e.on_net(ev(300, NetOp::Send, k, 700, 5 * S + 1));
        assert!(drain(&rx).is_empty(), "held back while owner unknown");
        e.on_process_start(Seed {
            pid: 300,
            ppid: 1,
            create_time: 4 * S,
            session_id: 1,
            name: "late.exe".into(),
            path: "C:\\late.exe".into(),
            attribution: Attribution::Exact,
            exit_time: None,
        });
        let recs = drain(&rx);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].proc.name, "late.exe");
        let snap = e.snapshot(&opts());
        assert_eq!(snap.rows[0].tx.unwrap(), 700);
    }

    #[test]
    fn pending_lifecycle_replays_once_with_original_timestamps() {
        let (e, rx) = engine_with(Filter::default(), true);
        let k = key("8.8.4.4:443", 50003);
        e.on_net(ev(300, NetOp::Send, k, 7, 5 * S));
        e.on_net(ev(300, NetOp::Disconnect, k, 0, 5 * S + 3));
        e.on_net(ev(300, NetOp::Recv, k, 11, 5 * S + 1));
        e.on_net(ev(300, NetOp::Retransmit, k, 0, 5 * S + 2));
        e.on_net(ev(300, NetOp::Send, k, 99, 5 * S + 4));
        assert!(drain(&rx).is_empty());

        start(&e, 300, 4 * S);
        e.shutdown(9 * S);
        let records = drain(&rx);
        assert_eq!(records.len(), 2);
        assert_eq!((records[0].kind, records[0].ts), (EventKind::Open, 5 * S));
        let close = &records[1];
        assert_eq!(close.reason, Some(CloseReason::Disconnect));
        assert_eq!(close.ts, 5 * S + 3);
        assert_eq!(close.duration, 3);
        assert_eq!(
            (
                close.bytes_sent.unwrap(),
                close.bytes_recv.unwrap(),
                close.retransmits
            ),
            (7, 11, 1)
        );
    }

    #[test]
    fn pending_tuple_keeps_successor_events_until_its_owner_resolves() {
        for successor in [300, 301] {
            let (e, rx) = engine_with(Filter::default(), true);
            let k = key("8.8.4.4:443", 50004);
            e.on_net(ev(300, NetOp::Connect, k, 0, 4 * S));
            e.on_net(ev(successor, NetOp::Connect, k, 0, 6 * S));
            // Delayed teardown of the old flow and a disconnect from another owner.
            e.on_net(ev(300, NetOp::Disconnect, k, 0, 4 * S + 1));
            e.on_net(ev(200, NetOp::Disconnect, k, 0, 6 * S + 1));
            e.on_net(ev(successor, NetOp::Send, k, 13, 6 * S + 2));
            e.on_net(ev(successor, NetOp::Disconnect, k, 0, 6 * S + 3));

            e.on_process_stop(300, 3 * S, 4 * S + 1, "old.exe");
            start(&e, 300, 3 * S);
            let old = drain(&rx);
            assert_eq!(old.len(), 2);
            assert_eq!((old[0].kind, old[0].ts), (EventKind::Open, 4 * S));
            assert_eq!(old[1].reason, Some(CloseReason::Disconnect));
            assert_eq!(old[1].ts, 4 * S + 1);
            start(&e, successor, 5 * S);
            let new = drain(&rx);
            assert_eq!(new.len(), 2);
            assert_eq!((new[0].kind, new[0].ts), (EventKind::Open, 6 * S));
            assert_eq!(
                (new[0].proc.pid, new[0].proc.create_time),
                (successor, 5 * S)
            );
            assert_eq!(new[1].reason, Some(CloseReason::Disconnect));
            assert_eq!((new[1].ts, new[1].bytes_sent.unwrap()), (6 * S + 3, 13));
            e.shutdown(9 * S);
            assert!(drain(&rx).is_empty());
        }
    }

    #[test]
    fn late_real_start_matches_placeholder_flow_without_reopening_it() {
        let (e, rx) = engine_with(Filter::default(), true);
        let k = key("8.8.4.4:443", 50005);
        let pid = u32::MAX;
        e.on_net(ev(pid, NetOp::Connect, k, 0, 4 * S));
        e.tick(4 * S + PENDING_WAIT);
        let open = drain(&rx);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].attribution, Attribution::Exited);

        start(&e, pid, 3 * S);
        e.on_net(ev(pid, NetOp::Send, k, 17, 6 * S));
        e.on_net(ev(pid, NetOp::Disconnect, k, 0, 3 * S + 1));
        assert!(drain(&rx).is_empty());
        e.on_net(ev(pid, NetOp::Disconnect, k, 0, 6 * S + 1));
        let close = drain(&rx);
        assert_eq!(close.len(), 1);
        assert!(Arc::ptr_eq(&open[0].proc, &close[0].proc));
        assert_eq!(close[0].reason, Some(CloseReason::Disconnect));
        assert_eq!((close[0].ts, close[0].bytes_sent.unwrap()), (6 * S + 1, 17));

        e.on_net(ev(pid, NetOp::Connect, k, 0, 7 * S));
        let new = drain(&rx);
        assert_eq!(new.len(), 1);
        assert_eq!(new[0].proc.create_time, 3 * S);
        assert_eq!(new[0].attribution, Attribution::Exact);
    }

    #[test]
    fn pending_reused_pid_replaces_an_old_flow_without_a_disconnect() {
        let (e, rx) = engine_with(Filter::default(), true);
        let k = key("8.8.4.4:443", 50006);
        e.on_net(ev(300, NetOp::Connect, k, 0, 4 * S));
        e.on_net(ev(300, NetOp::Send, k, 23, 6 * S));
        e.on_net(ev(300, NetOp::Disconnect, k, 0, 6 * S + 1));
        e.on_process_stop(300, 3 * S, 5 * S, "old.exe");
        start(&e, 300, 3 * S);
        let old = drain(&rx);
        assert_eq!(old.len(), 2);
        assert_eq!(old[0].proc.create_time, 3 * S);
        assert_eq!(old[1].reason, Some(CloseReason::Gone));
        assert_eq!((old[1].ts, old[1].bytes_sent.unwrap()), (6 * S, 0));

        start(&e, 300, 5 * S + 1);
        let new = drain(&rx);
        assert_eq!(new.len(), 2);
        assert_eq!((new[0].ts, new[0].proc.create_time), (6 * S, 5 * S + 1));
        assert_eq!(new[1].reason, Some(CloseReason::Disconnect));
        assert_eq!((new[1].ts, new[1].bytes_sent.unwrap()), (6 * S + 1, 23));
    }

    #[test]
    fn pending_timeout_keeps_teardown_even_without_a_process_start() {
        let (e, rx) = engine_with(Filter::default(), true);
        let k = key("8.8.4.4:443", 50007);
        e.on_net(ev(u32::MAX, NetOp::Connect, k, 0, 4 * S));
        e.on_net(ev(u32::MAX, NetOp::Disconnect, k, 0, 5 * S));
        e.tick(4 * S + PENDING_WAIT);
        e.shutdown(9 * S);
        let records = drain(&rx);
        assert_eq!(records.len(), 2);
        assert_eq!(
            (records[0].ts, records[0].attribution),
            (4 * S, Attribution::Exited)
        );
        assert_eq!(
            (records[1].ts, records[1].reason),
            (5 * S, Some(CloseReason::Disconnect))
        );
    }

    #[test]
    fn poll_seeds_states_and_detects_gone() {
        let (e, rx) = engine(Filter::default());
        let row = TcpRow {
            local: "10.0.0.2:50010".parse().unwrap(),
            remote: "20.1.1.1:443".parse().unwrap(),
            state: ConnState::Established,
            pid: 100,
        };
        e.poll_ok(&[row], &[], 2 * S);
        let recs = drain(&rx);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].source, Source::Snapshot);
        let mut row2 = row;
        row2.state = ConnState::CloseWait;
        e.poll_ok(&[row2], &[], 3 * S);
        let recs = drain(&rx);
        assert_eq!(recs[0].kind, EventKind::State);
        assert_eq!(recs[0].state, ConnState::CloseWait);
        e.poll_ok(&[], &[], 4 * S);
        let recs = drain(&rx);
        assert_eq!(recs[0].kind, EventKind::Close);
        assert_eq!(recs[0].reason, Some(CloseReason::Gone));
    }

    #[test]
    fn teardown_rows_after_disconnect_are_not_reopened() {
        let (e, rx) = engine(Filter::default());
        let k = key("52.109.8.21:443", 50020);
        e.on_net(ev(100, NetOp::Connect, k, 0, 2 * S));
        e.on_net(ev(100, NetOp::Disconnect, k, 0, 3 * S));
        assert_eq!(drain(&rx).len(), 2);
        let lingering = TcpRow {
            local: k.local,
            remote: k.remote,
            state: ConnState::FinWait2,
            pid: 100,
        };
        // Well past the 5 s echo guard, the half-closed socket is still in the table.
        e.poll_ok(&[lingering], &[], 30 * S);
        assert!(
            drain(&rx).is_empty(),
            "FIN_WAIT2 echo must not resurrect the flow"
        );
        assert!(!e.has_unknown_rows(&[lingering], &[]));
        // A fresh ESTABLISHED row on the same tuple much later is a genuinely new connection.
        let reused = TcpRow {
            state: ConnState::Established,
            ..lingering
        };
        e.poll_ok(&[reused], &[], 60 * S);
        let recs = drain(&rx);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].kind, EventKind::Open);
    }

    fn row(k: FlowKey, state: ConnState, pid: u32) -> TcpRow {
        TcpRow {
            local: k.local,
            remote: k.remote,
            state,
            pid,
        }
    }

    #[test]
    fn etw_replaces_tuple_owner_without_counting_delayed_events_on_the_new_flow() {
        let (e, rx) = engine_with(Filter::default(), true);
        let k = key("198.18.0.17:80", 24351);
        e.on_net(ev(100, NetOp::Connect, k, 0, 2 * S));
        e.on_net(ev(100, NetOp::Send, k, 31, 3 * S));
        // The new owner's first observed event can be data if its Connect was lost.
        e.on_net(ev(200, NetOp::Send, k, 17, 5 * S));
        e.poll_ok(&[row(k, ConnState::Established, 100)], &[], 4 * S);
        e.on_net(ev(100, NetOp::Recv, k, 90, 4 * S));
        e.on_net(ev(100, NetOp::Disconnect, k, 0, 6 * S));
        e.on_net(ev(200, NetOp::Disconnect, k, 0, 7 * S));

        let records = drain(&rx);
        assert_eq!(records.len(), 4);
        let old_close = &records[1];
        assert_eq!(old_close.reason, Some(CloseReason::Gone));
        assert_eq!(
            (old_close.proc.pid, old_close.bytes_sent.unwrap()),
            (100, 31)
        );
        assert_eq!(records[2].kind, EventKind::Open);
        assert_eq!(records[2].proc.pid, 200);
        let new_close = &records[3];
        assert_eq!(new_close.reason, Some(CloseReason::Disconnect));
        assert_eq!(
            (
                new_close.proc.pid,
                new_close.bytes_sent.unwrap(),
                new_close.bytes_recv.unwrap(),
                new_close.ts
            ),
            (200, 17, 0, 7 * S)
        );
    }

    #[test]
    fn poll_or_etw_replaces_a_recycled_pid_on_the_same_tuple() {
        for polled in [false, true] {
            let (e, rx) = engine_with(Filter::default(), true);
            let k = key("198.18.0.17:80", 24352);
            let established = row(k, ConnState::Established, 100);
            e.on_net(ev(100, NetOp::Connect, k, 0, 2 * S));
            e.on_net(ev(100, NetOp::Send, k, 31, 3 * S));
            e.poll_ok(&[established], &[], 4 * S);
            e.on_process_start(Seed {
                pid: 100,
                ppid: 1,
                create_time: 5 * S,
                session_id: 1,
                name: "replacement.exe".into(),
                path: Default::default(),
                attribution: Attribution::Exact,
                exit_time: None,
            });
            let connect = ev(100, NetOp::Connect, k, 0, 6 * S);
            if polled {
                e.poll_ok(&[established], &[], 7 * S);
                let records = drain(&rx);
                assert_eq!(records.len(), 2, "only the old owner's open and close");
                assert_eq!(records[1].reason, Some(CloseReason::Gone));
                assert_eq!(
                    (records[1].proc.create_time, records[1].bytes_sent.unwrap()),
                    (S, 31)
                );
            }
            // Even before the poll's timestamp, ETW can still confirm the matching owner.
            e.on_net(connect);
            e.on_net(ev(100, NetOp::Disconnect, k, 0, 5 * S - 1));
            e.on_net(ev(100, NetOp::Disconnect, k, 0, 4 * S));
            e.on_net(ev(100, NetOp::Disconnect, k, 0, 8 * S));

            let records = drain(&rx);
            assert_eq!(records.len(), if polled { 2 } else { 4 });
            if !polled {
                assert_eq!(records[1].reason, Some(CloseReason::Gone));
                assert_eq!(
                    (records[1].proc.create_time, records[1].bytes_sent.unwrap()),
                    (S, 31)
                );
            }
            let new_records = &records[records.len() - 2..];
            assert_eq!(new_records[0].kind, EventKind::Open);
            assert_eq!(new_records[0].proc.create_time, 5 * S);
            assert_eq!(new_records[0].ts, connect.ts);
            assert_eq!(new_records[1].reason, Some(CloseReason::Disconnect));
            assert_eq!(
                (
                    new_records[1].proc.create_time,
                    new_records[1].bytes_sent.unwrap()
                ),
                (5 * S, 0)
            );
            assert_eq!(new_records[1].ts, 8 * S);
        }
    }

    #[test]
    fn ownerless_terminal_row_updates_state_without_replacing_owner() {
        let (e, rx) = engine(Filter::default());
        let k = key("198.18.0.17:80", 24353);
        e.poll_ok(&[row(k, ConnState::Established, 100)], &[], 2 * S);
        let replacement = row(k, ConnState::Established, 200);
        assert!(e.has_unknown_rows(&[replacement], &[]));
        e.poll_ok(&[replacement], &[], 3 * S);
        e.poll_ok(&[row(k, ConnState::TimeWait, 0)], &[], 4 * S);
        e.poll_ok(&[], &[], 5 * S);

        let records = drain(&rx);
        assert_eq!(records.len(), 5);
        assert_eq!(records[1].reason, Some(CloseReason::Gone));
        assert_eq!(records[1].proc.pid, 100);
        assert_eq!(records[2].kind, EventKind::Open);
        assert_eq!(records[2].proc.pid, 200);
        assert_eq!(records[3].kind, EventKind::State);
        assert_eq!(records[3].state, ConnState::TimeWait);
        assert_eq!(records[3].proc.pid, 200);
        assert_eq!(records[4].reason, Some(CloseReason::Gone));
        assert_eq!(records[4].proc.pid, 200);
    }

    #[test]
    fn etw_claims_socket_the_poll_saw_first() {
        // The self-test race: poll at t=6.0 s sees the socket, its ETW Connect (t=5.2 s) is
        // delivered at t=6.4 s.
        let (e, rx) = engine_with(Filter::default(), true);
        e.poll_ok(&[], &[], 2 * S); // initial snapshot (empty)
        let k = key("198.18.0.17:80", 24350);
        e.poll_ok(&[row(k, ConnState::Established, 100)], &[], 6 * S);
        assert!(
            drain(&rx).is_empty(),
            "poll-discovered socket is held for ETW confirmation"
        );
        e.on_net(ev(100, NetOp::Connect, k, 0, 5 * S + 2 * S / 10));
        e.on_net(ev(100, NetOp::Send, k, 56, 5 * S + 3 * S / 10));
        e.on_net(ev(100, NetOp::Recv, k, 928, 5 * S + 4 * S / 10));
        e.on_net(ev(100, NetOp::Disconnect, k, 0, 7 * S));
        let recs = drain(&rx);
        assert_eq!(recs.len(), 2, "exactly one open and one close");
        assert_eq!(recs[0].kind, EventKind::Open);
        assert_eq!(recs[0].source, Source::Etw);
        assert_eq!(
            recs[0].ts,
            5 * S + 2 * S / 10,
            "open carries the ETW start time"
        );
        assert_eq!(recs[0].direction, Direction::Outbound);
        assert_eq!(recs[1].kind, EventKind::Close);
        assert_eq!(recs[1].source, Source::Etw);
        assert_eq!(
            (recs[1].bytes_sent.unwrap(), recs[1].bytes_recv.unwrap()),
            (56, 928)
        );
        assert_eq!(recs[1].reason, Some(CloseReason::Disconnect));
    }

    #[test]
    fn etw_disconnect_wins_over_poll_disappearance() {
        let (e, rx) = engine_with(Filter::default(), true);
        e.poll_ok(&[], &[], 2 * S);
        let k = key("198.18.0.17:80", 30121);
        e.on_net(ev(100, NetOp::Connect, k, 0, 3 * S));
        e.poll_ok(&[row(k, ConnState::Established, 100)], &[], 3 * S + S / 4);
        // The socket is gone from the table before ETW delivered its last events.
        e.poll_ok(&[], &[], 3 * S + S / 2);
        e.on_net(ev(100, NetOp::Recv, k, 928, 3 * S + S / 10));
        e.on_net(ev(100, NetOp::Disconnect, k, 0, 3 * S + S / 5));
        let recs = drain(&rx);
        let close = recs
            .iter()
            .find(|r| r.kind == EventKind::Close)
            .expect("closed");
        assert_eq!(close.reason, Some(CloseReason::Disconnect));
        assert_eq!(close.bytes_recv.unwrap(), 928);
        assert_eq!(
            recs.iter().filter(|r| r.kind == EventKind::Close).count(),
            1
        );
    }

    #[test]
    fn vanished_flow_without_etw_close_is_gone_after_window() {
        let (e, rx) = engine_with(Filter::default(), true);
        e.poll_ok(&[], &[], 2 * S);
        let k = key("20.1.1.9:443", 50200);
        e.on_net(ev(100, NetOp::Connect, k, 0, 3 * S));
        e.poll_ok(&[row(k, ConnState::Established, 100)], &[], 4 * S);
        e.poll_ok(&[], &[], 5 * S);
        e.tick(6 * S);
        assert!(
            drain(&rx).iter().all(|r| r.kind != EventKind::Close),
            "held for ETW"
        );
        e.tick(5 * S + ETW_CONFIRM_WINDOW);
        let recs = drain(&rx);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].reason, Some(CloseReason::Gone));
        assert_eq!(
            recs[0].ts,
            5 * S,
            "close is stamped when it was first seen missing"
        );
    }

    #[test]
    fn unconfirmed_poll_flow_is_announced_after_window() {
        let (e, rx) = engine_with(Filter::default(), true);
        e.poll_ok(&[], &[], 2 * S);
        let k = key("20.1.1.1:443", 50100);
        let r = row(k, ConnState::Established, 100);
        e.poll_ok(&[r], &[], 10 * S);
        e.poll_ok(&[row(k, ConnState::CloseWait, 100)], &[], 11 * S);
        e.tick(12 * S);
        assert!(drain(&rx).is_empty(), "no state record before the open");
        e.tick(10 * S + ETW_CONFIRM_WINDOW);
        let recs = drain(&rx);
        assert_eq!(recs.len(), 1);
        assert_eq!(
            (recs[0].kind, recs[0].source),
            (EventKind::Open, Source::Poll)
        );
        assert_eq!(recs[0].state, ConnState::CloseWait);
    }

    #[test]
    fn provisional_flow_closing_early_emits_open_then_close() {
        let (e, rx) = engine_with(Filter::default(), true);
        e.poll_ok(&[], &[], 2 * S);
        let k = key("20.1.1.2:443", 50101);
        e.poll_ok(&[row(k, ConnState::Established, 100)], &[], 10 * S);
        // Gone from the table before its confirmation window ended, and ETW never spoke.
        e.poll_ok(&[], &[], 11 * S);
        assert!(drain(&rx).is_empty());
        // One housekeeping pass past both windows: the open must precede the close.
        e.tick(11 * S + ETW_CONFIRM_WINDOW);
        let recs = drain(&rx);
        let kinds: Vec<EventKind> = recs.iter().map(|r| r.kind).collect();
        assert_eq!(kinds, vec![EventKind::Open, EventKind::Close]);
        assert_eq!(recs[1].reason, Some(CloseReason::Gone));
    }

    #[test]
    fn snapshot_flows_promote_only_on_lifecycle_start() {
        let (e, rx) = engine_with(Filter::default(), true);
        let old = key("20.1.1.3:443", 50102);
        let fresh = key("20.1.1.4:443", 50103);
        e.poll_ok(
            &[
                row(old, ConnState::Established, 100),
                row(fresh, ConnState::Established, 100),
            ],
            &[],
            2 * S,
        );
        // Data on a pre-existing connection does not make it ETW-born ...
        e.on_net(ev(100, NetOp::Recv, old, 10, 2 * S + 1));
        // ... but a Connect proves the socket opened while monitoring was starting.
        e.on_net(ev(100, NetOp::Connect, fresh, 0, 2 * S - 1));
        e.tick(2 * S + ETW_CONFIRM_WINDOW);
        let recs = drain(&rx);
        let src = |k: FlowKey| recs.iter().find(|r| r.key == k).unwrap().source;
        assert_eq!(src(old), Source::Snapshot);
        assert_eq!(src(fresh), Source::Etw);
    }

    #[test]
    fn udp_flows_expire_when_idle() {
        let (e, rx) = engine(Filter::default());
        let k = FlowKey {
            proto: Proto::Udp,
            local: "10.0.0.2:60000".parse().unwrap(),
            remote: "1.1.1.1:443".parse().unwrap(),
        };
        e.on_net(ev(200, NetOp::Send, k, 1200, 2 * S));
        e.tick(30 * S);
        assert_eq!(drain(&rx).len(), 1);
        e.tick(70 * S);
        let recs = drain(&rx);
        assert_eq!(recs[0].reason, Some(CloseReason::Idle));
        assert_eq!(recs[0].bytes_sent.unwrap(), 1200);
    }

    #[test]
    fn grouped_view_aggregates_per_binary() {
        let (e, _rx) = engine(Filter::default());
        for (i, r) in ["1.1.1.1:443", "1.1.1.1:443", "9.9.9.9:443"]
            .iter()
            .enumerate()
        {
            let k = key(r, 51000 + i as u16);
            e.on_net(ev(100, NetOp::Connect, k, 0, 2 * S));
            e.on_net(ev(100, NetOp::Recv, k, 100, 2 * S + 1));
        }
        let s = e.snapshot(&opts());
        assert_eq!(s.rows.len(), 1);
        let r = &s.rows[0];
        assert_eq!(
            (r.total, r.active, r.unique_remotes, r.rx.unwrap()),
            (3, 3, 2, 300)
        );
        assert_eq!(r.top_remotes[0].ip, "1.1.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(r.top_remotes[0].stat.conns, 2);
    }

    fn opts() -> SnapshotOpts {
        SnapshotOpts {
            sort: SortKey::Activity,
            max_rows: 50,
            remotes_per_row: 5,
            dns_per_row: 5,
            live_limit: 50,
            changed_since: 0,
        }
    }
}
