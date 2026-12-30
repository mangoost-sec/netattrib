//! Process identity tracking with PID-reuse protection.
//!
//! A PID alone is not an identity: Windows recycles PIDs as soon as the last handle to an
//! exited process closes. Every process is therefore tracked as a *generation*
//! `(pid, create_time)`, and network events are bound to the generation that was alive at
//! the event's timestamp:
//!
//! ```text
//!   pid 4512:  [gen A: created t0 ........ exited t5]   [gen B: created t7 ......>
//!   event(pid 4512, t3) -> A        event(pid 4512, t8) -> B
//!   event(pid 4512, t6) -> neither (A dead, B not yet born) -> deferred, then "exited"
//! ```
//!
//! Generations come from the startup snapshot, ETW `Microsoft-Windows-Kernel-Process`
//! start/stop events, or (polling mode) a per-cycle snapshot. Exited generations are kept
//! for a grace period so late events still attribute correctly.

pub mod details;
pub mod enrich;
pub mod hash;
pub mod query;
pub mod restart_manager;
pub mod services;
pub mod signature;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, OnceLock, Weak};

use crate::filter::Filter;
use crate::model::Attribution;
use crate::util::{FileTime, TICKS_PER_MS, TICKS_PER_SEC};
#[cfg(not(test))]
use query as source;
use query::SnapEntry;
pub use query::UserInfo;
use signature::Verification;
#[cfg(test)]
use tests::source;

/// Only corroborated tail events on an existing tuple may outlive its owner.
const EXIT_GRACE: u64 = 500 * TICKS_PER_MS;
/// Coalesce unresolved observations only; a placeholder is never a real owner.
const PLACEHOLDER_REUSE: u64 = 500 * TICKS_PER_MS;
/// How long exited generations are retained once nothing references them.
const RETAIN_EXITED: u64 = 120 * TICKS_PER_SEC;

pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    /// Kernel creation time (FILETIME); 0 for the Idle/System pseudo-processes or unknown.
    pub create_time: FileTime,
    exit_time: AtomicU64,
    pub name: String,
    /// Full normalized DOS path; empty when it could not be determined.
    pub path: String,
    /// Aggregation key: lower-cased path, or lower-cased name when the path is unknown.
    pub key: std::ffi::OsString,
    pub native_path: std::path::PathBuf,
    pub session_id: u32,
    included: AtomicBool,
    pub attribution: Attribution,
    /// A fallback for a network observation, not a kernel process generation.
    pub(crate) placeholder: bool,
    /// Filled asynchronously by the enrichment worker: `Some(None)` = tried and denied.
    pub user: OnceLock<Option<UserInfo>>,
    pub sha256: OnceLock<Option<String>>,
    /// Authenticode status of the image (GUI only); `Some(None)` = the file could not be read.
    pub signature: OnceLock<Option<Verification>>,
}

impl Process {
    pub fn included(&self) -> bool {
        self.included.load(Ordering::Relaxed)
    }

    pub fn could_parent(&self, child_pid: u32, child_created: FileTime) -> bool {
        self.pid != child_pid
            && self.pid != 0
            && self.attribution != Attribution::Exited
            && child_created != 0
            && self.create_time <= child_created
            && self.exit_time().is_none_or(|exit| exit > child_created)
    }

    pub fn exit_time(&self) -> Option<FileTime> {
        match self.exit_time.load(Ordering::Relaxed) {
            0 => None,
            t => Some(t),
        }
    }

    pub fn mark_exited(&self, t: FileTime) {
        let _ = self
            .exit_time
            .compare_exchange(0, t.max(1), Ordering::Relaxed, Ordering::Relaxed);
    }

    pub fn is_alive(&self) -> bool {
        self.exit_time.load(Ordering::Relaxed) == 0
    }

    pub fn user_info(&self) -> Option<&UserInfo> {
        self.user.get().and_then(|u| u.as_ref())
    }

    pub fn sha256(&self) -> Option<&str> {
        self.sha256.get().and_then(|h| h.as_deref())
    }

    pub fn signature(&self) -> Option<&Verification> {
        self.signature.get().and_then(|s| s.as_ref())
    }
}

pub struct Seed {
    pub pid: u32,
    pub ppid: u32,
    pub create_time: FileTime,
    pub session_id: u32,
    pub name: std::ffi::OsString,
    pub path: std::ffi::OsString,
    pub attribution: Attribution,
    pub exit_time: Option<FileTime>,
}

pub struct ProcessTable {
    by_pid: HashMap<u32, Vec<Arc<Process>>>,
    // Reverse tree edges for non-direct matches. Weak references don't pin history.
    children: HashMap<u32, Vec<Weak<Process>>>,
    filter: Filter,
    enrich: SyncSender<Weak<Process>>,
}

fn file_name(path: &std::ffi::OsStr) -> std::ffi::OsString {
    std::path::Path::new(path)
        .file_name()
        .unwrap_or_default()
        .into()
}

impl ProcessTable {
    pub fn new(filter: Filter, enrich: SyncSender<Weak<Process>>) -> Self {
        ProcessTable {
            by_pid: HashMap::with_capacity(1024),
            children: HashMap::new(),
            filter,
            enrich,
        }
    }

    /// Usually parents come first. Reverse edges handle ties and late ETW starts.
    pub fn load_snapshot(&mut self, mut snap: Vec<SnapEntry>) {
        snap.sort_by_key(|e| e.create_time);
        for e in snap {
            let seed = seed_from_snapshot(&e);
            self.insert(seed);
        }
    }

    /// Polling-mode reconciliation: marks generations that vanished from the snapshot as
    /// exited and inserts new ones.
    pub fn reconcile(&mut self, snap: &[SnapEntry], now: FileTime) {
        let live: HashMap<u32, FileTime> = snap.iter().map(|e| (e.pid, e.create_time)).collect();
        for (pid, gens) in &self.by_pid {
            for g in gens.iter().filter(|g| g.is_alive()) {
                if g.create_time != 0 && live.get(pid) != Some(&g.create_time) {
                    g.mark_exited(now);
                }
            }
        }
        let mut fresh: Vec<&SnapEntry> = snap
            .iter()
            .filter(|e| {
                !self.by_pid.get(&e.pid).is_some_and(|gens| {
                    gens.iter()
                        .any(|g| !g.placeholder && g.create_time == e.create_time)
                })
            })
            .collect();
        fresh.sort_by_key(|e| e.create_time);
        for e in fresh {
            let seed = seed_from_snapshot(e);
            self.insert(seed);
        }
    }

    pub fn insert(&mut self, seed: Seed) -> Arc<Process> {
        let mut exit_time = seed.exit_time;
        if let Some(gens) = self.by_pid.get_mut(&seed.pid) {
            for (index, g) in gens.iter().enumerate().filter(|(_, g)| !g.placeholder) {
                match g.create_time.cmp(&seed.create_time) {
                    std::cmp::Ordering::Less => g.mark_exited(seed.create_time),
                    std::cmp::Ordering::Equal => {
                        if g.attribution == Attribution::Exited
                            && seed.attribution == Attribution::Exact
                        {
                            // Replace only the table entry. Published records and their
                            // closing tails retain the original Arc, key and confidence.
                            exit_time = g.exit_time().or(exit_time);
                            gens.remove(index);
                            break;
                        }
                        if let Some(t) = exit_time {
                            g.mark_exited(t);
                        }
                        return g.clone();
                    }
                    // A start may arrive after that of its successor.
                    std::cmp::Ordering::Greater => {
                        exit_time.get_or_insert(g.create_time);
                        break;
                    }
                }
            }
        }
        self.add(seed, exit_time, false)
    }

    fn add(&mut self, seed: Seed, exit_time: Option<FileTime>, placeholder: bool) -> Arc<Process> {
        let name_lc = crate::util::lower_os(&seed.name);
        let path_lc = crate::util::lower_os(&seed.path);
        // netattrib never reports itself (its own PTR lookups would only add noise).
        let reportable = seed.pid != std::process::id();
        let direct = reportable
            && self
                .filter
                .matches(seed.pid, seed.create_time, &seed.name, &seed.path);
        let dependent = reportable
            && !direct
            && self.filter.tree
            && seed.ppid != 0
            && seed.ppid != seed.pid
            && seed.create_time != 0;
        let included =
            direct || (dependent && self.parent_included(seed.ppid, seed.pid, seed.create_time));
        let key = if path_lc.is_empty() { name_lc } else { path_lc };
        let p = Arc::new(Process {
            pid: seed.pid,
            ppid: seed.ppid,
            create_time: seed.create_time,
            exit_time: AtomicU64::new(exit_time.unwrap_or(0)),
            name: seed.name.to_string_lossy().into_owned(),
            path: seed.path.to_string_lossy().into_owned(),
            native_path: seed.path.into(),
            key,
            session_id: seed.session_id,
            included: AtomicBool::new(included),
            attribution: seed.attribution,
            placeholder,
            user: OnceLock::new(),
            sha256: OnceLock::new(),
            signature: OnceLock::new(),
        });
        let gens = self.by_pid.entry(p.pid).or_default();
        let pos = gens.partition_point(|g| g.create_time <= p.create_time);
        gens.insert(pos, p.clone());
        if included {
            enrich::submit(&self.enrich, &p);
        }
        if dependent {
            self.children
                .entry(p.ppid)
                .or_default()
                .push(Arc::downgrade(&p));
        }
        if !placeholder {
            self.refresh_children(&p);
        }
        p
    }

    fn find_exact(&self, pid: u32, create_time: FileTime) -> Option<Arc<Process>> {
        self.by_pid
            .get(&pid)?
            .iter()
            .find(|g| !g.placeholder && g.create_time == create_time)
            .cloned()
    }

    fn parent_included(&self, ppid: u32, pid: u32, created: FileTime) -> bool {
        self.generation_at(ppid, created)
            .is_some_and(|parent| parent.could_parent(pid, created) && parent.included())
    }

    /// A late start can settle a whole subtree. Only propagate changes, so even
    /// cyclic equal-time PPIDs terminate. Direct matches never depend on an edge.
    fn refresh_children(&self, parent: &Arc<Process>) {
        if !self.children.contains_key(&parent.pid) {
            return;
        }
        let mut work = vec![parent.clone()];
        while let Some(p) = work.pop() {
            let Some(edges) = self.children.get(&p.pid) else {
                continue;
            };
            for child in edges.iter().filter_map(Weak::upgrade) {
                if child.create_time < p.create_time {
                    continue;
                }
                let included = self.parent_included(child.ppid, child.pid, child.create_time);
                if child.included.swap(included, Ordering::Relaxed) != included {
                    if included {
                        enrich::submit(&self.enrich, &child);
                    }
                    work.push(child);
                }
            }
        }
    }

    /// Don't buffer traffic for a definitively excluded chain. Walk only
    /// non-matches; bound the walk in case equal creation times form a cycle.
    pub fn awaiting_start<'a>(&'a self, mut p: &'a Process) -> bool {
        for _ in 0..=self.by_pid.len() {
            if p.included() || p.placeholder || p.pid == std::process::id() {
                return false;
            }
            if p.attribution == Attribution::Exited {
                return true;
            }
            if !self.filter.tree || p.ppid == 0 || p.ppid == p.pid || p.create_time == 0 {
                return false;
            }
            let Some(parent) = self.generation_at(p.ppid, p.create_time) else {
                return true;
            };
            if !parent.could_parent(p.pid, p.create_time) {
                return true;
            }
            p = parent;
        }
        false
    }

    /// A different PID's start can settle a tree edge, but must not release
    /// queued events against a short stop-only name before the full start.
    pub fn ready_after_start(&self, pid: u32, ts: FileTime) -> bool {
        self.lookup(pid, ts)
            .is_some_and(|p| p.attribution != Attribution::Exited && !self.awaiting_start(&p))
    }

    pub fn tree(&self) -> bool {
        self.filter.tree
    }

    pub fn on_exit(&mut self, pid: u32, create_time: FileTime, ts: FileTime, short_name: &str) {
        if let Some(p) = self.find_exact(pid, create_time) {
            p.mark_exited(ts);
            self.refresh_children(&p);
            return;
        }
        // Started before monitoring and missed by the snapshot race: record what the stop
        // event tells us so in-flight events still get a name.
        self.insert(Seed {
            pid,
            ppid: 0,
            create_time,
            session_id: 0,
            name: short_name.into(),
            path: Default::default(),
            attribution: Attribution::Exited,
            exit_time: Some(ts),
        });
    }

    /// Select the newest eligible start *before* checking its end. Never resurrect
    /// an older generation in the gap between a stop and the next start.
    fn generation_at(&self, pid: u32, ts: FileTime) -> Option<&Arc<Process>> {
        self.by_pid
            .get(&pid)?
            .iter()
            .rev()
            .find(|g| !g.placeholder && g.create_time <= ts)
    }

    pub fn lookup(&self, pid: u32, ts: FileTime) -> Option<Arc<Process>> {
        self.generation_at(pid, ts)
            .filter(|g| g.exit_time().is_none_or(|exit| ts < exit))
            .cloned()
    }

    /// Only for an already-bound flow, never a new owner or lifecycle start.
    pub fn is_tail(&self, bound: &Arc<Process>, ts: FileTime) -> bool {
        bound
            .exit_time()
            .is_some_and(|exit| ts >= exit && ts - exit <= EXIT_GRACE)
            && self
                .generation_at(bound.pid, ts)
                .is_some_and(|g| !bound.placeholder && g.create_time == bound.create_time)
    }

    /// Insertion may deduplicate to an already exited generation, or retire the
    /// inserted generation immediately if a newer one was known first.
    fn bind_inferred(&mut self, seed: Seed, ts: FileTime) -> Arc<Process> {
        let pid = seed.pid;
        self.insert(seed);
        self.lookup(pid, ts)
            .unwrap_or_else(|| self.placeholder(pid, ts))
    }

    /// Lookup, falling back to an on-demand query that still refuses to bind an event to a
    /// process created *after* it (the PID-reuse race).
    pub fn resolve(&mut self, pid: u32, ts: FileTime) -> Arc<Process> {
        if let Some(p) = self.lookup(pid, ts) {
            return p;
        }
        if let Some(h) = source::open_limited(pid) {
            if let Some(ct) = source::create_time_of(&h) {
                if ct <= ts {
                    let path = source::image_path(pid, Some(&h)).unwrap_or_default();
                    let name = if path.is_empty() {
                        format!("pid{}", pid).into()
                    } else {
                        file_name(&path)
                    };
                    let ppid = source::snapshot()
                        .ok()
                        .and_then(|s| {
                            s.into_iter()
                                .find(|e| e.pid == pid && e.create_time == ct)
                                .map(|e| e.ppid)
                        })
                        .unwrap_or(0);
                    return self.bind_inferred(
                        Seed {
                            pid,
                            ppid,
                            create_time: ct,
                            session_id: 0,
                            name,
                            path,
                            attribution: Attribution::Inferred,
                            exit_time: None,
                        },
                        ts,
                    );
                }
            }
        } else if let Ok(snap) = source::snapshot() {
            // Handle denied (protected / other session): the snapshot still has creation time.
            if let Some(e) = snap.iter().find(|e| e.pid == pid && e.create_time <= ts) {
                let mut seed = seed_from_snapshot(e);
                seed.attribution = Attribution::Inferred;
                return self.bind_inferred(seed, ts);
            }
        }
        // Owner is gone (or the PID now belongs to a younger process): placeholder.
        self.placeholder(pid, ts)
    }

    fn placeholder(&mut self, pid: u32, ts: FileTime) -> Arc<Process> {
        if let Some(p) = self.by_pid.get(&pid).and_then(|gens| {
            gens.iter().rev().find(|g| {
                g.placeholder
                    && g.exit_time()
                        .is_some_and(|exit| ts >= exit && ts - exit <= PLACEHOLDER_REUSE)
            })
        }) {
            return p.clone();
        }
        self.add(
            Seed {
                pid,
                ppid: 0,
                create_time: ts.saturating_sub(1),
                session_id: 0,
                name: "<exited>".into(),
                path: Default::default(),
                attribution: Attribution::Exited,
                exit_time: Some(ts),
            },
            Some(ts.max(1)),
            true,
        )
    }

    /// Drops exited generations that are old and no longer referenced by any flow.
    pub fn gc(&mut self, now: FileTime) {
        self.by_pid.retain(|_, gens| {
            gens.retain(|g| match g.exit_time() {
                Some(t) => now.saturating_sub(t) < RETAIN_EXITED || Arc::strong_count(g) > 1,
                None => true,
            });
            !gens.is_empty()
        });
        self.children.retain(|_, edges| {
            edges.retain(|child| child.strong_count() != 0);
            !edges.is_empty()
        });
    }

    /// Includes retained exited generations so the GUI can resolve historical parents.
    pub fn generations(&self) -> Vec<Arc<Process>> {
        self.by_pid.values().flatten().cloned().collect()
    }

    pub fn alive_count(&self) -> usize {
        self.by_pid
            .values()
            .filter(|g| g.iter().any(|p| p.is_alive()))
            .count()
    }
}

fn seed_from_snapshot(e: &SnapEntry) -> Seed {
    let (name, path) = match e.pid {
        0 => ("System Idle Process".into(), Default::default()),
        4 => ("System".into(), Default::default()),
        pid => {
            // Never retry by PID: it may already refer to a replacement process.
            let path = source::open_limited(pid)
                .filter(|h| e.create_time != 0 && source::create_time_of(h) == Some(e.create_time))
                .and_then(|h| source::image_path_win32(&h))
                .filter(|p| std::path::Path::new(p).is_absolute())
                .unwrap_or_default();
            let name = if e.name.is_empty() {
                file_name(&path)
            } else {
                e.name.clone()
            };
            (name, path)
        }
    };
    Seed {
        pid: e.pid,
        ppid: e.ppid,
        create_time: e.create_time,
        session_id: e.session_id,
        name,
        path,
        attribution: Attribution::Exact,
        exit_time: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    #[test]
    fn pr3_stalled_enrichment_does_not_retain_generations() {
        let (tx, _rx) = sync_channel(32);
        let mut t = ProcessTable::new(Filter::default(), tx);
        let p = t.insert(seed(100, 1, "gone.exe"));
        p.mark_exited(2);
        let weak = Arc::downgrade(&p);
        drop(p);
        t.gc(200 * TICKS_PER_SEC);
        assert!(weak.upgrade().is_none());
    }
    #[test]
    fn pr5_question_mark_one_source_character() {
        for (pattern, expected) in [("?.exe", true), ("??.exe", false)] {
            let mut t = ProcessTable::new(
                Filter::new(&[pattern.into()], &[], &[], false),
                sync_channel(1).0,
            );
            assert_eq!(t.insert(seed(1, 2, "İ.exe")).included(), expected);
        }
    }
    pub(super) mod source {
        use super::*;
        use std::cell::{Cell, RefCell};

        thread_local! {
            pub static HANDLE: Cell<Option<Option<FileTime>>> = const { Cell::new(None) };
            pub static SNAP: RefCell<Vec<SnapEntry>> = const { RefCell::new(Vec::new()) };
            pub static WIN32_FAILS: Cell<bool> = const { Cell::new(false) };
            pub static PID_CALLS: Cell<u32> = const { Cell::new(0) };
        }

        pub fn open_limited(_: u32) -> Option<Option<FileTime>> {
            HANDLE.get()
        }
        pub fn create_time_of(h: &Option<FileTime>) -> Option<FileTime> {
            *h
        }
        pub fn snapshot() -> std::io::Result<Vec<SnapEntry>> {
            Ok(SNAP.with_borrow(Clone::clone))
        }
        pub fn image_path_win32(_: &Option<FileTime>) -> Option<std::ffi::OsString> {
            (!WIN32_FAILS.get()).then(|| r"C:\A.exe".into())
        }
        pub fn image_path_nt(_: u32) -> Option<std::ffi::OsString> {
            PID_CALLS.set(PID_CALLS.get() + 1);
            Some(r"C:\other\B.exe".into())
        }
        pub fn image_path(pid: u32, h: Option<&Option<FileTime>>) -> Option<std::ffi::OsString> {
            h.and_then(image_path_win32).or_else(|| image_path_nt(pid))
        }
    }

    fn entry(ct: u64) -> SnapEntry {
        SnapEntry {
            pid: 333,
            ppid: 1,
            create_time: ct,
            session_id: 1,
            name: "A.exe".into(),
        }
    }

    #[test]
    fn rejected_snapshot_handle_never_queries_by_pid() {
        for (expected, handle) in [
            (1, Some(Some(8))),
            (1, Some(None)),
            (1, None),
            (0, Some(Some(0))),
        ] {
            source::HANDLE.set(handle);
            source::PID_CALLS.set(0);
            let f = Filter::new(&[], &[r"C:\other\B.exe".into()], &[], false);
            let mut t = ProcessTable::new(f, sync_channel(32).0);
            let p = t.insert(seed_from_snapshot(&entry(expected)));
            assert_eq!(source::PID_CALLS.get(), 0);
            assert_eq!(
                (&*p.name, &*p.path, &*p.key, p.included()),
                ("A.exe", "", std::ffi::OsStr::new("a.exe"), false)
            );
        }
        source::HANDLE.set(Some(Some(1)));
        assert_eq!(seed_from_snapshot(&entry(1)).path, r"C:\A.exe");
        source::WIN32_FAILS.set(true);
        assert!(seed_from_snapshot(&entry(1)).path.is_empty());
        source::WIN32_FAILS.set(false);
        assert_eq!(source::PID_CALLS.get(), 0);
    }

    #[test]
    fn on_demand_requires_containment_even_after_deduplication() {
        let ts = 4 * TICKS_PER_SEC;
        for handle in [true, false] {
            for (ct, exit) in [(ts + 1, None), (ts - 1, Some(ts)), (ts, None)] {
                let mut t = ProcessTable::new(Filter::default(), sync_channel(32).0);
                source::HANDLE.set(handle.then_some(Some(ct)));
                source::SNAP.set(vec![entry(ct)]);
                if let Some(end) = exit {
                    t.on_exit(333, ct, end, "A.exe");
                }
                assert_eq!(
                    t.resolve(333, ts).placeholder,
                    ct != ts,
                    "handle={handle}, ct={ct}"
                );
            }
        }
    }

    fn seed(pid: u32, ct: FileTime, name: &str) -> Seed {
        Seed {
            pid,
            ppid: 0,
            create_time: ct,
            session_id: 1,
            name: name.into(),
            path: format!("C:\\bin\\{}", name).into(),
            attribution: Attribution::Exact,
            exit_time: None,
        }
    }

    #[test]
    fn pid_reuse_is_resolved_by_generation() {
        let (tx, _rx) = sync_channel(32);
        let mut t = ProcessTable::new(Filter::default(), tx);
        let s = TICKS_PER_SEC;
        t.insert(seed(4512, 10 * s, "winword.exe"));
        t.on_exit(4512, 10 * s, 20 * s, "WINWORD.EXE");
        t.insert(seed(4512, 30 * s, "evil.exe"));

        assert_eq!(t.lookup(4512, 15 * s).unwrap().name, "winword.exe");
        // Retention and already-bound tail handling do not permit fresh bindings.
        assert!(t.lookup(4512, 20 * s).is_none());
        assert!(t.lookup(4512, 20 * s + 100 * TICKS_PER_MS).is_none());
        // Between death and rebirth nobody owns the PID.
        assert!(t.lookup(4512, 25 * s).is_none());
        assert_eq!(t.lookup(4512, 31 * s).unwrap().name, "evil.exe");
    }

    #[test]
    fn new_generation_retires_old_one() {
        let (tx, _rx) = sync_channel(32);
        let mut t = ProcessTable::new(Filter::default(), tx);
        let a = t.insert(seed(100, 1, "a.exe"));
        let b = t.insert(seed(100, 50, "b.exe"));
        assert!(!a.is_alive());
        assert!(b.is_alive());
    }

    #[test]
    fn late_real_start_supersedes_placeholder_even_on_timestamp_collision() {
        let (tx, _rx) = sync_channel(32);
        let s = TICKS_PER_SEC;
        for created in [s, 2 * s - 1] {
            let mut t = ProcessTable::new(Filter::default(), tx.clone());
            let fallback = t.placeholder(100, 2 * s);
            assert!(t.lookup(100, 2 * s).is_none());
            let real = t.insert(seed(100, created, "real.exe"));
            assert!(!Arc::ptr_eq(&fallback, &real));
            assert!(Arc::ptr_eq(&t.lookup(100, 2 * s).unwrap(), &real));
            assert!(real.is_alive());

            t.on_exit(100, created, 3 * s, "real.exe");
            assert_eq!(real.exit_time(), Some(3 * s));
            assert_eq!(fallback.exit_time(), Some(2 * s));
        }
    }

    #[test]
    fn late_older_start_is_retired_by_the_known_successor() {
        let (tx, _rx) = sync_channel(32);
        let mut t = ProcessTable::new(Filter::default(), tx);
        let s = TICKS_PER_SEC;
        let newer = t.insert(seed(100, 5 * s, "new.exe"));
        let older = t.insert(seed(100, s, "old.exe"));
        assert_eq!(older.exit_time(), Some(5 * s));
        assert!(Arc::ptr_eq(&t.lookup(100, 2 * s).unwrap(), &older));
        assert!(Arc::ptr_eq(&t.lookup(100, 6 * s).unwrap(), &newer));
    }

    #[test]
    fn tree_inheritance_respects_parent_age() {
        let (tx, _rx) = sync_channel(32);
        let f = Filter::new(&["winword.exe".into()], &[], &[], true);
        let mut t = ProcessTable::new(f, tx);
        let parent = t.insert(seed(10, 100, "winword.exe"));
        assert!(parent.included());
        let mut child = seed(11, 200, "splwow64.exe");
        child.ppid = 10;
        assert!(t.insert(child).included());
        // A process claiming PPID 10 but created *before* winword (recycled PPID) is not a child.
        let mut impostor = seed(12, 50, "other.exe");
        impostor.ppid = 10;
        assert!(!t.insert(impostor).included());
    }

    #[test]
    fn gc_keeps_referenced_generations() {
        // No enrichment consumer: queued Arcs would otherwise count as references.
        let (tx, rx) = sync_channel(32);
        drop(rx);
        let mut t = ProcessTable::new(Filter::default(), tx);
        let held = t.insert(seed(1, 1, "a.exe"));
        held.mark_exited(2);
        t.insert(seed(2, 1, "b.exe")).mark_exited(2);
        t.gc(RETAIN_EXITED * 2);
        assert!(t.by_pid.contains_key(&1));
        assert!(!t.by_pid.contains_key(&2));
        drop(held);
    }
}
