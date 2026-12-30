//! Background enrichment: process owner (token SID + account), and optionally the image's
//! hash and Authenticode signature.
//!
//! Runs off the capture path because `LookupAccountSidW` can block on a domain controller,
//! and hashing and signature checks read whole binaries. File work runs on a second thread,
//! so a large binary never delays the account lookups the GUI's User/System scope needs.
//! Results land in the process's `OnceLock` slots and are picked up by the output layer and
//! the GUI when they next read them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};

use super::hash::Sha256Provider;
use super::query::{self, UserInfo};
use super::signature::{self, Verification};
use super::Process;

const SYSTEM_SID: &str = "S-1-5-18";

pub static SKIPPED: AtomicU64 = AtomicU64::new(0);
fn unavailable(p: &Process) {
    SKIPPED.fetch_add(1, Ordering::Relaxed);
    let _ = p.signature.set(None);
    let _ = p.sha256.set(None);
}
pub(super) fn submit(tx: &SyncSender<Weak<Process>>, p: &Arc<Process>) {
    if tx.try_send(Arc::downgrade(p)).is_err() {
        let _ = p.user.set(None);
        unavailable(p);
    }
}

/// `hash`: SHA-256 of every image (`--hash`). `verify`: Authenticode status (the GUI).
pub fn spawn(rx: Receiver<Weak<Process>>, hash: bool, verify: bool) {
    let files = (hash || verify).then(|| {
        let (tx, files_rx) = sync_channel(1024);
        if let Err(e) = std::thread::Builder::new()
            .name("enrich-files".into())
            .spawn(move || run_files(files_rx, hash, verify))
        {
            crate::note(format!("warning: file enrichment disabled: {e}"));
        }
        tx
    });
    if let Err(e) = std::thread::Builder::new()
        .name("enrich".into())
        .spawn(move || run(rx, files))
    {
        crate::note(format!("warning: enrichment disabled: {e}"));
    }
}

fn run(rx: Receiver<Weak<Process>>, files: Option<SyncSender<Weak<Process>>>) {
    let mut accounts: query::Accounts = HashMap::new();
    while let Ok(job) = rx.recv() {
        let Some(p) = job.upgrade() else {
            continue;
        };
        let user = resolve_user(&p, &mut accounts);
        let _ = p.user.set(user);
        if let Some(tx) = &files {
            if tx.try_send(job).is_err() {
                unavailable(&p);
            }
        }
    }
}

/// Per image path (lower-cased): the file's `(len, mtime)` when the result was computed, so a
/// binary replaced in place (an update) is checked again.
type FileCache<T> = HashMap<std::ffi::OsString, (u64, SystemTime, Instant, T)>;

fn run_files(rx: Receiver<Weak<Process>>, hash: bool, verify: bool) {
    let provider = if hash { Sha256Provider::open() } else { None };
    let mut hashes: FileCache<Option<String>> = HashMap::new();
    let mut signatures: FileCache<Option<Verification>> = HashMap::new();
    while let Ok(first) = rx.recv() {
        // Coalesce a bounded burst. Only weak references wait behind a slow file.
        let mut batch: HashMap<std::path::PathBuf, Vec<Weak<Process>>> = HashMap::new();
        for job in std::iter::once(first).chain(rx.try_iter().take(1023)) {
            if let Some(p) = job.upgrade() {
                batch.entry(p.native_path.clone()).or_default().push(job);
            }
        }
        for jobs in batch.into_values() {
            let Some(p) = jobs.iter().find_map(Weak::upgrade) else {
                continue;
            };
            if verify {
                let sig = cached(&p, &mut signatures, |path| {
                    let v = signature::verify(path);
                    (v.status() != "unavailable").then_some(v)
                });
                let sig = Some(sig.unwrap_or(Verification(Ok(signature::Signature::Unavailable))));
                for target in jobs.iter().filter_map(Weak::upgrade) {
                    let _ = target.signature.set(sig.clone());
                }
            }
            if hash {
                let digest = provider
                    .as_ref()
                    .and_then(|prov| cached(&p, &mut hashes, |path| prov.hash_file(path).ok()));
                for target in jobs.iter().filter_map(Weak::upgrade) {
                    let _ = target.sha256.set(digest.clone());
                }
            }
        }
    }
}

pub(super) fn trim_cache<K: Clone + Ord + std::hash::Hash, T>(
    cache: &mut HashMap<K, T>,
    deadline: impl Fn(&T) -> Instant,
) {
    const MAX: usize = 4096;
    if cache.len() < MAX {
        return;
    }
    let now = Instant::now();
    cache.retain(|_, v| deadline(v) > now);
    if cache.len() >= MAX {
        let mut items: Vec<_> = cache
            .iter()
            .map(|(k, v)| (deadline(v), k.clone()))
            .collect();
        items.sort_unstable();
        for (_, k) in items.into_iter().take(MAX / 4) {
            cache.remove(&k);
        }
    }
}

fn cached<T: Clone>(
    p: &Process,
    cache: &mut FileCache<Option<T>>,
    compute: impl FnOnce(&std::path::Path) -> Option<T>,
) -> Option<T> {
    if !p.native_path.is_absolute() {
        return None;
    }
    let meta = std::fs::metadata(&p.native_path).ok()?;
    let (len, mtime) = (meta.len(), meta.modified().ok()?);
    if let Some((l, m, until, v)) = cache.get(&p.key) {
        if *l == len && *m == mtime && *until > Instant::now() {
            return v.clone();
        }
    }
    let v = Some(compute(&p.native_path)?);
    trim_cache(cache, |v| v.2);
    cache.insert(
        p.key.clone(),
        (
            len,
            mtime,
            Instant::now() + Duration::from_secs(900),
            v.clone(),
        ),
    );
    v
}

fn resolve_user(p: &Process, accounts: &mut query::Accounts) -> Option<UserInfo> {
    if p.pid == 0 || p.pid == 4 {
        return Some(UserInfo {
            sid: SYSTEM_SID.into(),
            account: Some("NT AUTHORITY\\SYSTEM".into()),
        });
    }
    if !p.is_alive() {
        return None;
    }
    let h = query::open_limited(p.pid)?;
    // Never read the token of a different instance that recycled the PID.
    if p.create_time != 0 && query::create_time_of(&h) != Some(p.create_time) {
        return None;
    }
    query::token_user(&h, accounts)
}

#[test]
fn pr2b_no_cwd_image_enrichment() {
    use super::{ProcessTable, Seed};
    let mut t = ProcessTable::new(Default::default(), sync_channel(1024).0);
    let p = t.insert(Seed {
        pid: 42,
        ppid: 0,
        create_time: 1,
        session_id: 0,
        name: "app.exe".into(),
        path: "Cargo.toml".into(),
        attribution: crate::model::Attribution::Exact,
        exit_time: None,
    });
    assert_eq!(cached(&p, &mut HashMap::new(), |_| Some(1)), None);
}
#[test]
fn pr4_transient_file_not_permanent() {
    use super::{ProcessTable, Seed};
    let mut t = ProcessTable::new(Default::default(), sync_channel(1).0);
    let p = t.insert(Seed {
        pid: 42,
        ppid: 0,
        create_time: 1,
        session_id: 0,
        name: "app.exe".into(),
        path: std::env::current_exe().unwrap().into_os_string(),
        attribution: crate::model::Attribution::Exact,
        exit_time: None,
    });
    let mut cache = HashMap::new();
    assert_eq!(cached(&p, &mut cache, |_| None), None);
    assert_eq!(cached(&p, &mut cache, |_| Some(42)), Some(42));
}

#[test]
fn pr3_cache_capacity_and_age() {
    let mut c: HashMap<_, _> = (0..4096)
        .map(|i| (i.to_string(), Instant::now() + Duration::from_secs(60)))
        .collect();
    trim_cache(&mut c, |d| *d);
    assert!(c.len() < 4096);
    for i in 0..4096 {
        c.insert(i.to_string(), Instant::now());
    }
    trim_cache(&mut c, |d| *d);
    assert!(c.is_empty());
}
