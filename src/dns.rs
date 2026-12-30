//! Remote address -> domain name resolution that never blocks the capture loop.
//!
//! Two sources, in order of preference:
//! 1. **Passive (DNS-Client ETW)**: the name the application itself asked for, captured from
//!    `Microsoft-Windows-DNS-Client` event 3008 and keyed by `(ip, pid)`. This is what you
//!    want for CDN-fronted services where PTR records are meaningless.
//! 2. **Active PTR**: `GetNameInfoW(NI_NAMEREQD)` on a small worker pool fed by a bounded
//!    queue. Lookups are de-duplicated while in flight and cached with positive/negative TTLs.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Networking::WinSock::{
    GetNameInfoW, WSACleanup, WSAStartup, NI_NAMEREQD, SOCKADDR, WSADATA,
};

use crate::console::capture_lock;
use crate::model::skip_rdns;
use crate::util::from_wide;

const PASSIVE_TTL: Duration = Duration::from_secs(3600);
const PTR_POSITIVE_TTL: Duration = Duration::from_secs(3600);
const PTR_NEGATIVE_TTL: Duration = Duration::from_secs(600);
const MAX_ENTRIES: usize = 100_000;
const QUEUE_DEPTH: usize = 4096;
const NAMES_PER_IP: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainSource {
    DnsClient,
    IpHint,
    Ptr,
}

impl DomainSource {
    pub fn label(&self) -> &'static str {
        match self {
            DomainSource::DnsClient => "dns-client",
            DomainSource::IpHint => "dns-ip-hint",
            DomainSource::Ptr => "ptr",
        }
    }
}

pub type Evidence = (Arc<str>, DomainSource);
struct Observation {
    pid: u32,
    created: u64,
    ts: u64,
    name: Arc<str>,
    expires: Instant,
}
struct PassiveEntry {
    names: Vec<Observation>,
    expires: Instant,
}

struct PtrEntry {
    name: Option<Arc<str>>,
    expires: Instant,
}

#[derive(Default)]
pub struct DnsStats {
    pub passive_answers: AtomicU64,
    pub ptr_lookups: AtomicU64,
    pub ptr_errors: AtomicU64,
    pub ptr_negative: AtomicU64,
    pub forced: AtomicU64,
    pub ptr_hits: AtomicU64,
    pub ptr_dropped: AtomicU64,
}

pub struct Dns {
    passive: Mutex<HashMap<IpAddr, PassiveEntry>>,
    ptr: Mutex<HashMap<IpAddr, PtrEntry>>,
    inflight: Mutex<HashSet<IpAddr>>,
    queue: Option<SyncSender<IpAddr>>,
    pub stats: DnsStats,
}

impl Dns {
    pub fn ptr_enabled(&self) -> bool {
        self.queue.is_some()
    }
    pub fn new(rdns: bool, workers: usize) -> Arc<Self> {
        Self::with_startup(rdns, workers, winsock_init)
    }
    fn with_startup(rdns: bool, workers: usize, start: impl FnOnce() -> i32) -> Arc<Self> {
        let winsock = rdns.then(start).and_then(|code| {
            if code == 0 {
                Some(Arc::new(Winsock))
            } else {
                crate::note(format!("warning: WSAStartup failed ({code}); PTR disabled"));
                None
            }
        });
        let (queue, rx) = if winsock.is_some() {
            let (tx, rx) = sync_channel::<IpAddr>(QUEUE_DEPTH);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let dns = Arc::new(Dns {
            passive: Mutex::new(HashMap::new()),
            ptr: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashSet::new()),
            queue,
            stats: DnsStats::default(),
        });
        if let (Some(rx), Some(winsock)) = (rx, winsock) {
            let rx = Arc::new(Mutex::new(rx));
            for i in 0..workers.max(1) {
                let guard = winsock.clone();
                let (dns, rx) = (Arc::downgrade(&dns), rx.clone());
                if let Err(e) = std::thread::Builder::new()
                    .name(format!("rdns-{}", i))
                    .spawn(move || ptr_worker(dns, rx, guard))
                {
                    crate::note(format!("warning: PTR worker unavailable: {e}"));
                    if i == 0 {
                        return Self::new(false, 0);
                    }
                    break;
                }
            }
        }
        dns
    }

    #[cfg(test)]
    pub fn observe_answer(&self, pid: u32, name: &str, addrs: &[IpAddr]) -> bool {
        self.observe(pid, 1, 1, name, addrs)
    }
    pub fn observe(&self, pid: u32, created: u64, ts: u64, name: &str, addrs: &[IpAddr]) -> bool {
        if addrs.is_empty() {
            return true;
        }
        let name: Arc<str> = Arc::from(name.trim_end_matches('.').to_lowercase());
        let expires = Instant::now() + PASSIVE_TTL;
        let Some(mut map) = capture_lock(self.passive.lock()) else {
            return false;
        };
        for ip in addrs {
            let e = map.entry(*ip).or_insert_with(|| PassiveEntry {
                names: Vec::new(),
                expires,
            });
            let now = Instant::now();
            if e.expires <= now {
                e.names.clear();
            }
            e.expires = expires;
            e.names.retain(|n| {
                n.expires > now
                    && !(n.pid == pid && n.created == created && n.name == name && n.ts <= ts)
            });
            e.names.insert(
                0,
                Observation {
                    pid,
                    created,
                    ts,
                    name: name.clone(),
                    expires,
                },
            );
            e.names.sort_by_key(|n| std::cmp::Reverse(n.ts));
            e.names.truncate(NAMES_PER_IP);
        }
        self.stats.passive_answers.fetch_add(1, Ordering::Relaxed);
        if map.len() > MAX_ENTRIES {
            evict(&mut map, |e| e.expires);
        }
        true
    }

    /// Select only evidence available by the observation time. A PID without
    /// generation evidence cannot support an own-instance claim.
    pub fn evidence(&self, ip: IpAddr, pid: u32, created: u64, ts: u64) -> Option<Evidence> {
        let now = Instant::now();
        let map = capture_lock(self.passive.lock())?;
        let matches = map
            .get(&ip)?
            .names
            .iter()
            .filter(|n| n.expires > now && n.ts <= ts);
        let own = |n: &Observation| created != 0 && n.pid == pid && n.created == created;
        let hit = matches.rev().max_by_key(|n| (own(n), n.ts))?;
        Some((
            hit.name.clone(),
            if own(hit) {
                DomainSource::DnsClient
            } else {
                DomainSource::IpHint
            },
        ))
    }
    #[cfg(test)]
    pub fn lookup(&self, ip: IpAddr, pid: u32) -> Option<Evidence> {
        self.evidence(ip, pid, 1, u64::MAX)
    }

    pub fn domain(&self, ip: IpAddr, passive: &Option<Evidence>) -> Option<Evidence> {
        if let Some(hit) = passive {
            return Some(hit.clone());
        }
        let map = capture_lock(self.ptr.lock())?;
        let e = map.get(&ip).filter(|e| e.expires > Instant::now())?;
        e.name.clone().map(|n| (n, DomainSource::Ptr))
    }

    /// True while a PTR lookup for `ip` is queued or running.
    pub fn in_flight(&self, ip: &IpAddr) -> bool {
        capture_lock(self.inflight.lock()).is_some_and(|set| set.contains(ip))
    }

    /// Schedules a PTR lookup unless cached, in flight, or not worth resolving.
    pub fn prefetch(&self, ip: IpAddr) {
        let Some(q) = &self.queue else { return };
        if skip_rdns(&ip) {
            return;
        }
        {
            let Some(map) = capture_lock(self.ptr.lock()) else {
                return;
            };
            if map.get(&ip).is_some_and(|e| e.expires > Instant::now()) {
                return;
            }
        }
        if !capture_lock(self.inflight.lock()).is_some_and(|mut set| set.insert(ip)) {
            return;
        }
        match q.try_send(ip) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                // Queue saturated: drop and retry on a later sighting rather than block.
                if let Some(mut set) = capture_lock(self.inflight.lock()) {
                    set.remove(&ip);
                }
                self.stats.ptr_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn store_ptr(&self, ip: IpAddr, result: Result<String, i32>) {
        use windows_sys::Win32::Networking::WinSock::{WSAHOST_NOT_FOUND, WSANO_DATA};
        let (name, ttl) = match result {
            Ok(n) => (Some(n), PTR_POSITIVE_TTL),
            Err(WSAHOST_NOT_FOUND | WSANO_DATA) => {
                self.stats.ptr_negative.fetch_add(1, Ordering::Relaxed);
                (None, PTR_NEGATIVE_TTL)
            }
            Err(_) => {
                self.stats.ptr_errors.fetch_add(1, Ordering::Relaxed);
                (None, Duration::from_secs(5))
            }
        };
        if let Some(mut map) = capture_lock(self.ptr.lock()) {
            map.insert(
                ip,
                PtrEntry {
                    name: name.map(|n| Arc::from(n.to_lowercase())),
                    expires: Instant::now() + ttl,
                },
            );
            if map.len() > MAX_ENTRIES {
                evict(&mut map, |e| e.expires);
            }
        }
        self.inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&ip);
    }
}

fn evict<V>(map: &mut HashMap<IpAddr, V>, expires: impl Fn(&V) -> Instant) {
    let now = Instant::now();
    map.retain(|_, v| expires(v) > now);
    if map.len() > MAX_ENTRIES {
        // Still oversized: drop the entries closest to expiry.
        let mut by_age: Vec<(Instant, IpAddr)> =
            map.iter().map(|(k, v)| (expires(v), *k)).collect();
        by_age.sort();
        for (_, k) in by_age.into_iter().take(MAX_ENTRIES / 4) {
            map.remove(&k);
        }
    }
}

struct Winsock;
impl Drop for Winsock {
    fn drop(&mut self) {
        unsafe { WSACleanup() };
    }
}

fn ptr_worker(dns: std::sync::Weak<Dns>, rx: Arc<Mutex<Receiver<IpAddr>>>, _winsock: Arc<Winsock>) {
    loop {
        let ip = match rx.lock().unwrap().recv() {
            Ok(ip) => ip,
            Err(_) => return,
        };
        let name = reverse_lookup(ip);
        let Some(dns) = dns.upgrade() else { return };
        dns.stats.ptr_lookups.fetch_add(1, Ordering::Relaxed);
        if name.is_ok() {
            dns.stats.ptr_hits.fetch_add(1, Ordering::Relaxed);
        }
        dns.store_ptr(ip, name);
    }
}

fn winsock_init() -> i32 {
    let mut data: WSADATA = unsafe { std::mem::zeroed() };
    unsafe { WSAStartup(0x0202, &mut data) }
}

/// SOCKADDR_IN6-sized, suitably aligned storage for either address family.
#[repr(C, align(8))]
struct SockAddrBuf([u8; 28]);

fn sockaddr(ip: IpAddr) -> (SockAddrBuf, i32) {
    let mut b = SockAddrBuf([0; 28]);
    match ip {
        IpAddr::V4(v4) => {
            b.0[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
            b.0[4..8].copy_from_slice(&v4.octets());
            (b, 16)
        }
        IpAddr::V6(v6) => {
            b.0[0..2].copy_from_slice(&23u16.to_le_bytes()); // AF_INET6
            b.0[8..24].copy_from_slice(&v6.octets());
            (b, 28)
        }
    }
}

pub fn reverse_lookup(ip: IpAddr) -> Result<String, i32> {
    let (sa, len) = sockaddr(ip);
    let mut host = vec![0u16; 1025];
    let rc = unsafe {
        GetNameInfoW(
            sa.0.as_ptr() as *const SOCKADDR,
            len,
            host.as_mut_ptr(),
            host.len() as u32,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD as i32,
        )
    };
    if rc != 0 {
        return Err(rc);
    }
    let h = from_wide(&host);
    (!h.is_empty() && h.parse::<IpAddr>().is_err())
        .then_some(h)
        .ok_or(windows_sys::Win32::Networking::WinSock::WSAEINVAL)
}

/// Parses DNS-Client `QueryResults`, e.g.
/// `type:  5 edge.example.net;::ffff:13.107.42.14;2620:1ec:bdf::14;`
pub fn parse_query_results(s: &str) -> Vec<IpAddr> {
    s.split(';')
        .filter_map(|tok| {
            let t = tok.trim();
            if t.is_empty() || t.starts_with("type:") {
                return None;
            }
            t.parse::<IpAddr>().ok().map(crate::model::canonical_ip)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mixed_results() {
        let ips = parse_query_results("type:  5 a.b.net;::ffff:13.107.42.14;2620:1ec:bdf::14;");
        assert_eq!(
            ips,
            vec![
                "13.107.42.14".parse::<IpAddr>().unwrap(),
                "2620:1ec:bdf::14".parse().unwrap()
            ]
        );
        assert!(parse_query_results("").is_empty());
    }

    #[test]
    fn passive_prefers_own_pid() {
        let d = Dns::new(false, 0);
        let ip: IpAddr = "13.107.42.14".parse().unwrap();
        d.observe_answer(100, "ecs.office.com.", &[ip]);
        d.observe_answer(200, "other.example", &[ip]);
        assert_eq!(&*d.lookup(ip, 100).unwrap().0, "ecs.office.com");
        assert_eq!(&*d.lookup(ip, 200).unwrap().0, "other.example");
        // Unknown pid gets the most recent name.
        assert_eq!(&*d.lookup(ip, 999).unwrap().0, "other.example");
    }

    #[test]
    fn localhost_ptr() {
        assert_eq!(winsock_init(), 0);
        let _guard = Winsock;
        // Loopback always reverse-resolves to the local host name; just ensure no crash.
        let _ = reverse_lookup("127.0.0.1".parse().unwrap());
    }

    #[test]
    fn poisoned_callback_cache_fails_capture_without_panicking() {
        let _guard = crate::console::test_lock();
        let dns = Dns::new(false, 0);
        let _ = std::panic::catch_unwind(|| {
            let _lock = dns.passive.lock().unwrap();
            panic!("poison");
        });
        dns.observe_answer(42, "example.org", &["192.0.2.1".parse().unwrap()]);
        assert!(crate::console::stop_requested() && crate::console::capture_failed());
    }
}

#[test]
fn pr2b_failed_winsock_disables_ptr() {
    assert!(Dns::with_startup(true, 1, || 10091).queue.is_none());
}

#[test]
fn pr3_expired_bucket() {
    let d = Dns::new(false, 0);
    let ip = "192.0.2.1".parse().unwrap();
    d.observe_answer(100, "old", &[ip]);
    d.passive.lock().unwrap().get_mut(&ip).unwrap().expires = Instant::now();
    d.observe_answer(200, "new", &[ip]);
    assert_eq!(&*d.lookup(ip, 100).unwrap().0, "new");
}
#[test]
fn pr3_transient_backoff() {
    let d = Dns::new(false, 0);
    let ip = "192.0.2.1".parse().unwrap();
    for code in [11002, 11001] {
        d.inflight.lock().unwrap().insert(ip);
        d.store_ptr(ip, Err(code));
        assert!(!d.in_flight(&ip));
        let ttl = d.ptr.lock().unwrap()[&ip]
            .expires
            .saturating_duration_since(Instant::now());
        assert_eq!(ttl > Duration::from_secs(60), code == 11001);
    }
}

#[test]
fn pr3_generation_and_time() {
    let d = Dns::new(false, 0);
    let ip = "192.0.2.1".parse().unwrap();
    d.observe(10, 1, 3, "a", &[ip]);
    assert!(d.evidence(ip, 10, 1, 2).is_none());
    assert_eq!(d.evidence(ip, 10, 1, 4).unwrap().1, DomainSource::DnsClient);
    assert_eq!(d.evidence(ip, 10, 4, 5).unwrap().1, DomainSource::IpHint);
}
