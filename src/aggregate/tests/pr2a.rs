use super::*;

fn seed(pid: u32, ppid: u32, ct: u64, name: &str) -> Seed {
    Seed {
        pid,
        ppid,
        create_time: ct,
        session_id: 2,
        name: name.into(),
        path: format!(r"C:\Apps\{name}").into(),
        attribution: Attribution::Exact,
        exit_time: None,
    }
}

fn answer() -> DnsAnswer {
    DnsAnswer {
        query: "early.test".into(),
        status: 0,
        addrs: vec!["192.0.2.1".parse().unwrap()],
    }
}

fn tuple(port: u16) -> FlowKey {
    key("192.0.2.1:443", port)
}

#[test]
fn failed_snapshot_defers_new_and_changed_owners_without_closing_old_ones() {
    let (mut e, rx) = engine(Filter::default());
    e.cfg.listening = true;
    let bind = UdpRow {
        local: "0.0.0.0:53".parse().unwrap(),
        pid: 100,
    };
    e.poll_ok(
        &[row(tuple(1), ConnState::Established, 100)],
        &[bind],
        2 * S,
    );
    assert_eq!(drain(&rx).len(), 2);
    let tcp = [1, 2].map(|port| row(tuple(port), ConnState::Established, 200));
    let udp = [UdpRow { pid: 200, ..bind }];
    e.on_poll(
        &tcp,
        &udp,
        4 * S,
        PollStatus {
            snapshot_failed: true,
            ..Default::default()
        },
    );
    assert!(drain(&rx).is_empty());
    assert_eq!(e.counters.snapshot_failures.load(Ordering::Relaxed), 1);
    assert!(e.has_unknown_rows(&tcp, &udp));
    assert_eq!(e.process_context().1[0].pid, 100);
    e.on_process_snapshot(
        &[SnapEntry {
            pid: 200,
            ppid: 1,
            create_time: 3 * S,
            session_id: 1,
            name: "new.exe".into(),
        }],
        5 * S,
    );
    e.poll_ok(&tcp, &udp, 6 * S);
    let r = drain(&rx);
    assert_eq!(r.len(), 5);
    assert!(r
        .iter()
        .filter(|r| r.kind != EventKind::Close)
        .all(|r| r.proc.create_time == 3 * S));
}

#[test]
fn stop_before_start_upgrades_metadata_before_replay() {
    let (e, rx) = engine_with(
        Filter::new(&[], &[r"C:\Apps\real.exe".into()], &[], false),
        true,
    );
    e.on_net(ev(301, NetOp::Connect, tuple(1), 0, 3 * S));
    e.on_process_stop(301, 2 * S, 4 * S, "short");
    e.on_process_start(seed(301, 100, 2 * S, "real.exe"));
    let r = drain(&rx);
    assert_eq!(r.len(), 1);
    let p = &r[0].proc;
    assert_eq!((p.ppid, p.session_id, p.exit_time()), (100, 2, Some(4 * S)));
    assert_eq!(p.key, r"c:\apps\real.exe");
    assert_eq!(e.snapshot(&opts()).rows[0].path, p.path);
}

#[test]
fn published_stop_only_identity_survives_upgrade_and_disconnect_tail() {
    let (e, rx) = engine_with(Filter::default(), true);
    e.on_process_stop(301, 2 * S, 4 * S, "short");
    e.on_net(ev(301, NetOp::Connect, tuple(1), 0, 3 * S));
    e.on_process_start(seed(301, 100, 2 * S, "real.exe"));
    e.on_net(ev(301, NetOp::Disconnect, tuple(1), 0, 4 * S));
    e.on_net(ev(301, NetOp::Connect, tuple(2), 0, 3 * S));
    let r = drain(&rx);
    assert_eq!(r.len(), 3);
    assert!(Arc::ptr_eq(&r[0].proc, &r[1].proc));
    assert_eq!(r[1].attribution, Attribution::Exited);
    assert_eq!(r[2].proc.name, "real.exe");
}

#[test]
fn tree_rejects_dead_zero_self_and_missing_parents() {
    let (e, rx) = engine(Filter::new(&["winword.exe".into()], &[], &[], true));
    e.on_process_stop(100, S, 3 * S, "winword.exe");
    e.on_process_start(seed(0, 0, S, "winword.exe"));
    e.on_process_start(seed(302, 0, S, "winword.exe"));
    for (pid, ppid) in [(300, 100), (301, 0), (302, 302), (303, 999)] {
        e.on_process_start(seed(pid, ppid, 3 * S, "child.exe"));
        e.on_net(ev(pid, NetOp::Connect, tuple(pid as u16), 0, 4 * S));
    }
    e.tick(6 * S);
    assert!(drain(&rx).is_empty());
}

#[test]
fn cached_confidence_is_shared_by_poll_etw_dns_and_live_views() {
    for attr in [Attribution::Inferred, Attribution::Exited] {
        let (e, rx) = engine(Filter::default());
        if attr == Attribution::Exited {
            e.on_process_stop(301, S, 5 * S, "partial");
        } else {
            e.on_process_start(Seed {
                attribution: attr,
                ..seed(301, 100, S, "inferred.exe")
            });
        }
        e.poll_ok(&[row(tuple(1), ConnState::Established, 301)], &[], 2 * S);
        e.on_net(ev(301, NetOp::Connect, tuple(2), 0, 3 * S));
        e.on_dns(301, 3 * S, answer());
        let r = drain(&rx);
        assert_eq!(
            r.iter().map(|r| r.attribution).collect::<Vec<_>>(),
            [attr; 3]
        );
        assert_eq!(
            e.snapshot(&opts())
                .live
                .iter()
                .map(|l| l.attribution)
                .collect::<Vec<_>>(),
            [attr; 2]
        );
    }
}

#[test]
fn early_dns_waits_for_matching_generation_and_respects_exclusion() {
    let (e, rx) = engine_with(Filter::new(&["real.exe".into()], &[], &[], false), true);
    e.on_dns(301, 3 * S, answer());
    e.on_dns(302, 3 * S, answer());
    e.on_process_start(seed(302, 100, 2 * S, "other.exe"));
    assert!(e.dns.lookup(answer().addrs[0], 302).is_none());
    e.on_process_start(seed(301, 100, 4 * S, "future.exe"));
    assert!(drain(&rx).is_empty());
    e.on_process_start(seed(301, 100, 2 * S, "real.exe"));
    e.on_net(ev(301, NetOp::Connect, tuple(1), 0, 3 * S));
    e.tick(6 * S);
    let r = drain(&rx);
    assert_eq!(r.len(), 2);
    assert_eq!(
        (r[0].kind, r[0].ts, r[0].proc.create_time),
        (EventKind::Dns, 3 * S, 2 * S)
    );
    assert_eq!(
        e.snapshot(&opts()).rows[0].dns_names,
        [("early.test".into(), 1)]
    );
}

#[test]
fn late_parent_releases_descendants_after_lifetime_checks() {
    let (e, rx) = engine_with(Filter::new(&["root.exe".into()], &[], &[], true), true);
    e.on_process_start(seed(303, 302, 3 * S, "leaf.exe"));
    e.on_process_start(seed(302, 301, 2 * S, "middle.exe"));
    e.on_dns(303, 4 * S, answer());
    e.on_net(ev(303, NetOp::Connect, tuple(1), 0, 4 * S));
    e.on_process_start(seed(301, 0, 3 * S, "root.exe"));
    assert!(drain(&rx).is_empty());
    e.on_process_start(seed(301, 0, 2 * S, "root.exe"));
    e.on_net(ev(302, NetOp::Connect, tuple(2), 0, 4 * S));
    let r = drain(&rx);
    assert_eq!(r.len(), 3);
    assert_eq!(r.iter().filter(|r| r.proc.pid == 303).count(), 2);
}

#[test]
fn udp_failure_preserves_only_the_unavailable_family() {
    let (mut e, rx) = engine(Filter::default());
    e.cfg.listening = true;
    let [a, b, c] = ["0.0.0.0:53", "[::]:53", "0.0.0.0:123"].map(|s| UdpRow {
        local: s.parse().unwrap(),
        pid: 100,
    });
    e.poll_ok(&[], &[a, b], 2 * S);
    assert_eq!(drain(&rx).len(), 2);
    e.on_poll(
        &[],
        &[c],
        3 * S,
        PollStatus {
            udp6_error: Some(122),
            ..Default::default()
        },
    );
    let r = drain(&rx);
    assert_eq!(r.len(), 2);
    assert!(r
        .iter()
        .any(|r| r.kind == EventKind::Listen && r.key.local == c.local));
    assert!(r
        .iter()
        .any(|r| r.kind == EventKind::Close && r.key.local == a.local));
    e.on_poll(
        &[],
        &[],
        4 * S,
        PollStatus {
            udp4_error: Some(5),
            ..Default::default()
        },
    );
    let r = drain(&rx);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].key.local, b.local);
    e.poll_ok(&[], &[c], 5 * S);
    assert!(drain(&rx).is_empty());
}

#[test]
fn dns_queue_bounds_expiry_and_shutdown_are_observable() {
    let (e, rx) = engine_with(Filter::default(), true);
    for _ in 0..=MAX_PENDING_DNS {
        e.on_dns(301, 2 * S, answer());
    }
    assert_eq!(e.counters.dns_overflow.load(Ordering::Relaxed), 1);
    e.tick(2 * S + PENDING_WAIT - 1);
    assert_eq!(e.snapshot(&opts()).pending, MAX_PENDING_DNS);
    e.tick(2 * S + PENDING_WAIT);
    assert_eq!(
        e.counters.dns_unresolved.load(Ordering::Relaxed),
        MAX_PENDING_DNS as u64
    );
    start(&e, 301, S);
    assert!(drain(&rx).is_empty());
    assert!(e.dns.lookup(answer().addrs[0], 301).is_none());
    e.on_dns(302, 5 * S, answer());
    e.on_process_stop(302, 4 * S, 6 * S, "partial.exe");
    e.tick(5 * S + PENDING_WAIT);
    let r = drain(&rx);
    assert_eq!(r.len(), 1);
    assert_eq!(
        (r[0].kind, r[0].attribution),
        (EventKind::Dns, Attribution::Exited)
    );
    e.on_dns(303, 7 * S, answer());
    e.shutdown(7 * S);
    assert_eq!(
        e.counters.dns_unresolved.load(Ordering::Relaxed),
        MAX_PENDING_DNS as u64 + 1
    );
    assert_eq!(e.snapshot(&opts()).pending, 0);
}

#[test]
fn equal_time_snapshot_and_late_listener_use_the_same_tree_rules() {
    let (mut e, rx) = engine_with(Filter::new(&["root.exe".into()], &[], &[], true), true);
    e.cfg.listening = true;
    e.on_process_snapshot(
        &[(302, 301, "child.exe"), (301, 0, "root.exe")].map(|(pid, ppid, name)| SnapEntry {
            pid,
            ppid,
            create_time: S,
            session_id: 1,
            name: name.into(),
        }),
        2 * S,
    );
    e.on_process_start(seed(303, 304, 2 * S, "child.exe"));
    let binds = [302, 303].map(|pid| UdpRow {
        pid,
        local: "0.0.0.0:53".parse().unwrap(),
    });
    e.poll_ok(&[], &binds, 3 * S);
    let r = drain(&rx);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].proc.pid, 302);
    e.on_process_start(seed(304, 0, S, "root.exe"));
    e.poll_ok(&[], &binds, 4 * S);
    e.poll_ok(&[], &[], 5 * S);
    let r = drain(&rx);
    assert_eq!(r.len(), 3);
    assert_eq!(
        (r[0].kind, r[0].proc.pid, r[0].ts),
        (EventKind::Listen, 303, 3 * S)
    );
    assert!(r[1..].iter().all(|r| r.kind == EventKind::Close));
}

#[test]
fn unrelated_start_must_not_release_queued_records_on_a_short_name_match() {
    let (e, rx) = engine_with(Filter::new(&["short.exe".into()], &[], &[], true), true);
    e.on_dns(301, 3 * S, answer());
    e.on_net(ev(301, NetOp::Connect, tuple(1), 0, 3 * S));
    e.on_process_stop(301, 2 * S, 4 * S, "short.exe");
    e.on_process_start(seed(302, 0, S, "short.exe"));
    e.on_process_start(seed(301, 0, 2 * S, "other.exe"));
    e.tick(6 * S);
    assert!(drain(&rx).is_empty());
    assert!(e.dns.lookup(answer().addrs[0], 301).is_none());
}
