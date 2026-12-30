use super::*;
fn k() -> FlowKey {
    key("192.0.2.1:443", 3012)
}
fn answer(name: &str) -> DnsAnswer {
    DnsAnswer {
        query: name.into(),
        status: 0,
        addrs: vec![k().remote.ip()],
    }
}
#[test]
fn publication_inside_commit() {
    let (e, rx) = engine(Filter::default());
    e.on_net(ev(100, NetOp::Connect, k(), 0, 3 * S));
    assert!(e.published_locked.load(Ordering::Relaxed));
    assert_eq!(rx.try_recv().unwrap().kind, EventKind::Open);
}
#[test]
fn retained_boundary() {
    for old in [NetOp::Connect, NetOp::Accept, NetOp::Reconnect, NetOp::Send] {
        let (e, rx) = engine_with(Filter::default(), true);
        e.poll_ok(&[row(k(), ConnState::Established, 100)], &[], 5 * S);
        e.on_net(ev(100, NetOp::Disconnect, k(), 0, 6 * S));
        drain(&rx);
        e.on_net(ev(100, old, k(), 1, 4 * S));
        assert!(drain(&rx).is_empty());
        e.on_net(ev(100, NetOp::Connect, k(), 0, 8 * S));
        e.on_net(ev(100, NetOp::Send, k(), 41, 6 * S - 1));
        assert_eq!(e.snapshot(&opts()).rows[0].tx.unwrap(), 0);
    }
}
#[test]
fn older_poll_cannot_regress_state() {
    let (e, rx) = engine(Filter::default());
    e.on_net(ev(100, NetOp::Connect, k(), 0, 4 * S + 1));
    drain(&rx);
    e.poll_ok(&[row(k(), ConnState::SynSent, 100)], &[], 4 * S);
    assert!(drain(&rx).is_empty());
    e.on_net(ev(100, NetOp::Send, k(), 1, 7 * S));
    e.poll_ok(&[row(k(), ConnState::CloseWait, 100)], &[], 6 * S);
    assert_eq!(drain(&rx).len(), 1);
}
#[test]
fn newer_activity_only_cancels_missing() {
    for ts in [8 * S + 1, 8 * S - 1] {
        let (e, _) = engine_with(Filter::default(), true);
        e.poll_ok(&[row(k(), ConnState::Established, 100)], &[], 3 * S);
        e.poll_ok(&[], &[], 8 * S);
        e.on_net(ev(100, NetOp::Send, k(), 17, ts));
        e.tick(11 * S);
        assert_eq!(e.snapshot(&opts()).live_total, usize::from(ts > 8 * S));
    }
}
#[test]
fn final_replay_before_snapshot() {
    let (e, _) = engine_with(Filter::default(), true);
    e.on_net(ev(301, NetOp::Send, k(), 23, 3 * S));
    e.on_process_stop(301, S, 4 * S, "early.exe");
    let snap = e.final_snapshot(&opts());
    assert_eq!(snap.rows.len(), 1);
    assert_eq!((snap.rows[0].tx.unwrap(), snap.rows[0].active), (23, 1));
}
#[test]
fn mutation_cursor_records_idle_close() {
    let (e, _) = engine(Filter::default());
    let mut key = k();
    key.proto = Proto::Udp;
    e.on_net(ev(100, NetOp::Send, key, 23, 2 * S));
    let mut o = opts();
    o.changed_since = e.snapshot(&o).mutation;
    e.tick(63 * S);
    let snap = e.snapshot(&o);
    assert_eq!(snap.rows.len(), 1);
    assert_eq!(snap.rows[0].active, 0);
    o.changed_since = snap.mutation;
    assert!(e.snapshot(&o).rows.is_empty());
}
#[test]
fn preflo_dns_does_not_pin_samples() {
    let (e, _) = engine(Filter::default());
    e.on_dns(100, 2 * S, answer("first.test"));
    assert!(e.state.lock().unwrap().exes.is_empty());
    e.on_net(ev(100, NetOp::Connect, k(), 0, 4 * S));
    assert_eq!(e.snapshot(&opts()).rows[0].dns_names.len(), 1);
}
#[test]
fn reversed_opens_and_dns_times() {
    let (e, _) = engine(Filter::default());
    e.on_net(ev(100, NetOp::Connect, k(), 0, 10 * S));
    e.on_net(ev(100, NetOp::Connect, key("192.0.2.1:80", 3011), 0, 8 * S));
    e.on_dns(100, 11 * S, answer("last.test"));
    let s = e.snapshot(&opts());
    let r = &s.rows[0];
    assert_eq!((r.first_seen, r.last_seen), (8 * S, 11 * S));
    assert_eq!(r.top_remotes[0].stat.last_port, 443);
}
#[test]
fn historical_name_is_frozen() {
    let (e, rx) = engine(Filter::default());
    let enr = crate::output::Enricher {
        dns: e.dns.clone(),
        services: Arc::default(),
    };
    e.on_dns(200, 2 * S, answer("hint.test"));
    e.on_net(ev(100, NetOp::Connect, k(), 0, 3 * S));
    e.on_net(ev(100, NetOp::Disconnect, k(), 0, 4 * S));
    let closed = drain(&rx).pop().unwrap();
    e.on_dns(100, 5 * S, answer("future.test"));
    let (name, source) = enr.domain(&closed).unwrap();
    assert_eq!(&*name, "hint.test");
    assert_eq!(source.unwrap().label(), "dns-ip-hint");
}
#[test]
fn scope_ambiguity_is_not_a_third_flow() {
    let (e, _) = engine(Filter::default());
    let scoped = |id| {
        let mut key = k();
        key.local = std::net::SocketAddrV6::new("fe80::a".parse().unwrap(), 5, 0, id).into();
        key.remote = "[fe80::b]:443".parse().unwrap();
        key
    };
    let rows = [3, 4].map(|i| row(scoped(i), ConnState::Established, 100));
    e.poll_ok(&rows, &[], 3 * S);
    e.on_net(ev(100, NetOp::Send, scoped(0), 11, 4 * S));
    let s = e.snapshot(&opts());
    assert_eq!(s.live_total, 2);
    assert_eq!(s.rows[0].tx.unwrap(), 0);
    assert_eq!(canonical(scoped(3).local), scoped(3).local);
}
