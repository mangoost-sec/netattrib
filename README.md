# netattrib — per-executable network attribution for Windows

[English](README.md) | [Русский](README_RU.md)

Answer *"which binary talked to whom, when, as which user, and how much"* on Windows 10/11 and
Windows Server (x64), including sockets that live for a few milliseconds.

* **Track 1** — evaluation of existing battle-tested tools for the same job (§1).
* **Track 2** — `netattrib`, one native executable with a static MSVC CRT: an ETW real-time consumer fused with
  IP Helper polling, a PID-reuse-safe process resolver, passive + active DNS, a console table, a
  grouped live view, and JSON Lines / CSV streaming for SIEM pipelines (§2–§8).

```text
> netattrib --filter-exe winword.exe --dns-events          (illustrative output)
-- 2026-10-21 (UTC)
  TIMESTAMP     PROCESS          PID PATH                              PROTO LOCAL              REMOTE            DOMAIN                     STATE       DIR
? 14:03:22.101Z WINWORD.EXE     4512 C:\Program Files\…\WINWORD.EXE    DNS   -                  -                 ecs.office.com             NOERROR     -
+ 14:03:22.123Z WINWORD.EXE     4512 C:\Program Files\…\WINWORD.EXE    TCP4  10.0.0.5:50123     52.109.8.21:443   ecs.office.com             ESTABLISHED out
- 14:03:29.870Z WINWORD.EXE     4512 C:\Program Files\…\WINWORD.EXE    TCP4  10.0.0.5:50123     52.109.8.21:443   ecs.office.com             CLOSED      out
```
(`+` open, `~` TCP state change, `-` close, `L` listen, `?` DNS query. Microsoft Word's binary is
`WINWORD.EXE`; `--filter-exe word.exe` prints a hint pointing at it.)

---

## 1. Track 1 — existing tools

### 1.1 Sysinternals TCPView / Tcpvcon

| | |
|---|---|
| Interface | GUI (`tcpview64.exe`) and a one-shot CLI (`tcpvcon64.exe`). |
| Word example | `tcpvcon64 -a -c -n winword.exe` (`-a` all endpoints, `-c` CSV, `-n` no name resolution). For a timeline, loop it: `while(1){ tcpvcon64 -a -c -n winword.exe >> w.csv; sleep 1 }`. GUI: type `winword` in the filter box. |
| Mechanism | Polls `GetExtendedTcpTable`/`GetExtendedUdpTable` on a refresh timer (1/2/5 s; new rows green, closing rows red). |
| Transient processes | Weak. A connection that opens and closes between two refreshes never appears. If the owning process has exited by render time, the row shows `<non-existent>`. Nothing ties a PID to a process *instance*. |
| Verdict | Best for a quick interactive look at long-lived connections. Not an audit trail. |

### 1.2 System Informer (formerly Process Hacker)

| | |
|---|---|
| Interface | GUI only. The *Network* tab has a search box (`winword`); lists can be saved as text/CSV. There is no headless export. |
| Mechanism | **Hybrid.** The connection list is polled from the IP Helper tables at the update interval (1 s by default). Per-process network I/O rates come from an ETW kernel session (TCP/IP events), and the optional kernel driver opens protected processes. |
| Transient processes | Byte counters and per-process graphs reflect short bursts, because ETW is event-driven. The connection **list** still misses sockets shorter than the update interval, and an exited process disappears from the view with its history. |
| Verdict | The best interactive per-process explorer (services, hostnames, highlighting). Not built for capture-and-forward telemetry. |

### 1.3 ETW-native workflows (logman / WPR / netsh / pktmon → WPA / Wireshark)

| Workflow | Command sketch | Process attribution |
|---|---|---|
| **logman + Kernel-Network** (zero install, event-driven) | `logman start na -pf providers.txt -o C:\t\na.etl -ets` … `logman stop na -ets`, with `providers.txt` containing `{7DD42A49-5329-4832-8DFD-43D979153A88} 0x30 0x4` (Kernel-Network) and `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} 0x10 0x4` (Kernel-Process). Read it back with `Get-WinEvent -Path C:\t\na.etl -Oldest`. | Yes. Every TCP/UDP event carries the owning `PID`, and Kernel-Process start events map PID → image path. |
| **WPR → WPA** | `wpr -start Network -filemode` … `wpr -stop C:\t\net.etl`, then open in Windows Performance Analyzer. | Yes (TCP/IP graphs grouped by process). Excellent for post-mortems; offline only. |
| **netsh trace / pktmon → Wireshark** | `pktmon start --capture --pkt-size 0 --trace --provider Microsoft-Windows-Kernel-Network --keywords 0x30 --file-name C:\t\c.etl` … `pktmon stop`, then `pktmon etl2pcap C:\t\c.etl --out c.pcapng`. Or `netsh trace start capture=yes tracefile=C:\t\n.etl` + `etl2pcapng`. | **Packets have none.** NDIS/pktmon capture happens below the socket layer, and the PID in the event header is just the thread context (often `4`/System on receive). You must join the packets to the Kernel-Network events by 5-tuple and time yourself. Wireshark has no native process column on Windows. |
| Verdict | | Useful for short-lived sockets, subject to provider coverage and event loss. But it is file-based and offline, and correlation is manual. |

### 1.4 Also worth knowing

* **Sysmon** — Event ID 3 (*NetworkConnect*: `Image`, `User`, `ProcessGuid`, 5-tuple, `Initiated`) and
  Event ID 22 (*DNSQuery*: `QueryName`, `QueryResults`, `Image`). It is event-driven, and the `ProcessGuid`
  makes it immune to PID reuse. Events go to the Windows Event Log, so they are SIEM-native. For
  fleet-wide *auditing* it is the standard answer, e.g.
  `<NetworkConnect onmatch="include"><Image condition="end with">\WINWORD.EXE</Image></NetworkConnect>`.
  It has no byte counters and no TCP state, and it requires installing a driver.
* **WFP auditing** (built in): `auditpol /set /subcategory:"Filtering Platform Connection" /success:enable`
  writes Security events 5156/5157 with *Application Name*, PID, direction and the 5-tuple. It is
  event-driven, but extremely noisy and has no bytes.
* `Get-NetTCPConnection -OwningProcess (Get-Process WINWORD).Id`, or `netstat -abno` (elevated):
  one-shot polling snapshots.

### 1.5 Polling vs event-driven: the trade-off

| | Polling (IP Helper tables) | Event-driven (ETW kernel providers) |
|---|---|---|
| Short-lived sockets | Missed if shorter than the interval. **Earlier measurement:** 5 HTTP connections of ~50 ms each were all missed at a 5 s interval (`scripts/etw-selftest.ps1`, non-elevated run). | Every connect/accept/send/recv/disconnect is an event. |
| TCP state | Exact (`SYN_SENT`, `TIME_WAIT`, `CLOSE_WAIT` …). | Lifecycle only (connect, accept, disconnect, SYN retry). |
| Bytes | None (per-connection `ESTATS` needs admin and per-connection enablement). | Per-send/receive sizes. |
| PID → process | Resolved *after* the fact, so it races process exit and PID reuse. | Process start/stop events in the same stream give generation-exact binding. |
| Privilege | Any user. | Administrator or *Performance Log Users*. |
| Cost | Fixed, proportional to table size × frequency. | Proportional to traffic; needs kernel-side filtering and a fast consumer, or events are dropped. |

The two are complementary, so netattrib uses both (§3).

---

## 2. Track 2 — design decisions

### 2.1 Stack: Rust (stable, MSVC target)

* **Native API reach without a runtime.** `windows-sys` exposes ETW, TDH, IP Helper, CNG and the SCM as raw
  bindings. The single GUI/CLI `.exe` links the MSVC CRT statically (`+crt-static`), not the
  entire PE. It still imports Windows DLLs. No separate VC++ redistributable or .NET runtime is required.
* **No GC in the ETW callback.** A real-time consumer that stalls loses kernel buffers
  (`RealTimeBuffersLost`). Rust has no collector pauses. Go needs `syscall.NewCallback` plus a GC'd heap
  on the hot path. In C#, TraceEvent (the de-facto .NET ETW library) is not designed for NativeAOT
  trimming.
* **Safety where it matters.** All `unsafe` is confined to FFI marshalling. The state machine,
  filtering and output are safe code, covered by the unit tests (§7).

### 2.2 Telemetry sources

| Source | Used for | Why |
|---|---|---|
| `Microsoft-Windows-Kernel-Network` (ETW) | Per-socket lifecycle + bytes, owning PID | Event-driven; known v0 descriptors and payload prefixes are checked before fixed-offset decoding. |
| `Microsoft-Windows-Kernel-Process` (ETW) | Process start/stop → PID generations | Same stream and same clock as the network events; this is what makes PID reuse tractable. |
| `Microsoft-Windows-DNS-Client` (ETW, event 3008) | Observed resolver completions and IP hints (§4.3) | PTR records for CDNs are useless; the queried name is what matters. |
| `GetExtendedTcpTable/UdpTable` | Exact TCP states, pre-existing connections, listeners, fallback | Cheap (≈110 µs for both TCP tables here) and works without privileges. With ETW active it only *reconciles* (every 5 s), and can precede delayed ETW delivery (§4.5). |
| `NtQuerySystemInformation` | Process snapshot with creation times; best-effort process metadata | Image paths require matching instance evidence. |

netattrib starts a separate named real-time ETW session, not a private in-process logger or
Windows' singleton *NT Kernel Logger*. Kernel providers do not require taking over another logger.

---

## 3. Architecture & data flow

```text
                ┌──────────────────────── kernel ───────────────────────────────┐
                │ Kernel-Network  Kernel-Process  DNS-Client        TCP/UDP tables│
                │   (keyword + event-ID allow-list filters applied in-kernel)     │
                └──────┬──────────────────────────────────────────────┬──────────┘
                 ETW real-time session "NetAttrib-<pid>"              │ GetExtendedTcp/UdpTable
                 128 KB buffers, 32–256 (×CPU above 64), 1 s flush    │ ETW: every 5 s, after a forced flush
                 (+ EVENT_TRACE_CONTROL_FLUSH before every poll)      │ (1 s while ETW reports losses)
                                                                      │ poll-only: every 250 ms
                       │                                              │
            ┌──────────▼──────────┐                         ┌─────────▼──────────┐
            │ etw-consumer thread │  fixed-offset decode    │   poller thread    │ + process snapshot
            │ (ProcessTrace cb)   │  TDH for process/DNS    │                    │   only when a new
            └──────────┬──────────┘                         └─────────┬──────────┘   socket appears
                       │ NetEvent / Seed / DnsAnswer                  │ rows (t1 = read time)
                       ▼                                              ▼
            ┌────────────────────────────── Engine (one Mutex) ────────────────────────────┐
            │ ProcessTable: pid → [generation(create_time, exit_time, path, filter verdict)] │
            │ flows: (proto, local, remote) → state, dir, bytes, owner                       │
            │ pending: events whose PID is not yet known (≤1.5 s, reorder tolerance)         │
            │ confirmation window: poll-found sockets wait ≤3 s for ETW before open/close    │
            │ tombstones: closed tuples (suppress teardown echoes)                           │
            │ per-exe aggregates: pids, active/total, remotes, DNS names, bytes              │
            └───────┬──────────────────────────────┬───────────────────────────┬────────────┘
                    │ outbox → try_send (bounded,   │ snapshot()                │ enrich queue
                    │ drops counted, never blocks)  │                           ▼
                    ▼                               ▼                 ┌────────────────────┐
         ┌──────────────────────┐       ┌──────────────────────┐      │ enrich thread      │
         │ writer thread        │       │ Mode B renderer      │      │ token user + SID,  │
         │ order-preserving     │       │ (main thread, 1 Hz,  │      │ account (LSA)      │
         │ hold ≤ --dns-wait-ms │       │ alt screen, resize-  │      │ → enrich-files:    │
         │ → table | JSONL | CSV│       │ safe)                │      │ SHA-256, signature │
         │ → --log JSONL        │       └──────────┬───────────┘      └────────────────────┘
         └──────────┬───────────┘                  │
                     └───────────► Dns cache ◄───────┘   passive (DNS-Client, by IP; prefer instance, 1 h)
                                     │                  PTR (positive 1 h / negative 10 min)
                                     └─► rdns-0..3 workers (bounded queue 4096, in-flight dedupe)
```

**Records** (`event` field): `open` · `state` · `close` (`reason`: `disconnect` | `gone` | `idle` |
`shutdown`, with final byte counters) · `listen` · `dns`. Mode B emits `aggregate` records per
interval (only executables that changed) and `summary` records at exit.

**Source code map**

| Module | Responsibility |
|---|---|
| `src/capture/etw.rs` | Session lifecycle, stale-session cleanup, provider enablement with event-ID filters, consumer callback, Kernel-Network decoder, TDH helpers |
| `src/capture/iphlp.rs` | TCP/UDP table polling with reusable buffers |
| `src/process/` | Generation table (`mod.rs`), NT/Win32 queries + NT→DOS path mapping (`query.rs`), owner worker plus hash/signature file worker (`enrich.rs`), CNG SHA-256 (`hash.rs`), Authenticode verification: embedded and catalog (`signature.rs`), svchost service map (`services.rs`) |
| `src/aggregate.rs` | The thread-safe state machine: flows, deferral, tombstones, per-executable aggregation, snapshots |
| `src/dns.rs` | Passive/PTR caches, worker pool, DNS-Client result parsing |
| `src/output/` | Writer thread and JSON/CSV encoders (`mod.rs`), stream table (`table.rs`), Mode B frame renderer (`top.rs`) |
| `src/filter.rs` | `--filter-exe/-path/-pid`, PID-instance binding, `--tree`, "did you mean WINWORD.EXE" hints |
| `src/console.rs`, `src/win.rs` | VT mode, window size, Ctrl+C / window-close handling, elevation, `SeDebugPrivilege`, DLL search lockdown |
| `src/gui/` | Desktop GUI: window, process tree, table, filters, signature badges (`mod.rs`); background sampler, record feed, PID-reuse-safe tree builder (`snapshot.rs`); CSV/JSON export (`export.rs`); Excel-style column AutoFilters (`autofilter.rs`); persisted settings and portable mode (`settings.rs`); console detach, Save dialog, UAC relaunch, Explorer by absolute path, process termination, `SetTcpEntry` close (`native.rs`) |
| `build.rs`, `assets/` | Embeds the icon, version information and application manifest (`winresource`) |

---

## 4. Edge cases and how they are handled

### 4.1 PID reuse race
Windows may recycle a PID once the last handle to the dead process closes. netattrib never treats a
PID alone as proof of ownership:

1. **Generations.** Every process is `(pid, create_time)`. The startup snapshot, ETW ProcessStart/Stop
   and (in polling mode) post-poll snapshots maintain a sorted list of generations per PID. A network
   event at time *T* binds to the generation with `create_time ≤ T < exit_time` (or no known exit). New bindings exclude
   placeholders; only an already bound flow may absorb a corroborated closing tail. A newer
   generation retires older ones. A table sample spans time and is not proof of continuity.
2. **Reordering tolerance.** Real-time ETW delivers per-CPU buffers out of order, so a socket event can
   arrive before its process's start event. Unknown-PID events wait in a *pending* map keyed by flow
   for up to 1.5 s. Replay rechecks each event against its own PID and time; an unresolved
   suffix can wait for more evidence. Shutdown forces replay before taking the final summary,
   then emits synthetic closes. `active` therefore counts flows still live at the cutoff.
3. **On-demand verification.** If a PID is still unknown, the process is opened and `GetProcessTimes` is
   compared with the event time. A process **created after the event** is a recycled PID, and is never
   blamed; the event is attributed as `"attribution":"exited"` (named from the ProcessStop event when one
   was seen).
4. **Polling mode.** Tables are read at *t1*, and the process snapshot is taken *after* *t1*, so an
   instance created after *t1* cannot be the owner the table reported.
5. **PID filters and enrichment account for reuse.** `--filter-pid 4512` pins the instance alive at
   startup, so a later process that reuses 4512 does not match. If the PID is absent at startup,
   the CLI warns and matches that PID without a creation-time constraint. The enrichment worker
   checks creation time again before it reads a token.

Unit tests: `process::tests::pid_reuse_is_resolved_by_generation`,
`aggregate::tests::unknown_pid_is_deferred_until_process_start`, `filter::tests::pid_bound_to_instance`.

### 4.2 Permission boundaries

| Data | Administrator (elevated) | Standard user |
|---|---|---|
| ETW capture (short-lived sockets, bytes, DNS names) | ✔ | ✘ → automatic fallback to polling, with a warning (or join *Performance Log Users*) |
| Owning PID of every TCP/UDP socket | ✔ | ✔ (IP Helper) |
| Full image path | Best effort | May be missing, especially for protected processes |
| Process owner (token user/SID) | ✔ for nearly all (`SeDebugPrivilege` is enabled automatically) | Own processes only; others report `user: null` instead of failing |
| SHA-256 of the image (`--hash`, or on demand in the GUI) | ✔ | ✔ where the file is readable |
| Authenticode signature of the image (GUI) | ✔ | ✔ where the file is readable |
| *Close Connection* (GUI, IPv4 TCP) | ✔ | ✘ (the menu item is disabled) |

Unavailable optional fields can be `null`. Required output or capture failures are reported.

### 4.3 DNS resolution latency
* The optional DNS-Client provider records resolver completions. A flow snapshots the evidence
  available at its observation time, not the latest answer when the close is formatted. `dns-client`
  prefers a matching PID **and creation time**; `dns-ip-hint` is IP-only evidence, possibly from
  another process. Neither proves a connection used that hostname. Up to four observations per IP
  expire individually after an hour. Pre-flow query counts wait in a bounded five-minute cache.
* Even with a passive match, included flows can prefetch reverse DNS. Use `--no-rdns` to prevent
  this traffic. `ptr` is a fallback, not the name requested. Up to four workers share a bounded
  queue (4096) with in-flight deduplication. Successful answers last an hour, authoritative
  no-name results ten minutes and transient failures back off for five seconds.
* The writer waits in FIFO order from enqueue time (`--dns-wait-ms`, default 400 ms). At 1024
  records or about 4 MiB of charged data it can release the head without a name. The wait budget
  does not bound sink latency. Neither an open nor a close is guaranteed a name.

### 4.4 Resource constraints
* Kernel filtering is requested, not assumed. With `--no-bytes` the consumer also rejects TCP
  data events when provider filtering falls back. UDP datagrams still contribute bytes.
* Producers use nonblocking `try_send` in state-commit order under the mutex; sink I/O is outside.
  Slow consumers can cause counted drops. GUI history and log delivery have independent queues.
* **Local limits, not a process-wide memory bound.** The record channel holds 65,536 entries,
  pending network events about 50,000, each image up to 4096 remotes, and DNS caches target
  100,000 IPs each. Tombstones and worker queues are bounded. Live flows, distinct executable
  aggregates and referenced generations can still grow with workload and run length.
* Historical polling measurements are not performance guarantees for this revision. Test ETW
  throughput, loss and memory with your own traffic mix.

### 4.5 Poll/ETW race: one socket, one `open`, one `close`
Real-time ETW delivers buffers when they fill or when the session's `FlushTimer` fires. The timer's
documented minimum is 1 s, and netattrib already uses it. A table poll is an instant snapshot, so it can
see a socket *before* that socket's ETW Connect has been delivered. The first elevated self-test run
showed exactly this: 2 of 5 short connections were announced as `source: poll`, although ETW captured
them fully (their closes carried ETW byte counts and `reason: disconnect`). Even a 5 s poll interval
landed inside a live connection twice, so slowing the poller cannot fix it alone. The engine
de-duplicates instead:

1. **Confirmation window.** In ETW mode, a socket first found by a table poll is tracked immediately,
   so the Mode B view shows it right away, but its `open` record is withheld for up to 3 s
   (`ETW_CONFIRM_WINDOW`).
2. **Promotion.** Any Kernel-Network event for such a flow re-labels it `source: etw` and announces it
   at once, with the ETW start time and the authoritative direction (Connect → `out`, Accept → `in`).
   If nothing arrives within the window, it is announced as `poll`. A connection present in the
   startup snapshot is re-labelled only by a Connect/Accept/Reconnect event, which proves it opened
   while monitoring was starting; data on an old connection does not make it ETW-born.
3. **The mirror case for closes.** A socket that vanishes from the table is closed as `gone` only if ETW
   has not closed it within the same window. Otherwise late-delivered Disconnect and byte events would
   be discarded, and the close would carry `reason: gone` with incomplete counters.
4. **Order is preserved.** A flow that closes inside its window still emits `open` before `close`. No
   `state` record is emitted before its `open`.
5. **Best-effort flush.** `EVENT_TRACE_CONTROL_FLUSH` before a poll requests delivery; it does not guarantee all callbacks have run.
6. **Polling as a safety net.** With ETW active, the default poll interval is 5 s (TCP states and
   closes ETW may not report). If the session reports kernel-side losses (`EventsLost` /
   `RealTimeBuffersLost`), a warning is printed and the interval is capped at 1 s for 60 s. Events and buffers are separate counts; unavailable or stale statistics do not mean zero. `--poll-ms`
   overrides the healthy-state interval.

Regression tests: `aggregate::tests::etw_claims_socket_the_poll_saw_first`,
`etw_disconnect_wins_over_poll_disappearance`, `unconfirmed_poll_flow_is_announced_after_window`,
`provisional_flow_closing_early_emits_open_then_close`, `vanished_flow_without_etw_close_is_gone_after_window`,
`snapshot_flows_promote_only_on_lifecycle_start`. The self-test now polls every **250 ms** on purpose,
so that polls front-run ETW on nearly every connection, and it requires exactly one ETW-sourced `open`
and one `close` per socket.

### 4.6 TUN proxies and fake-IP addresses (v2rayN / Xray / sing-box)
TUN-mode proxy clients commonly run DNS in **fake-IP** mode. Every DNS answer the client returns is a
synthetic address from `198.18.0.0/15`, a range reserved for network benchmarking (RFC 2544) and never
routed on the internet, so it cannot collide with a real destination. The proxy core remembers the
fake-IP → domain mapping. When the application connects to the fake IP through the virtual TUN
adapter, the core intercepts the connection, looks up the domain, and opens its own upstream
connection to the proxy server. What netattrib sees on such a host:

* The **application's own socket** goes to the fake IP and is attributed correctly to the application,
  e.g. `powershell.exe → 198.18.0.17:80` in the self-test.
* The **upstream connection** belongs to the proxy core, e.g. `xray.exe` / `sing-box.exe →
  203.0.113.10:2052`. Both flows are real; together they show who asked for what and how it left
  the machine.
* **PTR is useless** for fake IPs, since no reverse zone exists, and the pool is recycled, so the same
  fake IP maps to different domains over time.
* **DNS-Client ETW can suggest a name** even for a fake IP. Look at `domain_source` (§4.3);
  address reuse and shared resolver caches make an IP-only hint particularly uncertain here.

```powershell
netattrib -e winword --dns-events --json-lines  # see answers separately from socket endpoints
netattrib --group                          # DESTINATIONS for apps: domains; for xray/sing-box: proxy server
```

Without ETW (non-elevated), only PTR is available, so fake-IP destinations show no domain.

---

### 4.7 Running elevated safely: binary planting and exploit mitigations
netattrib is meant to run as administrator, and it is often started from wherever it was
downloaded. Windows looks for an executable's DLLs **in the executable's own folder first**. Before
this was fixed, a dummy `tdh.dll` placed next to `netattrib.exe` was loaded instead of the system's
(the process failed with `0xC0000139`), so a malicious DLL dropped beside it would have run with
administrator rights. Rust's `std::process::Command` searches the same folder for a bare program
name: a planted `explorer.exe` there ran when the GUI opened a URL or Explorer.

* **Imported DLLs**: linked with `/DEPENDENTLOADFLAG:0x800` (`.cargo/config.toml`), as System
  Informer is. The loader resolves `tdh`, `iphlpapi`, `wintrust`, `opengl32` and the rest from
  System32 only. Verified with `tdh.dll`, `wintrust.dll` and `iphlpapi.dll` planted beside the
  release exe: it runs normally.
* **DLLs loaded at run time**: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` is the
  first call in `main()`.
* **Explorer and the browser hand-off**: started as `%SystemRoot%\explorer.exe` by absolute path.
* **Exploit mitigations**: Control Flow Guard (`-C control-flow-guard=checks`; the prebuilt
  standard library is not instrumented) and CET shadow-stack compatibility (`/CETCOMPAT`, x64), on
  top of the defaults (ASLR with high entropy, DEP). `dumpbin` shows *Control Flow Guard* and *CET
  compatible*, and `Get-ProcessMitigation` reports *UserShadowStack: ON* for the running GUI on a
  CET-capable CPU.
* **Manifest** (`build.rs`): `asInvoker` (never auto-elevated by installer detection), Common
  Controls 6, Windows 10/11 `supportedOS`, `longPathAware`. DPI awareness is left to winit, which
  sets it when the window opens.

## 5. Usage

```text
netattrib [--gui | --no-gui]
          [--filter-exe NAME]... [--filter-pid PID]... [--filter-path GLOB]... [--tree]
          [--group] [--json-lines | --csv [--raw-csv]] [-o FILE] [--log FILE] [--summary FILE]
          [--dns-events] [--hash] [--listening] [--include-loopback] [--no-bytes]
          [--no-etw] [--poll-ms MS] [--no-rdns] [--dns-wait-ms MS] [--duration SECS] ...
```

| Goal | Command |
|---|---|
| **Desktop GUI** (default without arguments, e.g. double-click) | `netattrib` or `netattrib --gui` |
| …limited to Word and its children, with a JSONL audit log | `netattrib --gui -e winword --tree --log C:\logs\net.jsonl` |
| Console live table of everything (the old no-argument behavior) | `netattrib --no-gui` |
| **Mode A**: Word's connections, live | `netattrib --filter-exe winword.exe` |
| …including child processes and its DNS lookups | `netattrib -e winword --tree --dns-events` |
| …one specific instance | `netattrib --filter-pid 4512` |
| …anything under the Office install | `netattrib --filter-path "*\Microsoft Office\*"` |
| **Mode B**: live per-executable view | `netattrib --group` (`--sort tx\|rx\|conns\|remotes\|name`) |
| SIEM: event stream | `netattrib --json-lines -o C:\logs\net.jsonl` or `… \| your-shipper` |
| SIEM: per-binary aggregates every 60 s + full summary at exit | `netattrib --group --json-lines --interval 60000` |
| Console view **and** a JSONL audit log at once | `netattrib --group --log C:\logs\net.jsonl --summary C:\logs\summary.jsonl` |
| Inventory capture for 10 minutes as CSV | `netattrib --csv --duration 600 -o inventory.csv` |
| Include listeners / bound UDP sockets | `--listening` |
| Word behind a local system proxy (`127.0.0.1:10808`) | `netattrib -e winword` (loopback is included with any process filter) |
| Loopback in an unfiltered console run | `--include-loopback` |

Executable selectors try both the original pattern and an optional `.exe` suffix. Both executable
and path filters are case-insensitive globs: `*` matches any sequence and `?` one original Unicode
scalar, even if case conversion expands it. A missing startup PID is **not** pinned (§4.1).

`--no-color` and `NO_COLOR` disable styling, not cursor support. Without stdout VT support or
with `--group -o FILE`, text mode writes a final plain summary instead of interactive frames.

Mode B (TUI): the top pane shows executables (PIDS, ACT active, TOTAL connections, RMT unique remotes,
TX/RX, USER, DESTINATIONS collapsed by domain, PATH). The bottom pane shows live connections, most
recent activity first; rows that moved data in the last 2 s are highlighted. The window size is
re-read every frame and immediately after a resize. Press Ctrl+C to quit; a plain-text summary is
printed after the alternate screen closes.

Stream table: columns adapt to the window width. Low-value columns (TX/RX, DIR, PATH, LOCAL, DOMAIN)
are dropped first on narrow terminals, the header is re-printed on resize, and text is fitted to the visible width.
Timestamps in the table are `HH:MM:SS.mmmZ` (UTC) under a date banner; exports use full ISO-8601
UTC with microseconds.

**Desktop GUI** (egui/eframe, OpenGL). It is laid out like Resource Monitor's Network tab next to
Process Explorer's tree, and runs on the same capture engine as the console modes:

* **Top bar**: toggles and actions on the left, the capture status on the right. Filtering by
  address, domain, protocol or state is done from the column headers (*Column filters* below).
  *Hide background noise* (on by default) hides multicast/broadcast destinations, ports 137, 138, 1900, 5353 and 5355 on either
  end, and **self-loopback**: a process connected to itself on 127.0.0.1 (Intel's `esrv_svc.exe`
  does this constantly). Loopback between two *different* processes, such as an application and
  its proxy, is never hidden. *Keep closed history* (on by default) keeps closed
  connections in the table, the newest 2000 of them. Turned off, they disappear 10 s after
  closing. *Clear history* empties it at once. *Export…* saves a pinned snapshot of the visible Connections rows in their current order as CSV or a JSON array through the standard Save dialog. Field names follow
  §5.1, byte counts are raw, `state` is the displayed state and `tcp_state` the socket's,
  `peer_process`/`peer_pid` name the other end of loopback rows, and `signature`
  (`signed`/`unsigned`/`invalid`/`unavailable`) and `signer` describe the process's image. *Clear filters*
  appears while any column is filtered and removes all column filters. On the right, a
  status indicator shows *ETW capture active* (green) or *Polling only* (amber), plus
  elevation; hover it for the reason ETW is off and for where settings are stored. When not elevated, *Restart as administrator* relaunches through
  UAC with the same arguments. If the window is too narrow for one row, the status moves to a
  row of its own.
* **Settings → Language** switches the interface between English and Russian. The choice is
  saved with the other window settings; technical table headers and CSV/JSON schemas stay in English.
* **Port lookup** lists observed TCP listeners, UDP binds, and local and remote connection
  endpoints in either capture mode, without `--listening`. It shares the Connections table's
  sorting, header filters, resizing, and column reordering. Use *Contains…* in the Port
  header filter for partial matches (for example, `1` matches `135` and `1080`), or tick
  exact values in the checklist. Port and PID sort numerically. Click a row to inspect its
  owner, or right-click for more actions. Shared binds show each observed owner.
* **File lookup** accepts a full Windows file path or a file selected with *Browse…*. Windows
  Restart Manager reports current holders without interrupting capture, not file history or
  every open handle. Results are labeled with the submitted path. Matched live process
  instances link to *Process details* and *Process flows*; unmatched holders still show their PID.
* **Process details** has three tabs. *Overview* shows the command line, working directory,
  start time, account, image signature and publisher, and SHA-256 when collected. It also
  shows the observed launch chain, connection attribution, and service names, descriptions,
  and registry paths without inferring which service launched a shared host.
  *Resources* samples live memory, CPU, I/O, handles, and threads every two seconds while open.
  *Environment* reads one snapshot when opened and lets you filter and copy individual entries.
  Environment values may contain secrets. Deep inspection runs only for the selected instance;
  that selection can still show cached values after exit. Protected processes may deny
  individual queries. Working directory and environment require native x64 PEB access.
  *Process flows* scopes the connection table to that instance; other filters still apply.
* **Process tree** (left, at least 220 px wide). *All / User / System* scopes the tree **and**
  the table by the account a process runs as. *User* means the current user's SID; *System*
  covers SYSTEM, LOCAL/NETWORK SERVICE and service, DWM and font-driver accounts.
  Without SID evidence a process belongs to *All* only, not *User* or *System*. In *User*, system processes that are
  parents of user processes stay visible, dimmed, to keep the hierarchy. The **process search**
  (Ctrl+F, with a clear `×` inside the box) matches a name, a hosted service, or an exact PID.
  It prunes the tree to the matches, their parents and their children, and highlights and
  scrolls to them, but it never changes the table. The table follows only a click on a
  process: that process **and all its descendants**; click it again or `×` to clear. The
  tree is parent → child by PPID, ordered by creation time; the parent’s known lifetime must contain the child’s start. Processes with active connections are
  green with a count, and collapsed nodes show `+N` for connections below them. *Only with
  connections* prunes everything else, and `+`/`−` expand or collapse all. Exited processes
  remain readable and carry an *Exited* label. Right-click a process in the tree, connection
  table, or port table to show details or flows, look up holders of its executable, or copy its
  PID or path. The tree menu also offers *Open file location*, *Check Executable Hash on
  VirusTotal*, and *Terminate process…*. The VirusTotal
  item hashes the image (SHA-256, in the background, unless `--hash` already did) and opens
  its report in the browser. Only the hash leaves the machine, as part of the URL; the file is
  never uploaded. Terminating asks for confirmation, refuses a PID that now belongs to a
  different process, and refuses critical system processes, which would crash Windows.
* **Signatures.** The GUI checks embedded Authenticode and system catalogs offline, without
  fetching certificates or checking revocation. Package origin is not file verification.
  `Unavailable` means evidence could not be collected, not unsigned or invalid. A hash or signature
  describes the file read at the current path, not necessarily the bytes originally loaded.
* **Connection table**: Process · PID · Local Address · Local Port · Remote Address · Remote Port · Domain · Proto · State ·
  Sent · Recv. Sizes are shown as B/KB/MB/GB, or `—` where nothing is counted (polling mode, or
  TCP with `--no-bytes`). Domain labels distinguish own-instance evidence, IP-only hints and PTR (§4.3). Click a header to sort. Rows with traffic in the last 2 s are bold, and
  closed connections show a red `CLOSED`. Both port columns sort numerically and missing ports
  appear as blank cells. Drag the header left or right to move the column, or drag its
  right edge to resize it: the columns after it move along, and once they no longer
  fit the table scrolls horizontally. Double-click a column's header or right edge to fit it to
  its contents: the widest of its title and its text in every row the filters leave, not only
  those on screen. (The double-click's first click would re-sort; that is undone.) Defaults and
  minimums: Process 140/60 px, PID 65/45, Local and Remote Address 150/70,
  Local Port 100/60, Remote Port 110/60, Domain 200/90,
  Proto 60/40, State 90/50, Sent and Recv 75/50. Values never widen a column by themselves: long
  ones are cut off, because a column that grows with its widest value shifts every column to
  its right. Titles too narrow for their column end in `…`. Both tables keep column order
  and widths across live refreshes and view switches; Connections also saves widths across restarts.
  **Column filters**, Excel's AutoFilter: every header has a funnel button at its right edge,
  gray while the column is unfiltered and cyan while it is filtered. A click on it opens a popup
  and never sorts. The popup has a *Contains…* search box, a case-insensitive substring of
  what the column shows, applied as you type. It also lists the column's distinct values with
  their row counts, *(Blanks)* last, to tick and untick, with *(Select All)* above them and
  *Clear Filter* below. As in Excel, a column's list shows the values left by the filters on the
  *other* columns, and filters on several columns combine. The table is live, so what you
  tick also decides what happens to values that appear later. Untick a few, and new values
  still show. Clear *(Select All)* and tick a few, and nothing else does. Sent and Recv have no
  list (byte counts are too varied), only the search box. While any column is filtered, the
  status bar names the columns and the top bar shows *Clear filters*. Column filters last for
  the session, and *Export…* saves what they leave. Right-click a row to *Copy remote IP:port*, *Copy
  resolved domain*, *Copy row*, or *Look up* the IP or domain on VirusTotal (reputation, passive
  DNS, WHOIS). The IP lookup is offered only for public addresses, not private, loopback or
  fake-IP ones. The menu can also filter the table to the row's process, or to the process at
  the other end of a loopback connection. *Close Connection* drops an IPv4 TCP connection and
  resets the remote end (`SetTcpEntry` with `MIB_TCP_STATE_DELETE_TCB`, as System Informer
  does); the application may simply reconnect. It needs administrator rights, and Windows has
  no equivalent for IPv6 or UDP, so the item is disabled, with the reason on hover, in those
  cases and for closed rows. The menu stays with the row it was opened on, even if the table
  re-sorts while it is open.
* **Local proxies and loopback.** Behind a system proxy (v2rayN, Clash and similar in "System
  Proxy" mode), an application's only sockets go to `127.0.0.1:<port>`. netattrib pairs reversed tuples only for unique reciprocal matches with overlapping lifetimes; ambiguous peers remain unknown. The application's row shows the State `PROXY/LOCAL` and,
  in the Domain column, *via xray.exe (64056)*, the process that owns the port. The proxy's
  accepting end shows `LOCAL/IN` with *from WINWORD.EXE (4512)*. The proxy's own upstream
  connections show where the traffic actually went. Loopback capture is always on in the GUI.
* **Settings** survive restarts: window position, size and maximized state, the width of the
  process panel, the table's column widths, *Hide background noise*, *Keep closed history*,
  *Only with connections* and the *All / User / System* scope. They are stored in
  `%APPDATA%\netattrib\data\app.ron`.
  **Portable mode**, as in System Informer: create an empty `netattrib.settings.ron` next to
  `netattrib.exe` and settings are kept in that file instead, with nothing written to the
  profile. *Restart as administrator* passes the selected toggles, scope, language and column widths directly to the new instance.

The window samples the engine once a second on a background thread (`gui-sampler`) and renders
an immutable snapshot, so the UI never holds the lock the ETW consumer needs. `--log` and
`--summary` work alongside the window. The log gets `shutdown` closes; the summary is taken first. Started
from Explorer, the console window netattrib was given is released at startup. Its standard
handles are then invalid, so the processes it starts (Explorer, the browser) get none. (Before
this was fixed, opening a URL failed with "os error 6", `ERROR_INVALID_HANDLE`.) Started from a
terminal, the console stays attached for diagnostics, and Ctrl+C there closes the window.

### 5.1 Event record schema (`--json-lines`)

Use **`--json-lines` for lossless machine records** (including escaped control characters and
structured DNS answers). Native paths retain UTF-16 for matching and file operations; Unicode
output may replace unpaired surrogates for display. Event CSV folds IP version into `proto`, omits
`session_id` and joins answers with semicolons. DNS records describe resolver results, **not**
connections to port 53: IP version, endpoint addresses, ports and direction are null/blank.

**Schema change (M5):** record and aggregate `bytes_sent` and `bytes_recv` are `Option<u64>`.
Unavailable values are JSON `null`, blank CSV cells and `—` on screen. Measured zero stays `0`.
`bytes_coverage` is `full` (TCP and UDP enabled), `udp_only` (UDP measured under `--no-bytes`,
`U:` for partial totals), or `unavailable` (polling, disabled TCP or a non-flow record).
Coverage describes collection capability, not a guarantee against loss.

CLI `--csv`, GUI CSV and Copy Row prefix formula-like text with an apostrophe. Numeric fields
are unchanged; clipboard tabs and line breaks are escaped. Use `--csv --raw-csv` only with trusted
machine consumers. Append requires a record boundary and a matching CSV header. Start a new file
when upgrading the schema. `--log` and `--summary` are JSONL regardless of the primary format.

| Field | Example | Notes |
|---|---|---|
| `ts` | `2026-10-21T14:03:22.123456Z` | UTC, event time (ETW timestamp or poll time) |
| `event` | `open` | `open` `state` `close` `listen` `dns` |
| `pid`, `ppid`, `session_id` | `4512`, `1200`, `1` | |
| `process`, `path` | `WINWORD.EXE`, `C:\Program Files\…\WINWORD.EXE` | `path` null if undeterminable |
| `user`, `sid` | `CONTOSO\alice`, `S-1-5-21-…` | null when access is denied |
| `sha256` | | with `--hash`, once computed |
| `services` | `Dnscache` | svchost-hosted services sharing the PID |
| `proto`, `ip_version` | `TCP`, `4` | `DNS` for dns records |
| `local_ip`, `local_port`, `remote_ip`, `remote_port` | | IPv4-mapped IPv6 normalized to IPv4 |
| `domain`, `domain_source` | `ecs.office.com`, `dns-client` | `dns-client`, `dns-ip-hint` or `ptr` (§4.3) |
| `state`, `direction` | `ESTABLISHED`, `out` | `direction`: `out` `in` `?` |
| `bytes_sent`, `bytes_recv`, `bytes_coverage`, `retransmits` | | Cumulative at record time; see M5 above |
| `duration_ms` | | close records: connection lifetime |
| `source` | `etw` | `etw`: ETW observed the socket, including sockets a poll found first and ETW then confirmed (§4.5); `poll`: seen only by table polls; `snapshot`: present at the first successful sample |
| `attribution` | `exact` | `exact` `inferred` `exited` (see §4.1) |
| `reason` | `disconnect` | close records |
| `dns_status`, `answers` | `0`, `["13.107.42.14"]` | dns records only |

Aggregate/summary records (`--group` with an export format, `--summary`): `process`, `path`, `user`,
`sha256`, `pids[]`, `active`, `connections`, `tcp`, `udp`, `bytes_sent`, `bytes_recv`, `unique_remotes`,
`first_seen`, `last_seen`, `remotes[]` (`ip`, `domain`, `last_port`, `connections`, bytes, `last_seen`),
and `dns_queries[]` (`name`, `count`). `pids_truncated` and `dns_truncated` signal evidence lost
at collection caps. `dns_omitted` counts retained names omitted from this view. A capped PID count
(`+`) is a lower bound. Incremental exports track mutations, not `last_seen` as a cursor.

---

## 6. Build & run

**Download a release.** Get `netattrib-v<version>-windows-x64.zip` from
[Releases](https://github.com/mangoost-sec/netattrib/releases) and check it against the published
SHA-256 before running it:

```powershell
(Get-FileHash .\netattrib-v1.1.0-windows-x64.zip -Algorithm SHA256).Hash
Get-Content .\netattrib-v1.1.0-windows-x64.zip.sha256
```

The two hashes must match (letter case does not matter).

**Prerequisites** (building from source)
* Rust ≥ 1.95 with the MSVC toolchain: `rustup default stable-x86_64-pc-windows-msvc`. (1.95 is
  required by egui/eframe 0.37, which the GUI uses.)
* Visual Studio Build Tools (the "Desktop development with C++" workload, which includes the Windows SDK)
  so the MSVC linker is available.

```powershell
cargo build --release          # -> target\release\netattrib.exe (static CRT, Windows DLL imports)
cargo test
powershell -ExecutionPolicy Bypass -File scripts\package-release.ps1   # release zip + SHA-256 in dist\
```

`scripts/package-release.ps1` builds the release, then writes
`dist\netattrib-v<version>-windows-x64.zip` (the exe, both READMEs and `LICENSE`) and its `.sha256`
file. The version comes from `Cargo.toml`, and the script refuses to package an exe that reports a
different one.

Release profile: `opt-level = 3`, fat LTO, one codegen unit, stripped, `panic = "abort"`. Measured
on this project: thin LTO gave a **6 % larger** exe and only builds faster, so fat LTO stays. Abort
gives a **20 % smaller** exe than unwind. A panic hook attempts emergency cleanup before abort. It cannot guarantee STOP or delivery of buffered output.

Hardening (`.cargo/config.toml`, applied to every build): `/DEPENDENTLOADFLAG:0x800`, Control Flow
Guard and `/CETCOMPAT` (§4.7). `build.rs` embeds the icon (`assets/netattrib.ico`, drawn by
`scripts/make-icon.ps1`), version information (Explorer's *Details* tab, Task Manager) and the
manifest. It needs `rc.exe` from the Windows SDK, which the Build Tools workload installs. The
hardening, signature checks, settings persistence and resources together took the exe from
6.1 MB to 6.8 MB (+12 %); the parts were not measured separately.

**Run**
* **Recommended: an elevated prompt** (Run as Administrator). ETW capture is enabled and
  `SeDebugPrivilege` is turned on automatically for owner lookups.
* Alternatively, add the account to *Performance Log Users* (`net localgroup "Performance Log Users"
  <user> /add`, then log off and on) for ETW without full admin. Owner lookups for other users'
  processes will then be limited.
* Non-elevated: it works in polling mode and says so on stderr. Status and diagnostics always go to
  **stderr**, so stdout stays clean for pipes.
* `NetAttrib-<pid>` is a separate real-time session. Normal teardown checks STOP by handle;
  console close and panic cleanup are best effort. A later startup can clean up a marked orphan
  only after checking the session GUID, mode, handle and owner absence. Uncertain cases are left alone.

**ETW self-test** (elevated): `powershell -ExecutionPolicy Bypass -File scripts\etw-selftest.ps1`.
It drives a child process through DNS resolution plus five short HTTP connections while a deliberately
aggressive 250 ms table poll races ETW delivery. It checks capture, ETW sourcing, exactly one open and
one close per socket, local/remote orientation, byte counters, attribution and DNS correlation. The
result is written to `selftest-result.txt`.

---

## 7. Verification status

| Area | Status |
|---|---|
| Current audit stack | Windows x64 MSVC `cargo test --frozen`: 232 passed, 3 ignored (two benchmarks and live Restart Manager). Release check and Clippy passed with two existing warnings. Offline PowerShell checks do not start a capture. |
| Historical only | Earlier Windows 11 polling, GUI and PE checks are not verification of this revision. An older elevated self-test passed 6 of 7 checks and exposed a poll/ETW race; deterministic tests now exercise it. |
| Still required | Rerun elevated ETW and DNS, live polling and loss/load tests, interactive GUI, UAC, TUI and release-artifact checks on Windows. ARM64 is not verified. |

---

## 8. Known limitations

* **DNS that bypasses the Windows resolver** (DNS-over-HTTPS, or browsers' built-in resolvers) produces no
  DNS-Client events. Those flows fall back to PTR names, which are often CDN hostnames.
* **QUIC/HTTP3** traffic appears as UDP flows (closed after `--udp-idle`, default 60 s). There is no TCP
  state for it.
* **Proxies and VMs**: traffic is attributed to the process that owns each *socket*. With a TUN proxy
  you see both the application's connection to a fake IP and the proxy core's upstream connection
  (§4.6). With a system-proxy setup, the application talks to `127.0.0.1:<port>`. That
  connection is shown, attributed to the application and labelled with the proxy process (GUI:
  `PROXY/LOCAL`). The proxy's upstream connections show where the traffic went, but which
  application caused which upstream connection is not knowable from socket data alone. WSL/Hyper-V guest
  traffic appears under `vmmem`/`vmcompute`, not under the process inside the VM.
* **Bytes** exist only in ETW mode, and only from when monitoring starts. Connections that predate
  startup report bytes from that point on.
* **Several services in one svchost** share a PID; `services` is a best-effort list for the verified host instance, not proof of which service made a connection.
* Loopback traffic is excluded only in the unfiltered console modes, unless `--include-loopback` is
  given. The GUI and any `--filter-exe/-pid/-path` run include it.
* **Signature checks are offline**: certificate revocation is not checked, so a binary signed with a
  certificate revoked after the fact still shows as signed. Signatures are checked in the GUI only;
  the console outputs carry no signature fields.
* **Close Connection** works for IPv4 TCP only. It refuses unverifiable targets: the process
  instance and Windows TCP creation timestamp must agree when the menu opens and at the click,
  and the socket cannot be newer than the displayed flow. The TCP timestamp is not a unique
  socket ID, and Windows deletes by endpoint tuple, so reuse between the final check and deletion
  cannot be ruled out. An application may reconnect at once.
* **Terminate process** requires a matching, nonzero process creation time and a successful
  noncritical result on the same handle used to terminate. The process can still exit or change
  criticality after the check.

---

## License

MIT — see [LICENSE](LICENSE). © 2026 MANGOOST.
