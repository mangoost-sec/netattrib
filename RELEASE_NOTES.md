# netattrib v2.0.0

This release changes how netattrib reports missing measurements, DNS evidence and
process ownership. **If you export data, update your parser and start new CSV files
before upgrading from v1.1.0.**

## Highlights

- ETW callbacks validate event layouts before decoding them. Session cleanup checks
  ownership, and flow tracking handles delayed events and reused PIDs and endpoints.
- Native queries check buffer bounds and preserve Windows wide paths. DNS caches,
  pending events and flow history have tighter limits.
- GUI exports save a snapshot of the visible rows in their current order without
  blocking the window. Clearing history keeps stale results out of the view.

`v2.0.0-rc.1` underwent maintainer Windows smoke validation prior to promoting `v2.0.0`.

## Breaking changes and migration from v1.1.0

### Update parsers and dashboards

- **Bytes can be unknown.** `bytes_sent` and `bytes_recv` are `Option<u64>` on
  records and aggregates. Expect JSON `null`, blank CSV cells or `—` on screen.
  Keep measured zero as `0`. Check `bytes_coverage` before comparing totals:
  `full` enables TCP and UDP, `udp_only` counts only UDP under `--no-bytes`
  (`U:` on partial totals), and `unavailable` means no measurement. Polling does
  not supply bytes. Coverage does not guarantee loss-free capture.
- **DNS completions are not port-53 connections.** Read `dns_status` and `answers`
  instead of inferring a peer. IP version, endpoint addresses, ports and direction
  are null or blank where present. Event CSV joins answers with semicolons;
  JSON Lines preserves the array.
- **Domain evidence has a source.** `dns-client` matches a process instance;
  `dns-ip-hint` can come from another process and `ptr` is reverse DNS. A flow
  retains passive evidence from observation time. Read `domain_source` on JSON
  aggregate remotes too. Named `top_remotes` in aggregate CSV now use
  `source:domain|ip(count)`. Use `--no-rdns` to prevent reverse lookups even when
  passive evidence exists.
- **Aggregates can be incomplete.** `pids_truncated` and `dns_truncated` signal
  collection limits. A PID count marked `+` is a lower bound. `dns_omitted` counts
  retained names left out of this view, not names lost at collection. Incremental
  exports track changes, so do not discard updates with unchanged `last_seen`.
  Final summaries count `active` after pending events are replayed but before
  synthetic `shutdown` closes appear in the event log.

### Rotate files and check automation

- **CSV headers changed.** Match columns by name: event CSV has 29 columns,
  aggregate CSV 21 and GUI CSV 21. Appending requires a matching header and
  complete rows. End existing JSONL files with a complete object and newline.
  Keep `-o`, `--log`, `--summary` and GUI exports on distinct files, including
  aliases. `--log` and `--summary` always write JSON Lines.
- **Spreadsheet protection is on by default.** CLI and GUI CSV and Copy Row prefix
  formula-like text with an apostrophe. Clipboard tabs and line breaks are escaped.
  Prefer `--json-lines` for structured data. Only use `--csv --raw-csv` with trusted
  machine consumers; it does not restore the old schema.
- **Check exit status and diagnostics.** Required capture and output failures,
  including write and flush errors, are reported even if other outputs succeed.
  Queue acceptance is not a write count. Monitor lost ETW events and lost real-time
  buffers separately; unavailable or stale counters do not mean zero. An existing
  session with uncertain ownership is left alone.
- **Review console scripts.** Out-of-range `--duration` and `--udp-idle` values are
  rejected. `--no-color` disables styling, not cursor movement. Without VT support
  or with `--group -o FILE`, grouped text output is a final plain summary.

### Review attribution, filters and trust rules

- **New process bindings use `[created, exit)`.** An event at or after exit cannot
  establish ownership. Only an already bound flow can accept corroborated trailing
  events. `snapshot` means present at the first successful sample, not proof the
  flow predates startup. Ambiguous loopback peers remain unknown.
- **Recheck filters.** Tree inheritance requires the parent to be alive at the
  child's start. `--filter-pid` pins a running instance; an absent startup PID
  triggers a warning and matches by PID alone. Executable globs also try an `.exe`
  suffix, and `?` matches one original Unicode scalar. Displayed paths can replace
  unpaired surrogates, so do not use display text as file identity. In the GUI,
  processes without SID evidence appear only in **All**, not **User** or **System**.
- **Allow `unavailable` in GUI signature exports.** `Signature::Unavailable` means
  evidence could not be collected, not `unsigned` or `invalid`. A WindowsApps path
  or package origin alone no longer qualifies an image as `signed`. Offline checks
  use embedded signatures and catalogs. Hashes and signatures describe the file
  read at the current path, not necessarily the bytes originally loaded.

## Windows x64 download

Download `netattrib-v2.0.0-windows-x64.zip` and its `.zip.sha256` file. Compare the
ZIP's SHA-256 with the first value in the checksum file before extracting
`netattrib.exe`, both READMEs and `LICENSE`. Run as administrator for full ETW
capture; without elevation, netattrib can fall back to polling.

---

# netattrib v1.1.0

netattrib v1.1.0 adds tools for finding which Windows process owns a port or holds a file,
and for inspecting that exact process instance without leaving the network view.

## Highlights

- **Port lookup and shared table controls.** Look up TCP listeners, UDP binds, and observed
  local or remote connection endpoints. Connections and Port lookup share Excel-style column
  filters, sorting, resizing, auto-fit, and drag-to-reorder headers. Connections now shows
  separate **Local Address**, **Local Port**, **Remote Address**, and **Remote Port** columns,
  with numeric port sorting.
- **Process details.** Overview shows the command line, working directory, start time, account,
  image signature and publisher, SHA-256 when collected, and service display names, descriptions,
  and registry paths. Resources samples CPU, memory, I/O, handles, and threads while open.
  Environment loads one snapshot on demand and supports filtering and copying individual entries.
- **File lookup.** Enter a path or use the native Windows file picker. Windows Restart Manager
  reports current holders without interrupting capture. Right-click workflows connect details,
  flows, and executable holder lookup to the selected process instance; unverified holders
  are listed without a process link.
- **English and Russian GUI.** Switch languages in Settings. Technical table headers and
  CSV/JSON schemas remain in English.
- **Attribution and action safety.** ETW reconciliation preserves connection lifecycle events
  while resolving process generations and avoids assigning stale traffic to a new owner after
  endpoint-tuple reuse. Close Connection and Terminate Process refuse targets they cannot
  revalidate. Windows still closes IPv4 TCP connections by endpoint tuple, so a race remains
  between the final check and deletion.

## Download

| File | Size | Contents |
|---|---:|---|
| `netattrib-v1.1.0-windows-x64.zip` | 3,500,009 bytes | `netattrib.exe`, `README.md`, `README_RU.md`, `LICENSE` |
| `netattrib-v1.1.0-windows-x64.zip.sha256` | 99 bytes | SHA-256 checksum in `sha256sum` format |

SHA-256 of the release ZIP:

```text
cfc128b8e202f65ec9c86d53187c644f1899262cc5c8965c131ed363465674be
```

Verify the archive before running it. In PowerShell, compare the computed hash with the first
value in the checksum file (case does not matter):

```powershell
(Get-FileHash .\netattrib-v1.1.0-windows-x64.zip -Algorithm SHA256).Hash
Get-Content .\netattrib-v1.1.0-windows-x64.zip.sha256
```

In Git Bash, WSL, or Linux:

```sh
sha256sum -c netattrib-v1.1.0-windows-x64.zip.sha256
```

The portable x64 build runs on Windows 10/11 or Windows Server. Run it as administrator
for full ETW capture; without elevation it falls back to polling. See `README.md` in the
archive for usage and limitations.

Release verification on Windows x64: 121 tests passed; three were ignored (two benchmarks
and the live Restart Manager test).

---

## Кратко по-русски

В netattrib v1.1.0 появились поиск владельцев портов, поиск процессов, удерживающих файл
(через Windows Restart Manager), и подробности процесса: сведения о запуске, текущие
показатели ресурсов и переменные окружения по запросу. В таблицах соединений и портов
доступны фильтры в стиле Excel, сортировка, изменение ширины и порядка столбцов.
Интерфейс можно переключать между русским и английским; технические заголовки остаются
на английском. Исправлена обработка событий ETW при повторном использовании сетевых
адресов и портов; опасные действия отменяются, если цель не удаётся подтвердить.
Перед запуском проверьте SHA-256 архива. Документация на русском — в `README_RU.md`.
