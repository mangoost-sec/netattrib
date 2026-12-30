# netattrib v2.0.0-rc.1

**Pre-release for live Windows runtime testing** — live ETW capture, the elevated
`scripts/etw-selftest.ps1` test, interactive GUI checks and UAC relaunch checks have
not yet been run on this build.

## Highlights

PR 1A–PR 5 fixed 76 audit findings and hardened four additional preconditions for
unsafe code. All 232 unit and regression tests passed on Windows x64.

- ETW callbacks and session cleanup now handle failures more safely. Process and
  flow tracking better distinguish reused PIDs and endpoints.
- Native queries validate buffer bounds and preserve Windows wide paths. DNS caches
  and flow history have tighter limits, and loss reports distinguish events from buffers.
- Exports check file boundaries and CSV headers. GUI fixes improve responsiveness
  during exports and keep stale results out of cleared views.

## Breaking changes and migration

- `bytes_sent` and `bytes_recv` are now `Option<u64>` on records and aggregates.
  Missing measurements are JSON `null` or blank CSV cells, not zero. Check
  `bytes_coverage` (`full`, `udp_only` or `unavailable`) before comparing totals.
- DNS completions carry resolver answers, not port-53 endpoints. Endpoint fields
  are empty on these records.
- CSV exports protect against spreadsheet formulas by default. Start a new CSV
  for the changed header. Use `--csv --raw-csv` only for trusted machine consumers.
- `Signature::Unavailable` means verification evidence could not be collected.
  A `\WindowsApps\` path alone no longer qualifies an image as `Signed`.
- Process attribution uses the strict `[created, exit)` interval. Events at or
  after exit no longer match that process instance.
- Check `pids_truncated` and `dns_truncated` for collection limits. `dns_omitted`
  counts retained DNS names left out of the displayed aggregate.

## Windows x64 download

Verify `netattrib-v2.0.0-rc.1-windows-x64.zip` against the accompanying `.zip.sha256`
file before extracting `netattrib.exe`, both READMEs and `LICENSE`.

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
