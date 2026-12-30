//! "Export…": the rows currently shown in the connection table, as CSV or a JSON array.
//! Field names follow the `--json-lines` / `--csv` record schema; byte counters are raw.
//! `state` is what the table shows (`PROXY/LOCAL` for loopback), `tcp_state` the TCP state, and
//! `peer_process` / `peer_pid` the local process at the other end of a loopback connection.
//! `signature` is `signed`, `unsigned`, `invalid` or `unavailable` (empty while unchecked) and
//! `signer` the certificate's subject name.

use crate::output::Reservations;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use super::snapshot::Conn;
use crate::output::{csv_field, Obj};
use crate::process::Process;
use crate::util::{iso8601, FileTime};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Csv,
    Json,
}

impl Format {
    /// By extension; anything other than `.json` is written as CSV.
    pub fn for_path(p: &Path) -> Self {
        match p.extension().and_then(|e| e.to_str()) {
            Some(e) if e.eq_ignore_ascii_case("json") => Format::Json,
            _ => Format::Csv,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Format::Csv => "CSV",
            Format::Json => "JSON",
        }
    }
}

const CSV_HEADER: &str = "process,pid,path,signature,signer,proto,local_ip,local_port,remote_ip,\
remote_port,domain,domain_source,state,tcp_state,direction,peer_process,peer_pid,bytes_coverage,bytes_sent,\
bytes_recv,last_activity";

/// `netattrib-20261021-140322` (UTC), the suggested file name.
pub fn default_stem(now: FileTime) -> String {
    let digits: String = iso8601(now).chars().filter(char::is_ascii_digit).collect();
    format!("netattrib-{}-{}", &digits[..8], &digits[8..14])
}

pub fn write(
    path: &Path,
    format: Format,
    rows: &[&Conn],
    reserved: &Reservations,
) -> io::Result<()> {
    reserved.check_export(path)?;
    replace(path, reserved, |f| {
        let mut writer = BufWriter::new(f);
        let mut row = String::with_capacity(512);
        match format {
            Format::Csv => writeln!(writer, "{CSV_HEADER}")?,
            Format::Json => writer.write_all(b"[\n")?,
        }
        for (i, c) in rows.iter().enumerate() {
            row.clear();
            match format {
                Format::Csv => {
                    csv_row(&mut row, c);
                    row.push('\n');
                }
                Format::Json => {
                    if i != 0 {
                        row.push_str(",\n");
                    }
                    row.push_str("  ");
                    json_row(&mut row, c);
                }
            }
            writer.write_all(row.as_bytes())?;
        }
        if matches!(format, Format::Json) {
            if !rows.is_empty() {
                writer.write_all(b"\n")?;
            }
            writer.write_all(b"]\n")?;
        }
        writer.flush()
    })
}

/// The temporary file is exclusively created beside the target, so rename is
/// a same-volume replacement. Never truncate or remove the destination first.
fn replace(
    path: &Path,
    reserved: &Reservations,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let temp = path.with_file_name(format!(
        ".netattrib-{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    reserved.check_export(&temp)?;
    let mut f = File::create_new(&temp)?;
    let written = write(&mut f)
        .and_then(|_| f.flush())
        .and_then(|_| f.sync_all());
    drop(f);
    let result = written
        .and_then(|_| reserved.check_export(path))
        .and_then(|_| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn remote_ip(c: &Conn) -> Option<String> {
    let ip = c.key.remote.ip();
    (!ip.is_unspecified()).then(|| ip.to_string())
}

fn peer(c: &Conn) -> Option<&Process> {
    c.link.as_ref().and_then(|l| l.peer.as_deref())
}

fn signature_status(p: &Process) -> Option<&'static str> {
    p.signature
        .get()
        .map(|s| s.as_ref().map_or("unavailable", |s| s.status()))
}

fn csv_row(out: &mut String, c: &Conn) {
    let sig = c.proc.signature();
    let fields: [String; 21] = [
        c.proc.name.clone(),
        c.proc.pid.to_string(),
        c.proc.path.clone(),
        signature_status(&c.proc).unwrap_or_default().into(),
        sig.and_then(|s| s.signer())
            .map(str::to_string)
            .unwrap_or_default(),
        c.key.proto_label().into(),
        c.key.local.ip().to_string(),
        c.key.local.port().to_string(),
        remote_ip(c).unwrap_or_default(),
        c.key.remote.port().to_string(),
        c.domain
            .as_ref()
            .map(|d| d.0.to_string())
            .unwrap_or_default(),
        c.domain
            .as_ref()
            .map(|d| d.1.label().to_string())
            .unwrap_or_default(),
        c.state.into(),
        c.tcp_state.into(),
        c.dir.label().into(),
        peer(c).map(|p| p.name.clone()).unwrap_or_default(),
        peer(c).map(|p| p.pid.to_string()).unwrap_or_default(),
        c.coverage.label().into(),
        crate::output::csv_num(c.tx),
        crate::output::csv_num(c.rx),
        iso8601(c.last_activity),
    ];
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        csv_field(out, f);
    }
}

fn json_row(out: &mut String, c: &Conn) {
    let sig = c.proc.signature();
    let mut o = Obj::new(out);
    o.str("process", &c.proc.name)
        .num("pid", c.proc.pid as u64)
        .opt(
            "path",
            (!c.proc.path.is_empty()).then_some(c.proc.path.as_str()),
        )
        .opt("signature", signature_status(&c.proc))
        .opt("signer", sig.and_then(|s| s.signer()))
        .str("proto", c.key.proto_label())
        .str("local_ip", &c.key.local.ip().to_string())
        .num("local_port", c.key.local.port() as u64)
        .opt("remote_ip", remote_ip(c).as_deref())
        .num("remote_port", c.key.remote.port() as u64)
        .opt("domain", c.domain.as_ref().map(|d| &*d.0))
        .opt("domain_source", c.domain.as_ref().map(|d| d.1.label()))
        .str("state", c.state)
        .str("tcp_state", c.tcp_state)
        .str("direction", c.dir.label())
        .opt("peer_process", peer(c).map(|p| p.name.as_str()));
    match peer(c) {
        Some(p) => o.num("peer_pid", p.pid as u64),
        None => o.opt("peer_pid", None),
    };
    o.str("bytes_coverage", c.coverage.label())
        .number("bytes_sent", c.tx)
        .number("bytes_recv", c.rx)
        .str("last_activity", &iso8601(c.last_activity))
        .end();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_matches_field_count_and_stem() {
        assert_eq!(CSV_HEADER.split(',').count(), 21);
        // 2026-10-21T14:03:22Z
        let ft = 116_444_736_000_000_000 + 1_792_591_402 * crate::util::TICKS_PER_SEC;
        assert_eq!(default_stem(ft), "netattrib-20261021-140322");
        assert_eq!(Format::for_path(Path::new("a.JSON")), Format::Json);
        assert_eq!(Format::for_path(Path::new("a.csv")), Format::Csv);
    }
}

#[cfg(test)]
mod safety {
    use super::*;
    use crate::output::Reservations;
    use std::{fs, io};

    #[test]
    fn cli_and_export_reject_aliases_and_reserved_missing_files() {
        let dir = std::env::temp_dir().join(format!("netattrib-reserved-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("live.log");
        let other = dir.join("alias.log");
        let summary = dir.join("later.json");
        fs::write(&log, "open\n").unwrap();
        fs::hard_link(&log, &other).unwrap();
        let reserved = Reservations::new([&log, &summary]).unwrap();
        for (original, alias) in [
            (&log, log.clone()),
            (&log, other),
            (&log, dir.join(r"sub\..\LIVE.LOG")),
            (&summary, dir.join("LATER.json")),
        ] {
            assert!(Reservations::new([original, &alias]).is_err());
            assert!(write(&alias, Format::Json, &[], &reserved).is_err());
        }
        assert_eq!(fs::read_to_string(&log).unwrap(), "open\n");
        let mut active = fs::OpenOptions::new().append(true).open(&log).unwrap();
        let moved = dir.join("moved.log");
        fs::rename(&log, &moved).unwrap();
        assert!(write(&moved, Format::Json, &[], &reserved).is_err());
        active.write_all(b"close\n").unwrap();
        drop(active);
        assert_eq!(fs::read_to_string(moved).unwrap(), "open\nclose\n");
        assert!(!summary.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_export_preserves_original_and_removes_partial_temp() {
        let dir = std::env::temp_dir().join(format!("netattrib-replace-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("export.json");
        fs::write(&target, "original").unwrap();
        let result = replace(&target, &Reservations::default(), |f| {
            f.write_all(b"partial")?;
            Err(io::Error::other("injected failure"))
        });
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        write(&target, Format::Json, &[], &Reservations::default()).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "[\n]\n");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
