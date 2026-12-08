//! `pqc`: post-quantum readiness check. `pqc` alone audits this machine;
//! `pqc HOST...` adds hosts. On a terminal it prints a plain-language
//! report; otherwise (or with `--json`) one versioned JSON response on
//! stdout. Progress and diagnostics go to stderr.

mod fleet_ssh;

use fleet_ssh::{Collected, HostError, Note, Probe, SshScanConfig};
use pqc_core::bundle::{MAX_BUNDLE_BYTES, collect_local_bundle, validate_and_materialize_bundle};
use pqc_core::evidence::{ArchKind, HostFacts, InitSystem, OsKind, Reason, ServiceBinding, Snapshot};
use pqc_core::fleet::{
    DEFAULT_MAX_AGE, DiffVantage, ExpectResolvedOutcome, FleetHost, FleetIssue, FleetReport, FleetReportOptions, HostMode,
    HostSnapshotMeta, HostStatus, Vantage, build_fleet_report, evaluate_expect_resolved, host_diff, render_fleet_prompt,
};
use pqc_core::html::render_fleet_html;
use pqc_core::packet::{PacketError, fleet_packet, packet};
use pqc_core::policy::{Assessment, Finding, Gate, GateStatus, Policy, blocks, diff, disposition, evaluate};
use pqc_core::report::{
    HtmlOptions, Issue, Report, Section, SinceLast, batch_auto_prompt, batch_prompt, issues_prompt, plural, render_html, report,
    sanitize_path, severity_word, step_lines,
};
use pqc_core::scope::{Inventory, ScopeError, parse_endpoint_uri};
use pqc_core::store::{DecisionInput, Store, StoreError, StoredSnapshot};
use pqc_core::vantage_drift::check_vantage_disagreement_report;
use pqc_core::{Profile, canonical, collect, discover, hash, scope};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SKILL: &str = include_str!("../../../skills/pqc/SKILL.md");

const USAGE: &str = "usage: pqc [HOST[:PORT] ...] [--profile PROFILE] [--json] [--html FILE] [--strict] [--host NAME]

  Checks this machine (SSH keys and server, authorized_keys, known_hosts,
  trust store) and any hosts you name. Only name hosts you own or are
  authorized to assess. Run with sudo to include every account and sshd's
  effective configuration. Results are kept so each run shows what changed.

  Exit 0 when nothing you can fix now fails. Items waiting on others (servers
  pinned in known_hosts, trust-store roots) do not fail the exit code unless
  --strict is given. --host names this machine, instead of its hostname.

advanced: pqc [--db PATH] COMMAND
  check    [HOST[:PORT] ...] [--profile PROFILE] [--json] [--html FILE] [--strict] [--host NAME]
  report   [--snapshot N] [--profile PROFILE] [--strict] [--as-of UNIX_SECONDS] [--output FILE]
  prompt   [ISSUE_NUM ...] [--auto] [--snapshot N] [--profile PROFILE]
  collect  [--host NAME]   print what this machine holds as a bundle for import elsewhere; saves nothing
  scan     --inventory FILE|@HASH [--target ID] [--active] [--profile PROFILE] [--request-id ID]
  evaluate --snapshot N --profile PROFILE
  show     (inventory | history | snapshot N | assessment N PROFILE) [--as-of UNIX_SECONDS]
  diff     --from N --to N --profile PROFILE
  diff     --host NAME [--vantage all|local|probe] [--from N --to N] [--profile PROFILE]
  decision --input FILE
  packet   --snapshot N --profile PROFILE --target ID --finding HASH
  fleet    add NAME [SSH_TARGET] [--sudo] [--remote-bin PATH] [--endpoint URI ...]
           add NAME --probe-only --endpoint URI ...   (URI: ssh://HOST[:PORT] or tls://HOST[:PORT][?sni=NAME])
           add NAME --import [--endpoint URI ...]     never logged in to: bring its bundles here yourself
           add [NAME] --local [--endpoint URI ...]    this machine
           remove NAME
           list [--all] [--json]
           discover [--json]   hosts you could add, from ~/.ssh/config and Tailscale; contacts none of them
           scan [NAME ...] [--sudo] [--remote-bin PATH] [--bin-dir DIR] [--no-stage] [--no-probe | --probe-only] [--local]
                [--jobs N] [--max-age 7d] [--profile PROFILE] [--strict] [--expect-resolved HASH] [--html FILE] [--json]
                logs in to the fleet's SSH hosts to examine them, changing nothing, and probes their endpoints from here
           import --host NAME [FILE|-] [--profile PROFILE] [--strict] [--expect-resolved HASH]
           report [--profile PROFILE] [--max-age 7d] [--strict] [--redact-graph] [--html FILE] [--json]
                  the latest results of every host; --redact-graph leaves out which hosts share or trust a key
           packet --host NAME --finding HASH [--profile PROFILE]
           prompt [ISSUE_ID ...] [--host NAME] [--auto] [--profile PROFILE]
  skill    print the embedded agent skill (skills/pqc/SKILL.md)
  version  print the pqc version (-V, --version)
profiles: IMMEDIATE_HYBRID (default), CNSA_2_0_STRICT, STOPGAP_NO_256_ECC";

#[derive(Debug)]
struct Fail {
    code: &'static str,
    exit: i32,
    retryable: bool,
    field: Option<&'static str>,
    detail: String,
}

fn invalid(code: &'static str, detail: impl Into<String>) -> Fail {
    Fail { code, exit: 2, retryable: false, field: None, detail: detail.into() }
}

fn bad_field(field: &'static str, detail: impl Into<String>) -> Fail {
    Fail { field: Some(field), ..invalid("INVALID_REQUEST", detail) }
}

impl From<StoreError> for Fail {
    fn from(e: StoreError) -> Fail {
        match e {
            StoreError::Busy => Fail { code: "BUSY", exit: 6, retryable: true, field: None, detail: "database lock timed out".into() },
            StoreError::Conflict("TARGET_ID_COLLISION") => invalid(
                "TARGET_ID_COLLISION",
                "another machine's saved results already use this name; use another (--host NAME names this machine)",
            ),
            StoreError::Conflict("HOST_MODE_CONFLICT") => invalid(
                "HOST_MODE_CONFLICT",
                "a host added with --local cannot become a remote one, or the reverse; use another name",
            ),
            StoreError::Conflict(c) => invalid(c, c),
            StoreError::NotFound(c) => invalid(c, c),
            StoreError::Invalid(d) => invalid("CONSTRAINT_VIOLATION", d),
            StoreError::Integrity(d) => Fail { code: "STORAGE_ERROR", exit: 5, retryable: false, field: None, detail: d },
        }
    }
}

impl From<PacketError> for Fail {
    fn from(e: PacketError) -> Fail {
        match e {
            PacketError::FindingCompliant => invalid("FINDING_COMPLIANT", "finding passes the profile"),
            PacketError::EvidenceMismatch => invalid("EVIDENCE_MISMATCH", "evidence does not belong to target"),
            PacketError::InvalidIdentifier => invalid("INVALID_IDENTIFIER", "non-catalog identifier in evidence"),
        }
    }
}

impl From<ScopeError> for Fail {
    fn from(e: ScopeError) -> Fail {
        invalid(e.code, e.detail)
    }
}

#[derive(Default)]
struct Meta {
    snapshot_id: Option<i64>,
    captured_at: Option<i64>,
    as_of: Option<i64>,
    request_id: Option<String>,
}

struct Ok_ {
    data: Value,
    exit: i32,
    meta: Meta,
    /// Human report printed instead of JSON.
    text: Option<String>,
}

struct Args {
    pos: Vec<String>,
    flags: BTreeMap<String, String>,
    /// Values of `MULTI_FLAGS`, in order.
    multi: BTreeMap<String, Vec<String>>,
}

const BOOL_FLAGS: &[&str] = &[
    "--active", "--all", "--auto", "--import", "--json", "--local", "--no-probe", "--no-stage", "--probe-only", "--public",
    "--redact-graph", "--strict", "--sudo",
];
/// Flags that may be repeated.
const MULTI_FLAGS: &[&str] = &["--endpoint"];

impl Args {
    fn parse(raw: &[String], allowed: &[&str]) -> Result<Args, Fail> {
        let mut a = Args { pos: vec![], flags: BTreeMap::new(), multi: BTreeMap::new() };
        let mut it = raw.iter();
        while let Some(s) = it.next() {
            if let Some(name) = s.strip_prefix("--").map(|_| s.as_str()) {
                if !allowed.contains(&name) {
                    return Err(invalid("UNKNOWN_FLAG", name));
                }
                let v = if BOOL_FLAGS.contains(&name) {
                    String::new()
                } else {
                    it.next().ok_or_else(|| invalid("MISSING_VALUE", name))?.clone()
                };
                if MULTI_FLAGS.contains(&name) {
                    a.multi.entry(name.to_string()).or_default().push(v);
                } else if a.flags.insert(name.to_string(), v).is_some() {
                    return Err(invalid("DUPLICATE_FLAG", name));
                }
            } else {
                a.pos.push(s.clone());
            }
        }
        Ok(a)
    }
    fn get(&self, f: &str) -> Option<&str> {
        self.flags.get(f).map(String::as_str)
    }
    fn all(&self, f: &str) -> &[String] {
        self.multi.get(f).map_or(&[], Vec::as_slice)
    }
    fn req(&self, f: &'static str) -> Result<&str, Fail> {
        self.get(f).ok_or_else(|| bad_field(f, format!("{f} is required")))
    }
    fn has(&self, f: &str) -> bool {
        self.flags.contains_key(f)
    }
    fn int(&self, f: &'static str) -> Result<i64, Fail> {
        self.req(f)?.parse().map_err(|_| bad_field(f, "expected an integer"))
    }
    fn profile(&self, f: &'static str) -> Result<Profile, Fail> {
        parse_profile(self.req(f)?, f)
    }
    fn profile_or_default(&self) -> Result<Profile, Fail> {
        self.get("--profile").map_or(Ok(Profile::ImmediateHybrid), |p| parse_profile(p, "--profile"))
    }
}

fn parse_profile(s: &str, field: &'static str) -> Result<Profile, Fail> {
    Profile::parse(s).ok_or_else(|| bad_field(field, format!("unknown profile {s}")))
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Per-user state directory shared by CLI and GUI clients.
fn state_dir() -> Result<PathBuf, Fail> {
    let env = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let missing = || invalid("NO_STATE_DIR", "cannot determine a per-user state directory; pass --db");
    let dir = if cfg!(target_os = "macos") {
        env("HOME").ok_or_else(missing)?.join("Library/Application Support/pqc")
    } else if cfg!(windows) {
        env("LOCALAPPDATA").ok_or_else(missing)?.join("pqc")
    } else {
        env("XDG_STATE_HOME")
            .or_else(|| env("HOME").map(|h| h.join(".local/state")))
            .ok_or_else(missing)?
            .join("pqc")
    };
    Ok(dir)
}

fn private_dir(dir: &Path) -> Result<(), Fail> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir).map_err(|e| Fail { code: "STORAGE_ERROR", exit: 5, retryable: false, field: None, detail: e.to_string() })
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let (op, result) = run(&raw);
    let (exit, body) = match result {
        Ok(Ok_ { text: Some(text), exit, .. }) => {
            print!("{text}");
            std::process::exit(exit);
        }
        Ok(ok) => {
            let m = ok.meta;
            (ok.exit, json!({
                "v": 1, "op": op, "exit": ok.exit, "data": ok.data, "error": null,
                "meta": strip_nulls(json!({"snapshot_id": m.snapshot_id, "captured_at": m.captured_at,
                                          "as_of": m.as_of, "request_id": m.request_id})),
            }))
        }
        Err(f) => {
            eprintln!("pqc: {}: {}", f.code, f.detail);
            if f.code == "USAGE" {
                eprintln!("{USAGE}");
            }
            let mut error = json!({"code": f.code, "retryable": f.retryable});
            if let Some(field) = f.field {
                error["field"] = json!(field);
            }
            (f.exit, json!({"v": 1, "op": op, "exit": f.exit, "data": null, "error": error, "meta": {}}))
        }
    };
    let mut out = canonical(&body);
    out.push(b'\n');
    use std::io::Write;
    let _ = std::io::stdout().write_all(&out);
    std::process::exit(exit);
}

fn strip_nulls(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.into_iter().filter(|(_, v)| !v.is_null()).collect()),
        v => v,
    }
}

fn run(raw: &[String]) -> (String, Result<Ok_, Fail>) {
    let mut i = 0;
    let mut db = None;
    while i < raw.len() && matches!(raw[i].as_str(), "--db" | "--format") {
        match (raw[i].as_str(), raw.get(i + 1)) {
            ("--db", Some(p)) => db = Some(PathBuf::from(p)),
            ("--format", Some(f)) if f == "json" => {}
            ("--format", Some(_)) => return ("".into(), Err(bad_field("--format", "only json is supported"))),
            _ => return ("".into(), Err(invalid("USAGE", format!("unexpected {}", raw[i])))),
        }
        i += 2;
    }
    const COMMANDS: &[&str] = &["check", "collect", "report", "prompt", "scan", "evaluate", "show", "diff", "decision", "packet", "fleet"];
    if matches!(raw.get(i).map(String::as_str), Some("help" | "-h" | "--help")) {
        eprintln!("{USAGE}");
        std::process::exit(0);
    }
    if matches!(raw.get(i).map(String::as_str), Some("version" | "-V" | "--version")) {
        if raw.len() == i + 1 {
            let v = env!("CARGO_PKG_VERSION");
            return (
                "version".into(),
                Ok(Ok_ {
                    exit: 0,
                    data: json!({"version": v}),
                    meta: Meta::default(),
                    text: Some(format!("pqc {v}\n")),
                }),
            );
        }
        return ("version".into(), Err(invalid("USAGE", "version takes no arguments")));
    }
    if raw.get(i).map(String::as_str) == Some("skill") {
        if raw.len() == i + 1 {
            print!("{SKILL}");
            std::process::exit(0);
        }
        return ("skill".into(), Err(invalid("USAGE", "skill takes no arguments")));
    }
    // `pqc` and `pqc HOST...` mean `pqc check ...`.
    let (op, rest) = match raw.get(i) {
        Some(c) if COMMANDS.contains(&c.as_str()) => (c.clone(), &raw[i + 1..]),
        _ => ("check".to_string(), &raw[i..]),
    };
    let result = (|| {
        if op == "collect" {
            return collect_cmd(rest);
        }
        let db = match db {
            Some(p) => p,
            None => state_dir()?.join("pqc.db"),
        };
        if let Some(parent) = db.parent().filter(|p| !p.as_os_str().is_empty()) {
            private_dir(parent)?;
        }
        match op.as_str() {
            "check" => check(&db, rest),
            "report" => report_cmd(&db, rest),
            "prompt" => prompt_cmd(&db, rest),
            "scan" => scan(&db, rest),
            "evaluate" => evaluate_cmd(&db, rest),
            "show" => show(&db, rest),
            "diff" => diff_cmd(&db, rest),
            "decision" => decision(&db, rest),
            "packet" => packet_cmd(&db, rest),
            "fleet" => fleet(&db, rest),
            _ => Err(invalid("USAGE", format!("unknown command {op}"))),
        }
    })();
    (op, result)
}

fn gate_exit(status: GateStatus) -> i32 {
    match status {
        GateStatus::Pass => 0,
        GateStatus::Fail => 3,
        GateStatus::Partial => 4,
    }
}

/// Stored snapshot, its assessment under `profile`, and the gate at `as_of`.
fn scan_result(store: &Store, id: i64, profile: Profile, as_of: i64, strict: bool) -> Result<Ok_, Fail> {
    let policy = Policy::embedded();
    let s = store.snapshot(id)?;
    let a = store
        .assessment(id, profile, &policy.hash)?
        .ok_or_else(|| invalid("NOT_EVALUATED", "snapshot has no assessment for this profile and policy"))?;
    let gate = disposition(&a, &store.decisions(profile, &policy.hash)?, as_of, strict);
    Ok(Ok_ {
        exit: gate_exit(gate.status),
        data: json!({"snapshot": s.snapshot, "assessment": a, "gate": gate}),
        meta: Meta { snapshot_id: Some(id), captured_at: Some(s.captured_at), as_of: Some(as_of), request_id: Some(s.request_id) },
        text: None,
    })
}

fn scan(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--inventory", "--target", "--active", "--public", "--profile", "--request-id", "--strict"])?;
    let strict = a.has("--strict");
    if !a.pos.is_empty() {
        return Err(invalid("USAGE", "scan takes no positional arguments"));
    }
    if a.has("--public") {
        return Err(bad_field("--public", "public identity collection is not available in this build"));
    }
    let policy = Policy::embedded();
    let profile = a.profile_or_default()?;
    let active = a.has("--active");
    let target = a.get("--target");
    let mut store = open_store(db)?;
    let src = a.req("--inventory")?;
    let inv = match src.strip_prefix('@') {
        Some(h) => store.inventory_by_hash(h)?.ok_or_else(|| invalid("INVENTORY_NOT_FOUND", h))?,
        None => {
            let bytes = fs::read(src).map_err(|e| bad_field("--inventory", e.to_string()))?;
            Inventory::parse(&bytes)?
        }
    };
    let plan = scope::plan(&inv, target, active, &policy.hash)?;
    let request_hash = hash("pqc/request/v1", &(&inv, target, active, profile));
    let request_id = match a.get("--request-id") {
        Some(r) if !r.is_empty() && r.len() <= 128 && r.bytes().all(|b| b.is_ascii_graphic()) => r.to_string(),
        Some(_) => return Err(bad_field("--request-id", "printable ASCII, 1-128 bytes")),
        None => {
            let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            format!("auto-{t}-{}", std::process::id())
        }
    };
    let replay = |store: &Store| -> Result<Option<Ok_>, Fail> {
        match store.request(&request_id)? {
            Some((id, h)) if h == request_hash => scan_result(store, id, profile, now(), strict).map(Some),
            Some(_) => Err(invalid("REQUEST_ID_CONFLICT", "request id reused with different inputs")),
            None => Ok(None),
        }
    };
    if let Some(done) = replay(&store)? {
        return Ok(done);
    }

    let _lock = if active {
        let f = acquire_lock(db)?;
        if let Some(done) = replay(&store)? {
            return Ok(done);
        }
        Some(f)
    } else {
        None
    };

    let ev = collect::run(&inv, &plan, policy, &mut |s| eprintln!("pqc: {s}"));
    let targets = inv.targets.iter().filter(|t| plan.targets.contains(&t.id)).cloned().collect();
    let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), targets, ev);
    let assessment = evaluate(&snap, policy, profile);
    let captured_at = now();
    let id = store.commit_scan(&request_id, &request_hash, captured_at, &inv, &plan, &snap, &assessment)?;
    scan_result(&store, id, profile, captured_at, strict)
}

fn state_of(db: &Path) -> &Path {
    db.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// `O_NOFOLLOW` from `<fcntl.h>`, which std does not expose. An unlisted
/// target fails to compile rather than silently following symlinks.
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64", target_arch = "s390x")))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc64")))]
const O_NOFOLLOW: i32 = 0x8000;

/// Options to write a file, creating it if need be for this user alone. Run as
/// root against a directory others can write to, following a planted symlink
/// would let them choose which file is written, so a symlink is an error.
fn private_file() -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    opts
}

fn open_lock(path: &Path) -> std::io::Result<File> {
    private_file().read(true).truncate(false).open(path)
}

/// Why a file could not be written.
fn unwritable(path: &Path, e: std::io::Error) -> Fail {
    let why = if path.is_symlink() { "it is a symbolic link; use the path it leads to".into() } else { e.to_string() };
    let detail = format!("could not write {}: {why}", path.display());
    Fail { code: "STORAGE_ERROR", exit: 5, retryable: false, field: None, detail }
}

/// Open the database. SQLite would follow a symlink, and let anyone read a
/// database it creates, so create it first. (Its own option to refuse symlinks
/// refuses them in any directory of the path too, such as `/tmp` on macOS.)
fn open_store(db: &Path) -> Result<Store, Fail> {
    // Closed again before SQLite opens it: closing it later would drop locks.
    drop(private_file().read(true).truncate(false).open(db).map_err(|e| unwritable(db, e))?);
    Ok(Store::open(db)?)
}

/// Live acquisition is serialized per state directory across processes.
fn acquire_lock(db: &Path) -> Result<File, Fail> {
    let storage = |e: std::io::Error| Fail { code: "STORAGE_ERROR", exit: 5, retryable: false, field: None, detail: e.to_string() };
    let f = open_lock(&state_of(db).join("acquire.lock")).map_err(storage)?;
    match f.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(Fail { code: "BUSY", exit: 6, retryable: true, field: None, detail: "another pqc run is probing the network; try again shortly".into() });
        }
        Err(TryLockError::Error(e)) => return Err(storage(e)),
    }
    std::thread::sleep(Duration::from_secs(1));
    Ok(f)
}

fn compute_since_last(
    store: &Store,
    id: i64,
    targets: &[String],
    assessment: &Assessment,
    policy: &Policy,
    profile: Profile,
) -> Result<Option<SinceLast>, Fail> {
    match store.previous(id, targets)? {
        Some((pid, at)) => {
            let before = evaluate(&store.snapshot(pid)?.snapshot, policy, profile);
            let bl = |f: &Option<pqc_core::policy::Finding>| f.as_ref().is_some_and(|f| blocks(f.verdict, profile));
            let changes = diff(&before, assessment);
            let count = |p: &dyn Fn(&pqc_core::policy::DiffEntry) -> bool| changes.iter().filter(|c| p(c)).count();
            Ok(Some(SinceLast {
                snapshot_id: pid,
                captured_at: at,
                fixed: count(&|c| bl(&c.before) && !bl(&c.after) && c.change != pqc_core::policy::Change::Unobserved),
                new: count(&|c| bl(&c.after) && !bl(&c.before)),
                unobserved: count(&|c| bl(&c.before) && c.change == pqc_core::policy::Change::Unobserved),
            }))
        }
        None => Ok(None),
    }
}

fn host_label(arg: &str) -> Result<String, Fail> {
    let (host, port) = discover::parse_host(arg).map_err(|e| invalid("HOST_UNREACHABLE", e))?;
    // A URL carries a scheme, which may hold credentials, a path and a query:
    // only the validated host name (and an explicit port) may be echoed.
    let explicit = !arg.contains("://") && port.is_some();
    Ok(match (explicit, port) {
        (true, Some(port)) => format!("{host}:{port}"),
        _ => host,
    })
}

/// Whether two paths can name the same file: the same canonical path, or on
/// Unix the same device and inode, which also catches hard links.
fn aliases(a: &Path, b: &Path) -> bool {
    let canon = |p: &Path| -> Option<PathBuf> {
        if let Ok(c) = p.canonicalize() {
            return Some(c);
        }
        let parent = p.parent().filter(|q| !q.as_os_str().is_empty()).unwrap_or(Path::new("."));
        Some(parent.canonicalize().ok()?.join(p.file_name()?))
    };
    if let (Some(x), Some(y)) = (canon(a), canon(b))
        && x == y
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(x), Ok(y)) = (fs::metadata(a), fs::metadata(b)) {
            return x.dev() == y.dev() && x.ino() == y.ino();
        }
    }
    false
}

fn check_html_path(path: &str, db: &Path) -> Result<(), Fail> {
    let out = Path::new(path);
    // Overwriting the database (or a WAL sidecar) would destroy the history
    // the report was built from.
    let sidecar = |suffix: &str| {
        let mut name = db.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    };
    if [db.to_path_buf(), sidecar("-wal"), sidecar("-shm"), sidecar("-journal")].iter().any(|p| aliases(out, p)) {
        return Err(invalid("INVALID_OUTPUT_PATH", "HTML output path must not overwrite the state database"));
    }
    Ok(())
}

fn write_html_file(path: &str, db: &Path, html: &str) -> Result<(), Fail> {
    check_html_path(path, db)?;
    use std::io::Write;
    let path = Path::new(path);
    let file = private_file().truncate(true).open(path);
    file.and_then(|mut f| f.write_all(html.as_bytes())).map_err(|e| unwritable(path, e))
}

fn target_labels(snapshot: &Snapshot) -> Vec<String> {
    let mut labels = vec![];
    for t in &snapshot.targets {
        let lbl = if discover::is_legacy_local(&t.id) && (t.endpoint.is_none() || discover::is_own_listener(t)) {
            "this machine".to_string()
        } else if discover::is_own_listener(t) {
            // `<host>--<transport>-<port>-<tag>`: the host it belongs to.
            t.id.split("--").next().unwrap_or(&t.id).to_string()
        } else if let Some(ep) = &t.endpoint {
            ep.host.clone()
        } else {
            t.id.clone()
        };
        if !labels.contains(&lbl) {
            labels.push(lbl);
        }
    }
    labels
}

fn check(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--profile", "--json", "--strict", "--html", "--host"])?;
    let host = host_override(&a)?;
    let profile = a.profile_or_default()?;
    let human = !a.has("--json") && std::io::stdout().is_terminal();
    let policy = Policy::embedded();
    let owner = std::env::var("USER").unwrap_or_else(|_| "operator".into());

    // Named hosts are shown and copied only as validated host names.
    let mut hosts: Vec<(String, String)> = vec![];
    for arg in &a.pos {
        let label = host_label(arg)?;
        if !hosts.iter().any(|(_, l)| *l == label) {
            hosts.push((arg.clone(), label));
        }
    }

    // Probing is serialized per state directory, so take the lock before
    // discovery and hold it through collection.
    let _lock = acquire_lock(db)?;

    eprintln!("pqc: looking at this machine…");
    let (facts, mut disc) = discover::this_machine_as(host);
    for (arg, label) in &hosts {
        eprintln!("pqc: looking up {label}…");
        for t in discover::named(arg, &owner).map_err(|e| invalid("HOST_UNREACHABLE", e))? {
            // Distinct host names can normalize to one ID; dedupe on what was
            // actually probed so a second host is never silently dropped.
            let seen = t.endpoint.as_ref().is_some_and(|ep| {
                disc.targets.iter().any(|x| {
                    x.endpoint.as_ref().is_some_and(|e| e.transport == ep.transport && e.host == ep.host && e.port == ep.port)
                })
            });
            if !seen {
                disc.targets.push(t);
            }
        }
    }
    let inv = Inventory { v: 1, targets: disc.targets };
    inv.validate()?;
    let active = inv.targets.iter().any(|t| t.endpoint.is_some());
    let plan = scope::plan(&inv, None, active, &policy.hash)?;
    let mut checked = vec![facts.hostname];
    checked.extend(hosts.into_iter().map(|(_, l)| l));
    let checked_label = checked.join(", ");

    let ev = collect::run(&inv, &plan, policy, &mut |s| eprintln!("pqc: {s}…"));
    let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), inv.targets.clone(), ev);
    let assessment = evaluate(&snap, policy, profile);
    let captured_at = now();
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let request_id = format!("check-{t}-{}", std::process::id());
    let request_hash = hash("pqc/request/v1", &("check", &inv, profile));
    let mut store = open_store(db)?;
    let id = store.commit_scan(&request_id, &request_hash, captured_at, &inv, &plan, &snap, &assessment)?;
    let gate = disposition(&assessment, &store.decisions(profile, &policy.hash)?, captured_at, a.has("--strict"));
    let rep = report(&snap, &assessment);

    let since_last = compute_since_last(&store, id, &plan.targets, &assessment, policy, profile)?;
    if let Some(html_path) = a.get("--html") {
        let html = render_html(
            &snap,
            &assessment,
            &rep,
            &gate,
            &HtmlOptions {
                snapshot_id: id,
                captured_at,
                targets_label: &checked,
                notes: &disc.notes,
                since_last: since_last.clone(),
            },
        );
        write_html_file(html_path, db, &html)?;
        eprintln!("pqc: wrote HTML report to {html_path}");
    }
    let since = since_last.map(|s| {
        json!({
            "snapshot_id": s.snapshot_id,
            "captured_at": s.captured_at,
            "fixed": s.fixed,
            "new": s.new,
            "unobserved": s.unobserved,
        })
    });
    let agent_prompt = batch_prompt(&rep, profile, Some(id), Some(&checked_label));
    let text = human.then(|| render(&rep, &gate, since.as_ref(), &disc.notes, profile, &checked, id, captured_at));
    Ok(Ok_ {
        exit: gate_exit(gate.status),
        data: json!({"report": rep, "gate": gate, "since_last": since, "notes": disc.notes, "assessment": assessment, "agent_prompt": agent_prompt}),
        meta: Meta { snapshot_id: Some(id), captured_at: Some(captured_at), as_of: Some(captured_at), request_id: Some(request_id) },
        text,
    })
}

/// The name to give this machine. Discovery falls back to the hostname if it
/// is invalid, so check it first.
fn host_override(a: &Args) -> Result<Option<&str>, Fail> {
    match a.get("--host") {
        Some(h) => host_id(h, "--host").map(Some),
        None => Ok(None),
    }
}

fn host_id<'a>(h: &'a str, field: &'static str) -> Result<&'a str, Fail> {
    if !pqc_core::valid_host_id(h) {
        return Err(bad_field(field, "use 1-32 lowercase letters, digits and single hyphens, not starting with this-machine"));
    }
    Ok(h)
}

fn collect_cmd(raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--host"])?;
    if !a.pos.is_empty() {
        return Err(invalid("USAGE", "collect takes no positional arguments"));
    }
    let host = host_override(&a)?;
    eprintln!("pqc: looking at this machine…");
    let captured_at = now();
    let bundle = collect_local_bundle(host, captured_at)
        .map_err(|e| Fail { code: e.code, exit: 5, retryable: false, field: None, detail: e.detail })?;
    Ok(Ok_ {
        data: serde_json::to_value(&bundle).expect("serializable"),
        exit: 0,
        meta: Meta { captured_at: Some(captured_at), ..Meta::default() },
        text: None,
    })
}

fn report_cmd(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--snapshot", "--profile", "--strict", "--as-of", "--output"])?;
    if !a.pos.is_empty() {
        return Err(invalid("USAGE", "report takes no positional arguments"));
    }
    let profile = a.profile_or_default()?;
    let strict = a.has("--strict");
    let at = as_of(&a)?;
    let store = open_store(db)?;
    let id = match a.get("--snapshot") {
        Some(_) => a.int("--snapshot")?,
        None => store
            .local_only_history()?
            .last()
            .map(|e| e.snapshot_id)
            .ok_or_else(|| invalid("SNAPSHOT_NOT_FOUND", "no saved snapshots; run `pqc` first"))?,
    };
    let policy = Policy::embedded();
    let s = store.snapshot(id)?;
    let assessment = evaluate(&s.snapshot, policy, profile);
    let gate = disposition(&assessment, &store.decisions(profile, &policy.hash)?, at, strict);
    let rep = report(&s.snapshot, &assessment);
    let since_last = compute_since_last(&store, id, &s.plan.targets, &assessment, policy, profile)?;
    let labels = target_labels(&s.snapshot);
    let html = render_html(
        &s.snapshot,
        &assessment,
        &rep,
        &gate,
        &HtmlOptions {
            snapshot_id: id,
            captured_at: s.captured_at,
            targets_label: &labels,
            notes: &[],
            since_last,
        },
    );
    let meta = Meta {
        snapshot_id: Some(id),
        captured_at: Some(s.captured_at),
        as_of: Some(at),
        request_id: Some(s.request_id),
    };
    if let Some(path) = a.get("--output") {
        write_html_file(path, db, &html)?;
        eprintln!("pqc: wrote HTML report to {path}");
        Ok(Ok_ {
            data: json!({"path": path, "snapshot_id": id, "profile": profile, "gate": gate.status}),
            exit: 0,
            meta,
            text: None,
        })
    } else {
        Ok(Ok_ { data: Value::Null, exit: 0, meta, text: Some(html) })
    }
}

fn prompt_cmd(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--snapshot", "--profile", "--auto"])?;
    if a.has("--auto") && !a.pos.is_empty() {
        return Err(invalid("INVALID_REQUEST", "--auto cannot be combined with explicit issue numbers"));
    }
    let profile = a.profile_or_default()?;
    let store = open_store(db)?;
    let id = match a.get("--snapshot") {
        Some(_) => a.int("--snapshot")?,
        None => store
            .local_only_history()?
            .last()
            .map(|e| e.snapshot_id)
            .ok_or_else(|| invalid("SNAPSHOT_NOT_FOUND", "no saved snapshots; run `pqc` first"))?,
    };
    let policy = Policy::embedded();
    let s = store.snapshot(id)?;
    let assessment = evaluate(&s.snapshot, policy, profile);
    let rep = report(&s.snapshot, &assessment);
    let labels = target_labels(&s.snapshot).join(", ");
    let text = if a.has("--auto") {
        batch_auto_prompt(&rep, profile, Some(id), Some(&labels))
            .ok_or_else(|| invalid("NO_ACTIONABLE_ISSUES", "no automatic fixes to apply under this profile"))?
    } else if a.pos.is_empty() {
        batch_prompt(&rep, profile, Some(id), Some(&labels))
            .ok_or_else(|| invalid("NO_ACTIONABLE_ISSUES", "no actionable issues to remediate under this profile"))?
    } else {
        let mut selected = vec![];
        let mut seen = vec![];
        for arg in &a.pos {
            let n: usize = arg
                .parse()
                .ok()
                .filter(|&n| n >= 1 && n <= rep.issues.len())
                .ok_or_else(|| {
                    invalid(
                        "INVALID_ISSUE",
                        format!("issue '{arg}' out of range (valid: 1..={})", rep.issues.len()),
                    )
                })?;
            if !seen.contains(&n) {
                seen.push(n);
                selected.push(&rep.issues[n - 1]);
            }
        }
        issues_prompt(&selected, profile, Some(id), Some(&labels))
    };
    let meta = Meta {
        snapshot_id: Some(id),
        captured_at: Some(s.captured_at),
        as_of: Some(s.captured_at),
        request_id: Some(s.request_id),
    };
    Ok(Ok_ { data: Value::Null, exit: 0, meta, text: Some(text) })
}

fn ago(secs: i64) -> String {
    match secs {
        s if s < 90 => "just now".into(),
        s if s < 5400 => format!("{} minutes ago", s / 60),
        s if s < 172_800 => format!("{} hours ago", s / 3600),
        s => format!("{} days ago", s / 86_400),
    }
}

fn styled(code: &str, s: &str) -> String {
    if std::env::var_os("NO_COLOR").is_none() { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}

fn bold(s: &str) -> String {
    styled("1", s)
}

fn red(s: &str) -> String {
    styled("1;31", s)
}

/// Section, heading, what is in it, and what to call the steps.
const SECTIONS: [(Section, &str, &str, &str); 4] = [
    (Section::Automatic, "AUTOMATIC FIXES", "local upgrades and config changes — no key distribution or migration", "Fix"),
    (Section::OperatorAction, "REQUIRES OPERATOR ACTION", "key rotation, distribution, or data migration", "Fix"),
    (Section::CheckManually, "CHECK", "", "What to do"),
    (Section::WaitingOnOthers, "WAITING ON OTHERS", "", "What you can do"),
];

fn section_heading(heading: &str, subtitle: &str, n: usize) -> String {
    let heading = bold(&format!("{heading} ({n})"));
    if subtitle.is_empty() { heading } else { format!("{heading} ({subtitle})") }
}

fn severity(i: &Issue) -> String {
    let word = severity_word(i.severity).to_uppercase();
    let word = if i.conditional { format!("{word} IF IN USE") } else { word };
    if i.severity == Some(pqc_core::Tier::P0) { red(&word) } else { word }
}

#[allow(clippy::too_many_arguments)]
fn render(r: &Report, gate: &Gate, since: Option<&Value>, notes: &[String], profile: Profile, checked: &[String], id: i64, now: i64) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let _ = writeln!(o, "\n{}  (profile {})", bold(&format!("pqc: post-quantum check of {}", checked.join(", "))), profile.as_str());

    let mut n = 0;
    for (sec, heading, subtitle, fix_label) in SECTIONS {
        let items: Vec<_> = r.issues.iter().filter(|i| i.section() == sec).collect();
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(o, "\n{}", section_heading(heading, subtitle, items.len()));
        for i in items {
            n += 1;
            let _ = writeln!(o, "\n {n:>2}. {}  {}", severity(i), i.title);
            for d in &i.details {
                let _ = writeln!(o, "       {d}");
            }
            if let Some(c) = &i.caution {
                let _ = writeln!(o, "     Before you start: {c}");
            }
            let _ = writeln!(o, "     {fix_label}:");
            for step in &i.fix {
                for (k, line) in step_lines(step).iter().enumerate() {
                    let _ = writeln!(o, "       {} {line}", if k == 0 { "-" } else { " " });
                }
            }
        }
    }
    if n == 0 {
        let _ = writeln!(o, "\n{}", match gate.status {
            GateStatus::Partial => "Some required checks could not run, so this is not an all-clear.",
            GateStatus::Pass | GateStatus::Fail => "No problems found under this profile.",
        });
    }
    if !r.unchecked.is_empty() || r.unreadable > 0 {
        let _ = writeln!(o, "\n{}", bold("COULD NOT CHECK"));
        for u in r.unchecked.iter().take(15) {
            let _ = writeln!(o, "       - {u}");
        }
        if r.unchecked.len() > 15 {
            let _ = writeln!(o, "       - …and {} more", r.unchecked.len() - 15);
        }
        if r.unreadable > 0 {
            let _ = writeln!(o, "       - {} unreadable without root (run `sudo pqc`)", plural(r.unreadable, "private file", "private files"));
        }
    }
    for note in notes {
        let _ = writeln!(o, "\nNote: {note}");
    }
    if let Some(s) = since {
        let _ = writeln!(
            o,
            "\nSince the last check ({}): {} fixed, {} new{}.",
            ago(now - s["captured_at"].as_i64().unwrap_or(now)),
            s["fixed"],
            s["new"],
            match s["unobserved"].as_u64() {
                Some(u) if u > 0 => format!(", {u} no longer observed (not counted as fixed)"),
                _ => String::new(),
            }
        );
    }
    let count = |s| r.issues.iter().filter(|i| i.section() == s).count();
    let result = match gate.status {
        GateStatus::Pass => "PASS".to_string(),
        GateStatus::Fail => red("FAIL"),
        GateStatus::Partial => "INCOMPLETE (some required checks could not run)".to_string(),
    };
    let auto_n = count(Section::Automatic);
    let op_n = count(Section::OperatorAction);
    let waiting = count(Section::WaitingOnOthers);
    let waiting_note = match (waiting, gate.strict) {
        (0, _) => String::new(),
        (_, true) => format!(", {waiting} waiting on others (counted: --strict)"),
        (_, false) => format!(", {waiting} waiting on others (not counted; --strict counts them)"),
    };
    let _ = writeln!(
        o,
        "\n{} {result}: {}, {op_n} requiring operator action{waiting_note}. {} already OK or acceptable for now.",
        bold("Result:"),
        plural(auto_n, "automatic fix", "automatic fixes"),
        plural(r.ok, "item", "items"),
    );
    let _ = writeln!(o, "Saved as check #{id}. JSON for scripts and agents: `pqc --json`.");
    let checked_label = checked.join(", ");
    if let Some(prompt) = batch_prompt(r, profile, Some(id), Some(&checked_label)) {
        let hint = if auto_n > 0 && op_n > 0 {
            "copy for your coding agent; automatic only: `pqc prompt --auto`, single issue: `pqc prompt <N>`"
        } else {
            "copy for your coding agent; single issue: `pqc prompt <N>`"
        };
        let _ = writeln!(o, "\n{} ({hint})", bold("AGENT PROMPT"));
        let _ = writeln!(o, "---");
        o.push_str(&prompt);
        let _ = writeln!(o, "---");
    }
    o
}

fn evaluate_cmd(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--snapshot", "--profile", "--strict"])?;
    let (id, profile) = (a.int("--snapshot")?, a.profile("--profile")?);
    let mut store = open_store(db)?;
    let s = store.snapshot(id)?;
    store.save_assessment(id, &evaluate(&s.snapshot, Policy::embedded(), profile))?;
    scan_result(&store, id, profile, now(), a.has("--strict")).map(|mut r| {
        r.data = json!({"assessment": r.data["assessment"].take(), "gate": r.data["gate"].take()});
        r
    })
}

fn as_of(a: &Args) -> Result<i64, Fail> {
    match a.get("--as-of") {
        Some(_) => a.int("--as-of"),
        None => Ok(now()),
    }
}

fn show(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--as-of", "--strict"])?;
    let store = open_store(db)?;
    let pos: Vec<&str> = a.pos.iter().map(String::as_str).collect();
    let num = |s: &str| s.parse::<i64>().map_err(|_| invalid("USAGE", "snapshot id must be an integer"));
    let (data, meta) = match pos.as_slice() {
        ["inventory"] => (json!({"targets": store.local_targets()?}), Meta::default()),
        ["history"] => (json!({"entries": store.local_only_history()?}), Meta::default()),
        ["snapshot", n] => {
            let s = store.snapshot(num(n)?)?;
            let meta = Meta { snapshot_id: Some(s.id), captured_at: Some(s.captured_at), request_id: Some(s.request_id), ..Meta::default() };
            (serde_json::to_value(&s.snapshot).expect("serializable"), meta)
        }
        ["assessment", n, p] => {
            let r = scan_result(&store, num(n)?, parse_profile(p, "profile")?, as_of(&a)?, a.has("--strict"))?;
            (json!({"assessment": r.data["assessment"], "gate": r.data["gate"]}), r.meta)
        }
        _ => return Err(invalid("USAGE", "show (inventory | history | snapshot N | assessment N PROFILE)")),
    };
    Ok(Ok_ { data, exit: 0, meta, text: None })
}

fn assess(store: &Store, id: i64, profile: Profile) -> Result<(Assessment, pqc_core::store::StoredSnapshot), Fail> {
    let s = store.snapshot(id)?;
    Ok((evaluate(&s.snapshot, Policy::embedded(), profile), s))
}

fn diff_cmd(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--from", "--to", "--profile", "--host", "--vantage"])?;
    if let Some(host) = a.get("--host") {
        return host_diff_cmd(db, &a, host);
    }
    if a.has("--vantage") {
        return Err(bad_field("--vantage", "--vantage needs --host"));
    }
    let profile = a.profile("--profile")?;
    let store = open_store(db)?;
    // Both sides are re-evaluated under the current bundle so posture
    // comparisons never mix policy semantics.
    let (from, _) = assess(&store, a.int("--from")?, profile)?;
    let (to, _) = assess(&store, a.int("--to")?, profile)?;
    let data = json!({"from": from.evidence_hash, "to": to.evidence_hash, "profile": profile,
                      "policy_hash": to.policy_hash, "changes": diff(&from, &to)});
    Ok(Ok_ { data, exit: 0, meta: Meta::default(), text: None })
}

fn host_diff_cmd(db: &Path, a: &Args, host: &str) -> Result<Ok_, Fail> {
    let profile = a.profile_or_default()?;
    let vantage = a.get("--vantage").unwrap_or("all");
    let vantage = DiffVantage::parse(vantage).ok_or_else(|| bad_field("--vantage", "expected all, local or probe"))?;
    let (from, to) = match (a.has("--from"), a.has("--to")) {
        (false, false) => (None, None),
        _ => (Some(a.int("--from")?), Some(a.int("--to")?)),
    };
    let d = host_diff(&open_store(db)?, host, vantage, from, to, profile, Policy::embedded())?;
    Ok(Ok_ { data: serde_json::to_value(&d).expect("serializable"), exit: 0, meta: Meta::default(), text: None })
}

fn decision(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--input"])?;
    let bytes = fs::read(a.req("--input")?).map_err(|e| bad_field("--input", e.to_string()))?;
    let input: DecisionInput = serde_json::from_slice(&bytes).map_err(|e| bad_field("--input", e.to_string()))?;
    let mut store = open_store(db)?;
    let d = store.record_decision(&input, &Policy::embedded().hash)?;
    Ok(Ok_ { data: serde_json::to_value(&d).expect("serializable"), exit: 0, meta: Meta::default(), text: None })
}

fn packet_cmd(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--snapshot", "--profile", "--target", "--finding"])?;
    let (id, profile) = (a.int("--snapshot")?, a.profile("--profile")?);
    let (target_id, key) = (a.req("--target")?, a.req("--finding")?);
    let store = open_store(db)?;
    // Its instructions and verification would be for this machine.
    if let Some(m) = store.host_snapshot_meta(id)? {
        let detail = format!("that snapshot is of a fleet host; use `pqc fleet packet --host {} --finding {key}`", m.host_id);
        return Err(invalid("INVALID_REQUEST", detail));
    }
    let (assessment, s) = assess(&store, id, profile)?;
    let finding = assessment
        .findings
        .iter()
        .find(|f| f.key == key && f.target == target_id)
        .ok_or_else(|| invalid("FINDING_NOT_FOUND", key))?;
    let target = s
        .snapshot
        .targets
        .iter()
        .find(|t| t.id == target_id)
        .ok_or_else(|| invalid("TARGET_NOT_FOUND", target_id))?;
    let p = packet(finding, &s.snapshot, target, &s.inventory.hash(), profile, Policy::embedded())?;
    Ok(Ok_ {
        data: serde_json::to_value(&p).expect("serializable"),
        exit: 0,
        meta: Meta { snapshot_id: Some(id), captured_at: Some(s.captured_at), ..Meta::default() },
        text: None,
    })
}

fn fleet(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let usage = || invalid("USAGE", "fleet (add | remove | list | discover | scan | import | report | packet | prompt)");
    let (sub, rest) = raw.split_first().ok_or_else(usage)?;
    match sub.as_str() {
        "add" => fleet_add(db, rest),
        "remove" => fleet_remove(db, rest),
        "list" => fleet_list(db, rest),
        "discover" => fleet_discover(db, rest),
        "scan" => fleet_scan(db, rest),
        "import" => fleet_import(db, rest),
        "report" => fleet_report_cmd(db, rest),
        "packet" => fleet_packet_cmd(db, rest),
        "prompt" => fleet_prompt_cmd(db, rest),
        _ => Err(usage()),
    }
}

/// Whether `s` can be given to ssh as a destination: never an option, and
/// nothing a shell would interpret should ssh_config pass it to one.
fn valid_ssh_target(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-@:%+/[]".contains(&b))
        && !s.split(['@', '/']).any(|part| part.starts_with('-'))
}

/// Whether `s` is a path that means the same to any shell.
fn valid_remote_bin(s: &str) -> bool {
    s.len() <= 1024
        && s.starts_with('/')
        && !s.ends_with('/')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b))
}

fn fleet_add(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--probe-only", "--import", "--local", "--endpoint", "--sudo", "--remote-bin"])?;
    let mode = match (a.has("--probe-only"), a.has("--import"), a.has("--local")) {
        (false, false, false) => HostMode::Ssh,
        (true, false, false) => HostMode::ProbeOnly,
        (false, true, false) => HostMode::Import,
        (false, false, true) => HostMode::Local,
        _ => return Err(invalid("INVALID_REQUEST", "use only one of --probe-only, --import and --local")),
    };
    let (name, target) = match a.pos.as_slice() {
        [] if mode == HostMode::Local => (pqc_core::capture_hostname(), None),
        [name] => (name.clone(), None),
        [name, target] => (name.clone(), Some(target.clone())),
        _ => return Err(invalid("USAGE", "fleet add NAME [SSH_TARGET], or fleet add [NAME] --local")),
    };
    host_id(&name, "NAME")?;
    let remote_bin = a.get("--remote-bin").map(str::to_string);
    if mode != HostMode::Ssh {
        for (field, given) in [("SSH_TARGET", target.is_some()), ("--sudo", a.has("--sudo")), ("--remote-bin", remote_bin.is_some())] {
            if given {
                return Err(bad_field(field, format!("{field} is only for hosts reached over SSH")));
            }
        }
    }
    let ssh_target = (mode == HostMode::Ssh).then(|| target.unwrap_or_else(|| name.clone()));
    if ssh_target.as_deref().is_some_and(|t| !valid_ssh_target(t)) {
        return Err(bad_field("SSH_TARGET", "expected a host, USER@HOST or an alias from ~/.ssh/config"));
    }
    if remote_bin.as_deref().is_some_and(|p| !valid_remote_bin(p)) {
        return Err(bad_field("--remote-bin", "expected an absolute path of letters, digits and . _ - +"));
    }
    let mut probe_endpoints = vec![];
    for uri in a.all("--endpoint") {
        let e = parse_endpoint_uri(uri)?;
        if !probe_endpoints.contains(&e) {
            probe_endpoints.push(e);
        }
    }
    if mode == HostMode::ProbeOnly && probe_endpoints.is_empty() {
        return Err(bad_field("--endpoint", "--probe-only needs an --endpoint to probe"));
    }
    let mut store = open_store(db)?;
    let created = store.get_fleet_host(&name)?.is_none();
    store.upsert_fleet_host(&FleetHost {
        id: name.clone(),
        ssh_target,
        mode,
        probe_endpoints,
        default_sudo: a.has("--sudo"),
        remote_bin,
        active: true,
        added_at: now(),
    })?;
    Ok(Ok_ { data: json!({"host": store.get_fleet_host(&name)?, "created": created}), exit: 0, meta: Meta::default(), text: None })
}

fn fleet_remove(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &[])?;
    let [name] = a.pos.as_slice() else { return Err(invalid("USAGE", "fleet remove NAME")) };
    open_store(db)?.deactivate_fleet_host(name)?;
    Ok(Ok_ { data: json!({"host": name, "active": false}), exit: 0, meta: Meta::default(), text: None })
}

fn fleet_list(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--all", "--json"])?;
    if !a.pos.is_empty() {
        return Err(invalid("USAGE", "fleet list takes no positional arguments"));
    }
    let store = open_store(db)?;
    let mut hosts = vec![];
    for h in store.list_fleet_hosts(a.has("--all"))? {
        let attempts = store.host_attempts(&h.id)?;
        let mut vantages = vec![];
        for v in [Vantage::Local, Vantage::Probe] {
            let snap = store.latest_host_snapshot(&h.id, v)?;
            let attempt = attempts.iter().find(|a| a.vantage == v);
            if snap.is_some() || attempt.is_some() {
                vantages.push(json!({
                    "vantage": v,
                    "snapshot_id": snap.as_ref().map(|s| s.snapshot_id),
                    "captured_at": snap.as_ref().map(|s| s.captured_at),
                    "attempted_at": attempt.map(|a| a.attempted_at),
                    "error": attempt.and_then(|a| a.error.as_deref()),
                }));
            }
        }
        let mut host = serde_json::to_value(&h).expect("serializable");
        host["vantages"] = json!(vantages);
        hosts.push(host);
    }
    let at = now();
    let human = !a.has("--json") && std::io::stdout().is_terminal();
    let text = human.then(|| render_hosts(&hosts, at));
    Ok(Ok_ { data: json!({"hosts": hosts}), exit: 0, meta: Meta { as_of: Some(at), ..Meta::default() }, text })
}

/// `fleet list` hosts as text, one per line.
fn render_hosts(hosts: &[Value], now: i64) -> String {
    use std::fmt::Write;
    if hosts.is_empty() {
        return "No hosts yet. Add one with `pqc fleet add NAME`.\n".into();
    }
    let mut o = String::new();
    let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
    for h in hosts {
        let mut seen = vec![];
        for v in h["vantages"].as_array().into_iter().flatten() {
            let mut line = match v["captured_at"].as_i64() {
                Some(at) => format!("{} {}", s(&v["vantage"]), ago(now - at)),
                None => format!("{} never", s(&v["vantage"])),
            };
            if let Some(e) = v["error"].as_str() {
                // It may quote a remote host.
                let e: String = e.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).take(200).collect();
                let _ = write!(line, " (last attempt failed: {e})");
            }
            seen.push(line);
        }
        let scanned = if seen.is_empty() { "never scanned".into() } else { seen.join(", ") };
        let removed = if h["active"] == false { "  (removed)" } else { "" };
        let _ = writeln!(o, "{:<32}  {:<10}  {scanned}{removed}", s(&h["id"]), s(&h["mode"]));
    }
    o
}

/// A bundle's bytes; one byte too many if it is larger than any may be.
fn read_bundle(path: &str) -> std::io::Result<Vec<u8>> {
    let mut bytes = vec![];
    let limit = MAX_BUNDLE_BYTES as u64 + 1;
    match path {
        "-" => std::io::stdin().lock().take(limit).read_to_end(&mut bytes)?,
        _ => File::open(path)?.take(limit).read_to_end(&mut bytes)?,
    };
    Ok(bytes)
}

fn expect_resolved(a: &Args) -> Result<Option<String>, Fail> {
    match a.get("--expect-resolved") {
        Some(k) if !pqc_core::valid_hash(k) => Err(bad_field("--expect-resolved", "expected a finding's 64-digit hash")),
        k => Ok(k.map(str::to_string)),
    }
}

fn fleet_discover(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--json"])?;
    if !a.pos.is_empty() {
        return Err(invalid("USAGE", "fleet discover takes no positional arguments"));
    }
    // Opening a database creates it.
    let roster = if db.exists() { open_store(db)?.list_fleet_hosts(true)? } else { vec![] };
    // A removed host keeps its name, and its history.
    let mut taken: BTreeSet<String> = roster.iter().map(|h| h.id.clone()).collect();
    let candidates: Vec<Value> = fleet_ssh::discover_candidates()
        .into_iter()
        .map(|c| {
            let same = roster.iter().filter(|h| h.ssh_target.as_ref().is_some_and(|t| fleet_ssh::same_destination(t, &c.ssh_target)));
            let known = same.max_by_key(|h| h.active);
            let name = known.map_or_else(|| fleet_ssh::suggest_name(&c.ssh_target, &taken), |h| h.id.clone());
            taken.insert(name.clone());
            json!({"name": name, "ssh_target": c.ssh_target, "source": c.source, "rostered": known.is_some_and(|h| h.active)})
        })
        .collect();
    let human = !a.has("--json") && std::io::stdout().is_terminal();
    let text = human.then(|| render_candidates(&candidates));
    Ok(Ok_ { data: json!({"candidates": candidates}), exit: 0, meta: Meta::default(), text })
}

fn render_candidates(candidates: &[Value]) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
    for c in candidates {
        let source = if c["source"] == "tailscale" { "Tailscale" } else { "~/.ssh/config" };
        let next = if c["rostered"] == true { "already in the fleet".into() } else { format!("pqc fleet add {} {}", s(&c["name"]), s(&c["ssh_target"])) };
        let _ = writeln!(o, "{:<40}  {source:<13}  {next}", s(&c["ssh_target"]));
    }
    if o.is_empty() {
        o.push_str("Found no hosts in ~/.ssh/config or Tailscale. Add one with `pqc fleet add NAME`.\n");
    }
    o
}

/// `90`, `90s`, `30m`, `12h`, `7d` or `2w`, in seconds.
fn parse_duration(s: &str) -> Option<i64> {
    let (n, unit) = match s.char_indices().next_back()? {
        (i, c) if c.is_ascii_alphabetic() => (&s[..i], c),
        _ => (s, 's'),
    };
    let unit = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        'w' => 604_800,
        _ => return None,
    };
    n.bytes().all(|b| b.is_ascii_digit()).then(|| n.parse::<i64>().ok()?.checked_mul(unit))?
}

/// What a scan was asked to do.
struct FleetScan {
    run_id: String,
    policy: &'static Policy,
    profile: Profile,
    strict: bool,
    max_age: i64,
    no_probe: bool,
    probe_only: bool,
    /// A finding to verify, and where it was seen.
    expect: Option<(String, Vantage)>,
    ssh: SshScanConfig,
}

impl FleetScan {
    /// Where to examine a host from.
    fn vantages(&self, h: &FleetHost) -> Vec<Vantage> {
        let local = !self.probe_only && matches!(h.mode, HostMode::Ssh | HostMode::Local);
        // There is no other way to examine a probe-only host.
        let probe = h.mode == HostMode::ProbeOnly || !self.no_probe && has_endpoints(h);
        [(local, Vantage::Local), (probe, Vantage::Probe)].into_iter().filter(|(on, _)| *on).map(|(_, v)| v).collect()
    }

    /// What the scan's result depends on: as above, and what was imported.
    fn judged(&self, h: &FleetHost) -> Vec<Vantage> {
        let mut v = self.vantages(h);
        if h.mode == HostMode::Import && !self.probe_only {
            v.insert(0, Vantage::Local);
        }
        v
    }
}

fn has_endpoints(h: &FleetHost) -> bool {
    h.mode == HostMode::Ssh || !h.probe_endpoints.is_empty()
}

/// The result of examining a host from one vantage.
struct Visit {
    vantage: Vantage,
    /// When it began, so the evidence is at least this new.
    at: i64,
    found: Result<Probe, HostError>,
}

/// The hosts a scan is of, by ID.
fn scan_hosts(store: &mut Store, a: &Args) -> Result<Vec<FleetHost>, Fail> {
    let probe_only = a.has("--probe-only");
    let mut hosts = vec![];
    for name in &a.pos {
        let h = active_host(store, name)?;
        if h.mode == HostMode::Import && !probe_only {
            let detail = format!("{name} is never logged in to; bring its bundles here with `pqc fleet import`, or use --probe-only");
            return Err(invalid("IMPORT_HOST_NOT_SCANNABLE", detail));
        }
        if probe_only && !has_endpoints(&h) {
            return Err(invalid("NO_PROBE_ENDPOINTS", format!("{name} has nothing to probe; add it again with --endpoint")));
        }
        hosts.push(h);
    }
    let roster = store.list_fleet_hosts(false)?;
    if a.pos.is_empty() {
        hosts = roster.clone();
        if probe_only {
            hosts.retain(has_endpoints);
        }
    }
    if a.has("--local") {
        hosts.extend(roster.iter().filter(|h| h.mode == HostMode::Local).cloned());
        if !hosts.iter().any(|h| h.mode == HostMode::Local) {
            let id = pqc_core::capture_hostname();
            if store.get_fleet_host(&id)?.is_some_and(|h| h.mode == HostMode::Local) {
                return Err(invalid("UNKNOWN_HOST", format!("{id} was removed from the fleet; add it again first")));
            }
            let h = FleetHost {
                id,
                ssh_target: None,
                mode: HostMode::Local,
                probe_endpoints: vec![],
                default_sudo: false,
                remote_bin: None,
                active: true,
                added_at: now(),
            };
            store.upsert_fleet_host(&h)?;
            hosts.push(h);
        }
    }
    if hosts.is_empty() {
        return Err(invalid("EMPTY_FLEET", "there are no hosts to scan; add one with `pqc fleet add NAME`"));
    }
    hosts.sort_by(|x, y| x.id.cmp(&y.id));
    hosts.dedup_by(|x, y| x.id == y.id);
    Ok(hosts)
}

/// A finding on a host, and the latest snapshot with it from either vantage.
fn last_seen(
    store: &Store,
    host: &FleetHost,
    key: &str,
    profile: Profile,
    policy: &Policy,
) -> Result<Option<(Finding, HostSnapshotMeta, StoredSnapshot)>, Fail> {
    let mut history = store.host_snapshots_for_history(&host.id, Vantage::Local)?;
    history.extend(store.host_snapshots_for_history(&host.id, Vantage::Probe)?);
    history.sort_by_key(|m| std::cmp::Reverse((m.captured_at, m.snapshot_id)));
    for m in history {
        let s = store.snapshot(m.snapshot_id)?;
        if let Some(f) = evaluate(&s.snapshot, policy, profile).findings.into_iter().find(|f| f.key == key) {
            return Ok(Some((f, m, s)));
        }
    }
    Ok(None)
}

/// Where a finding was last seen on a host.
fn vantage_of(store: &Store, host: &FleetHost, key: &str, profile: Profile, policy: &Policy) -> Result<Vantage, Fail> {
    let unseen = if host.mode == HostMode::ProbeOnly { Vantage::Probe } else { Vantage::Local };
    Ok(last_seen(store, host, key, profile, policy)?.map_or(unseen, |(_, m, _)| m.vantage))
}

fn active_host(store: &Store, name: &str) -> Result<FleetHost, Fail> {
    let h = store.get_fleet_host(name)?.filter(|h| h.active);
    h.ok_or_else(|| invalid("UNKNOWN_HOST", format!("{name:?} is not in the fleet; `pqc fleet add` it first")))
}

fn max_age(a: &Args) -> Result<i64, Fail> {
    match a.get("--max-age") {
        None => Ok(DEFAULT_MAX_AGE),
        Some(d) => parse_duration(d).ok_or_else(|| bad_field("--max-age", "expected a time such as 12h or 7d")),
    }
}

fn fleet_scan(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &[
        "--sudo", "--remote-bin", "--bin-dir", "--no-stage", "--no-probe", "--probe-only", "--local", "--jobs", "--profile",
        "--strict", "--max-age", "--expect-resolved", "--html", "--json",
    ])?;
    let policy = Policy::embedded();
    let profile = a.profile_or_default()?;
    let (no_probe, probe_only) = (a.has("--no-probe"), a.has("--probe-only"));
    if probe_only && (no_probe || a.has("--local")) {
        return Err(bad_field("--probe-only", "--probe-only cannot be combined with --no-probe or --local"));
    }
    let jobs = match a.get("--jobs") {
        None => fleet_ssh::DEFAULT_JOBS,
        Some(n) => n.parse().ok().filter(|n| (1..=fleet_ssh::MAX_JOBS).contains(n)).ok_or_else(|| {
            bad_field("--jobs", format!("expected a number from 1 to {}", fleet_ssh::MAX_JOBS))
        })?,
    };
    let max_age = max_age(&a)?;
    let remote_bin = a.get("--remote-bin").map(str::to_string);
    if remote_bin.as_deref().is_some_and(|p| !valid_remote_bin(p)) {
        return Err(bad_field("--remote-bin", "expected an absolute path of letters, digits and . _ - +"));
    }
    let bin_dir = a.get("--bin-dir").map(PathBuf::from);
    if bin_dir.as_deref().is_some_and(|d| !d.is_dir()) {
        return Err(bad_field("--bin-dir", "not a directory"));
    }
    let expect = expect_resolved(&a)?;
    if let Some(path) = a.get("--html") {
        check_html_path(path, db)?;
    }

    let mut store = open_store(db)?;
    let hosts = scan_hosts(&mut store, &a)?;
    if expect.is_some() && (hosts.len() != 1 || a.pos.is_empty()) {
        return Err(bad_field("--expect-resolved", "name the one host to verify"));
    }
    let expect = match expect {
        Some(key) if probe_only => Some((key, Vantage::Probe)),
        Some(key) => {
            let v = vantage_of(&store, &hosts[0], &key, profile, policy)?;
            Some((key, v))
        }
        None => None,
    };
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let cx = FleetScan {
        run_id: format!("{t}-{}", std::process::id()),
        policy,
        profile,
        strict: a.has("--strict"),
        max_age,
        no_probe,
        probe_only,
        expect,
        ssh: SshScanConfig {
            sudo: a.has("--sudo"),
            remote_bin,
            bin_dir,
            no_stage: a.has("--no-stage"),
            show_stderr: !a.has("--json") && std::io::stderr().is_terminal(),
            // Not beside --db, where others may be able to write.
            cache_dir: state_dir().ok().map(|d| d.join("bin-cache")),
            ..SshScanConfig::default()
        },
    };

    let visits: Vec<(usize, Vantage)> = hosts.iter().enumerate().flat_map(|(i, h)| cx.vantages(h).into_iter().map(move |v| (i, v))).collect();
    // Examining this machine probes its listeners.
    let probing = visits.iter().any(|(i, v)| *v == Vantage::Probe || hosts[*i].mode == HostMode::Local);
    let _lock = if probing { Some(acquire_lock(db)?) } else { None };
    let results = visit_hosts(&cx, &hosts, &visits, jobs, &mut store)?;

    let worst = results.iter().map(|r| r.exit).max().unwrap_or(0);
    let unverified_release = results.iter().any(|r| r.unverified_release);
    let verified = cx.expect.as_ref().map(|(key, v)| {
        // It could not be examined.
        let outcome = results.iter().find_map(|r| r.verified).unwrap_or(ExpectResolvedOutcome::Unobserved);
        (key, *v, outcome)
    });
    let exit = match &verified {
        _ if unverified_release => 5,
        Some((.., outcome)) => outcome.exit_code(),
        None => worst,
    };
    let status = match worst {
        0 => "pass",
        3 => "fail",
        _ => "partial",
    };
    let notes: Vec<String> = results.iter().flat_map(|r| &r.notes).cloned().collect();
    let hosts_data: Vec<Value> = results.into_iter().map(|r| r.data).collect();
    let data = json!({
        "profile": profile,
        "status": status,
        "hosts": hosts_data,
        "expect_resolved": verified.map(|(key, v, o)| json!({"finding": key, "vantage": v, "outcome": o})),
    });
    let at = now();
    if let Some(path) = a.get("--html") {
        let opts = FleetReportOptions {
            profile,
            max_age,
            now: at,
            strict: cx.strict,
            redact_graph: false,
            host_filter: (!a.pos.is_empty()).then(|| hosts.iter().map(|h| h.id.clone()).collect()),
        };
        write_fleet_html(path, db, &build_fleet_report(&store, policy, &opts)?, &notes)?;
    }
    let human = !a.has("--json") && std::io::stdout().is_terminal();
    let text = human.then(|| render_scan(&data, at));
    Ok(Ok_ { data, exit, meta: Meta { as_of: Some(at), ..Meta::default() }, text })
}

/// Examine hosts, several at once, saving each one's evidence when all of it
/// is in. Results are in the order of `hosts`.
fn visit_hosts(
    cx: &FleetScan,
    hosts: &[FleetHost],
    visits: &[(usize, Vantage)],
    jobs: usize,
    store: &mut Store,
) -> Result<Vec<HostResult>, Fail> {
    let pacer = collect::PerIpPacer::new();
    let (next, stop) = (AtomicUsize::new(0), AtomicBool::new(false));
    let mut waiting: Vec<(usize, Vec<Visit>)> = (0..hosts.len()).map(|i| (visits.iter().filter(|v| v.0 == i).count(), vec![])).collect();
    let mut results: Vec<Option<Result<HostResult, Fail>>> = hosts.iter().map(|_| None).collect();
    std::thread::scope(|s| {
        let (tx, rx) = mpsc::channel();
        for _ in 0..jobs.min(visits.len()) {
            let (tx, pacer, next, stop) = (tx.clone(), &pacer, &next, &stop);
            s.spawn(move || {
                while let Some(&(i, vantage)) = visits.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let h = &hosts[i];
                    let at = now();
                    let found = match vantage {
                        Vantage::Local => {
                            eprintln!("pqc: {}: collecting…", h.id);
                            fleet_ssh::collect_host(h, &cx.ssh, cx.policy).map(|c| Probe::Done(Box::new(c)))
                        }
                        Vantage::Probe => fleet_ssh::probe_host(h, cx.policy, pacer),
                    };
                    if tx.send((i, Visit { vantage, at, found })).is_err() || stop.load(Ordering::Relaxed) {
                        return;
                    }
                }
            });
        }
        drop(tx);
        let mut save = |i: usize, visits: Vec<Visit>| {
            let r = settle(cx, &hosts[i], visits, store);
            // The database is unusable, so there is no use going on.
            stop.fetch_or(r.is_err(), Ordering::Relaxed);
            results[i] = Some(r);
        };
        for (i, (n, _)) in waiting.iter().enumerate() {
            if *n == 0 {
                save(i, vec![]);
            }
        }
        for (i, visit) in rx {
            let (n, done) = &mut waiting[i];
            done.push(visit);
            if done.len() == *n {
                save(i, std::mem::take(done));
            }
        }
    });
    let mut out = vec![];
    for r in results.into_iter().flatten() {
        out.push(r?);
    }
    Ok(out)
}

struct HostResult {
    data: Value,
    /// As in `data`, each beginning with the host's ID.
    notes: Vec<String>,
    /// 0, 3 or 4.
    exit: i32,
    unverified_release: bool,
    verified: Option<ExpectResolvedOutcome>,
}

/// Save what was found on a host, and judge the host by it.
fn settle(cx: &FleetScan, host: &FleetHost, mut visits: Vec<Visit>, store: &mut Store) -> Result<HostResult, Fail> {
    let mut judged = cx.judged(host);
    let mut errors: BTreeMap<Vantage, HostError> = BTreeMap::new();
    let (mut notes, mut drifts) = (vec![], vec![]);
    let mut verified = None;
    // Probes are compared with what the host says, so that comes first.
    visits.sort_by_key(|v| v.vantage);
    for Visit { vantage, at, found } in visits {
        let saved = match found {
            Ok(Probe::Done(c)) => save_visit(cx, host, vantage, at, *c, store, &mut notes, &mut drifts)?,
            // Nothing was attempted, so there is no failure to record.
            Ok(Probe::NotApplicable(note)) if cx.probe_only => {
                let e = HostError { code: "NO_PROBE_ENDPOINTS", detail: note.detail };
                eprintln!("pqc: {}: {}: {}", host.id, e.code, e.detail);
                errors.insert(vantage, e);
                continue;
            }
            Ok(Probe::NotApplicable(note)) => {
                judged.retain(|v| *v != vantage);
                notes.push(note);
                // No later probe would clear it.
                if store.host_attempts(&host.id)?.iter().any(|a| a.vantage == vantage && a.error.is_some()) {
                    store.record_host_attempt(&host.id, vantage, at, None)?;
                }
                continue;
            }
            Err(e) => Err(e),
        };
        match saved {
            Ok(outcome) => {
                verified = verified.or(outcome);
                store.record_host_attempt(&host.id, vantage, at, None)?;
            }
            Err(e) => {
                eprintln!("pqc: {}: {}: {}", host.id, e.code, e.detail);
                store.record_host_attempt(&host.id, vantage, at, Some(&format!("{}: {}", e.code, e.detail)))?;
                errors.insert(vantage, e);
            }
        }
    }

    let at = now();
    let decisions = store.decisions(cx.profile, &cx.policy.hash)?;
    let mut vantages = vec![];
    // Least to most serious.
    const STATUSES: [&str; 6] = ["pass", "fail", "partial", "stale", "missing", "failed"];
    let mut worst = 0;
    for v in judged {
        let latest = store.latest_host_snapshot(&host.id, v)?;
        let error = errors.get(&v);
        let mut gate = None;
        let status = match (&latest, error) {
            (_, Some(_)) => "failed",
            (None, None) => "missing",
            (Some(m), None) if at.saturating_sub(m.captured_at) > cx.max_age => "stale",
            (Some(m), None) => {
                let a = evaluate(&store.snapshot(m.snapshot_id)?.snapshot, cx.policy, cx.profile);
                match gate.insert(disposition(&a, &decisions, at, cx.strict)).status {
                    GateStatus::Pass => "pass",
                    GateStatus::Fail => "fail",
                    GateStatus::Partial => "partial",
                }
            }
        };
        worst = worst.max(STATUSES.iter().position(|s| *s == status).unwrap_or(STATUSES.len() - 1));
        vantages.push(json!({
            "vantage": v,
            "status": status,
            "snapshot_id": latest.as_ref().map(|m| m.snapshot_id),
            "captured_at": latest.as_ref().map(|m| m.captured_at),
            "error": error.map(|e| json!({"code": e.code, "detail": e.detail})),
            "gate": gate,
        }));
    }
    // Nothing on the host itself was examined.
    if cx.strict && host.mode == HostMode::ProbeOnly {
        worst = worst.max(2);
    }
    Ok(HostResult {
        notes: notes.iter().map(|n| format!("{}: {}", host.id, n.detail)).collect(),
        data: json!({
            "host": host.id, "mode": host.mode, "status": STATUSES[worst], "vantages": vantages,
            "vantage_disagreement": drifts, "notes": notes.iter().map(Note::json).collect::<Vec<_>>(),
        }),
        exit: match worst {
            0 => 0,
            1 => 3,
            _ => 4,
        },
        unverified_release: errors.values().any(|e| e.code == fleet_ssh::VERIFICATION_FAILED),
        verified,
    })
}

/// Save evidence, and say whether it shows the finding being verified to be
/// fixed. The inner error is one that concerns only this host.
#[allow(clippy::too_many_arguments)]
fn save_visit(
    cx: &FleetScan,
    host: &FleetHost,
    vantage: Vantage,
    at: i64,
    mut c: Collected,
    store: &mut Store,
    notes: &mut Vec<Note>,
    drifts: &mut Vec<pqc_core::vantage_drift::VantageDrift>,
) -> Result<Result<Option<ExpectResolvedOutcome>, HostError>, Fail> {
    notes.append(&mut c.notes);
    if vantage == Vantage::Probe
        && let Some(local) = store.latest_host_snapshot(&host.id, Vantage::Local)?
    {
        // For advice about the endpoints.
        c.facts = Some(HostFacts { hostname: host.id.clone(), ..local.host_facts });
        if now().saturating_sub(local.captured_at) <= cx.max_age {
            let bindings: Vec<ServiceBinding> = serde_json::from_value(local.bundle_meta["service_bindings"].clone()).unwrap_or_default();
            let said = store.snapshot(local.snapshot_id)?.snapshot;
            let (found, skipped) = check_vantage_disagreement_report(&said, &bindings, &c.snapshot, cx.policy);
            let mut targets: Vec<&str> = found.iter().map(|d| d.target.as_str()).collect();
            targets.dedup();
            for t in &targets {
                c.snapshot = fleet_ssh::with_gap(c.snapshot, t, &format!("vantage://VANTAGE_DISAGREEMENT/{t}"), Reason::ProtocolError);
            }
            if !targets.is_empty() {
                notes.push(Note::new(
                    "VANTAGE_DISAGREEMENT",
                    "what it serves is not what its configuration says; its services may need a restart, or something else may be answering",
                ));
            }
            if !skipped.is_empty() {
                notes.push(Note::new("VANTAGE_COMPARISON_SKIPPED", "vantage comparison skipped: ambiguous or unmapped service binding"));
            }
            drifts.extend(found);
        }
    }
    let facts = c.facts.unwrap_or_else(|| HostFacts {
        hostname: host.id.clone(),
        os: OsKind::Other,
        arch: ArchKind::Other,
        is_root: false,
        init_system: InitSystem::Unknown,
        crypto_policies: false,
        home_dir: None,
    });
    // Compared with what was known before: once saved, it would be compared
    // with itself.
    let outcome = match &cx.expect {
        Some((key, v)) if *v == vantage => Some(evaluate_expect_resolved(
            store, &host.id, vantage, &c.snapshot, at, key, cx.profile, cx.policy, now(), cx.max_age,
        )?),
        _ => None,
    };
    let request_id = format!("fleet-scan:{}:{}:{}", cx.run_id, host.id, vantage.as_str());
    let request_hash = hash("pqc/request/v1", &("fleet-scan", &host.id, vantage, &c.inventory, cx.profile));
    let assessment = evaluate(&c.snapshot, cx.policy, cx.profile);
    let saved = store.commit_host_snapshot_with_meta(
        &host.id, vantage, None, &facts, c.bundle_meta.as_ref(), &request_id, &request_hash, at, &c.inventory, &c.plan,
        &c.snapshot, &assessment,
    );
    match saved.map_err(Fail::from) {
        Ok(_) => Ok(Ok(outcome)),
        Err(f) if f.exit == 2 => Ok(Err(HostError { code: f.code, detail: f.detail })),
        Err(f) => Err(f),
    }
}

/// `fleet scan` data as text.
fn render_scan(data: &Value, now: i64) -> String {
    use std::fmt::Write;
    let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let mut o = String::new();
    for h in list(&data["hosts"]) {
        let _ = writeln!(o, "{:<32}  {}", s(&h["host"]), s(&h["status"]).to_uppercase());
        for v in list(&h["vantages"]) {
            let from = if v["vantage"] == "probe" { "over the network" } else { "on the host" };
            let what = match s(&v["status"]).as_str() {
                "pass" => "no problems you can fix now".into(),
                "fail" => {
                    let n = list(&v["gate"]["open"]).len() + list(&v["gate"]["expired"]).len();
                    plural(n, "problem", "problems")
                }
                "partial" => "some required checks could not run".into(),
                "stale" => "last examined too long ago".into(),
                "missing" => "never examined".into(),
                _ => format!("{}: {}", s(&v["error"]["code"]), s(&v["error"]["detail"])),
            };
            let seen = v["captured_at"].as_i64().map(|t| format!(" ({})", ago(now - t))).unwrap_or_default();
            let _ = writeln!(o, "    {from}: {what}{seen}");
        }
        for d in list(&h["vantage_disagreement"]) {
            let _ = writeln!(o, "    disagreement at {}: {}", s(&d["locator"]), s(&d["detail"]));
        }
        for n in list(&h["notes"]) {
            let _ = writeln!(o, "    note: {}", s(&n["detail"]));
        }
    }
    let result = match data["status"].as_str() {
        Some("pass") => "PASS",
        Some("fail") => "FAIL",
        _ => "INCOMPLETE (some hosts could not be fully examined)",
    };
    let _ = writeln!(o, "\nResult: {result}  (profile {})", s(&data["profile"]));
    if let Some(outcome) = data["expect_resolved"]["outcome"].as_str() {
        let _ = writeln!(o, "Finding {}: {outcome}", s(&data["expect_resolved"]["finding"]));
    }
    o
}

fn write_fleet_html(path: &str, db: &Path, r: &FleetReport, notes: &[String]) -> Result<(), Fail> {
    write_html_file(path, db, &render_fleet_html(r, &HtmlOptions { notes, ..HtmlOptions::default() }))?;
    eprintln!("pqc: wrote HTML report to {path}");
    Ok(())
}

fn fleet_report_cmd(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--profile", "--max-age", "--strict", "--redact-graph", "--html", "--json"])?;
    if !a.pos.is_empty() {
        return Err(invalid("USAGE", "fleet report takes no positional arguments"));
    }
    let opts = FleetReportOptions {
        profile: a.profile_or_default()?,
        max_age: max_age(&a)?,
        now: now(),
        strict: a.has("--strict"),
        redact_graph: a.has("--redact-graph"),
        host_filter: None,
    };
    if let Some(path) = a.get("--html") {
        check_html_path(path, db)?;
    }
    let r = build_fleet_report(&open_store(db)?, Policy::embedded(), &opts)?;
    if let Some(path) = a.get("--html") {
        write_fleet_html(path, db, &r, &[])?;
    }
    let human = !a.has("--json") && std::io::stdout().is_terminal();
    Ok(Ok_ {
        exit: r.gate.exit,
        data: serde_json::to_value(&r).expect("serializable"),
        meta: Meta { as_of: Some(opts.now), ..Meta::default() },
        text: human.then(|| render_fleet(&r)),
    })
}

/// A fleet report as text: how each host is, and what there is to fix.
fn render_fleet(r: &FleetReport) -> String {
    use std::fmt::Write;
    if r.hosts.is_empty() {
        return "No hosts yet. Add one with `pqc fleet add NAME`.\n".into();
    }
    let mut o = String::new();
    let hosts = plural(r.gate.total_hosts, "host", "hosts");
    let _ = writeln!(o, "\n{}  (profile {})", bold(&format!("pqc: post-quantum check of {hosts}")), r.profile.as_str());

    let width = r.hosts.iter().map(|h| h.host_id.len()).max().unwrap_or(0).max(4);
    let heading = format!("{:width$}  {:<11}  {:>6}  {:<15}  {:<11}  {:<8}  SCANNED", "HOST", "STATUS", "TO FIX", "SYSTEM", "SEEN FROM", "RUN AS");
    let _ = writeln!(o, "\n{}", bold(&heading));
    for h in &r.hosts {
        let status = format!("{:<11}", h.status.as_str());
        let status = if h.status == HostStatus::Pass { status } else { red(&status) };
        let root = match h.is_root {
            Some(true) => "root",
            Some(false) => "non-root",
            None => "-",
        };
        let stale = if h.status == HostStatus::Stale { " — stale" } else { "" };
        let age = h.age_secs.map_or("never".into(), |s| format!("{}{stale}", ago(s)));
        let system = h.system().unwrap_or("-".into());
        let _ = writeln!(o, "{:width$}  {status}  {:>6}  {system:<15}  {:<11}  {root:<8}  {age}", h.host_id, h.actionable_count, h.vantage_label);
        if let Some(e) = &h.last_error {
            let _ = writeln!(o, "    last attempt failed: {}", sanitize_path(e));
        }
        for g in h.gaps.iter().take(5) {
            let _ = writeln!(o, "    {}", sanitize_path(g));
        }
        if h.gaps.len() > 5 {
            let _ = writeln!(o, "    …and {} more", h.gaps.len() - 5);
        }
    }

    let (accepted, current): (Vec<&FleetIssue>, Vec<&FleetIssue>) = r.issues.iter().partition(|i| i.accepted());
    let in_section = |s: Section| current.iter().copied().filter(|i| i.section() == s).collect::<Vec<_>>();
    let sections = SECTIONS.map(|(s, heading, subtitle, _)| (in_section(s), heading, subtitle));
    for (issues, heading, subtitle) in sections.into_iter().chain([(accepted, "ACCEPTED RISKS", "")]) {
        if issues.is_empty() {
            continue;
        }
        let _ = writeln!(o, "\n{}", section_heading(heading, subtitle, issues.len()));
        for i in issues {
            let lead = i.lead();
            let on = i.hosts.iter().map(|h| h.host_id.as_str()).collect::<Vec<_>>().join(", ");
            let _ = writeln!(o, "\n  {}  {}  {}", i.display_id, severity(lead), sanitize_path(&i.title));
            let _ = writeln!(o, "      On: {on}");
            let _ = writeln!(o, "      {}", sanitize_path(&lead.summary));
        }
    }

    let result = match r.gate.status {
        GateStatus::Pass => "PASS".to_string(),
        GateStatus::Fail => red("FAIL"),
        GateStatus::Partial => "INCOMPLETE (some hosts need a complete, recent scan)".into(),
    };
    let (auto, operator) = (in_section(Section::Automatic).len(), in_section(Section::OperatorAction).len());
    let fixes = plural(auto, "automatic fix", "automatic fixes");
    let _ = write!(o, "\n{} {result}: {fixes}, {operator} requiring operator action. {hosts}", bold("Result:"));
    let totals = [(r.gate.failing_hosts, "failing"), (r.gate.stale_hosts, "stale"), (r.gate.incomplete_hosts, "incomplete")];
    for (n, what) in totals.iter().filter(|(n, _)| *n > 0) {
        let _ = write!(o, ", {n} {what}");
    }
    let _ = writeln!(o, ".");
    if r.redacted {
        let _ = writeln!(o, "Key relationships between hosts are left out.");
    } else if auto + operator > 0 {
        let _ = writeln!(o, "Steps to fix these, for you or a coding agent: `pqc fleet prompt` (all), or `pqc fleet prompt ID` without the #.");
    }
    o
}

fn fleet_packet_cmd(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--host", "--finding", "--profile"])?;
    if !a.pos.is_empty() {
        return Err(invalid("USAGE", "fleet packet takes no positional arguments"));
    }
    let (name, key) = (a.req("--host")?, a.req("--finding")?);
    if !pqc_core::valid_hash(key) {
        return Err(bad_field("--finding", "expected a finding's 64-digit hash"));
    }
    let profile = a.profile_or_default()?;
    let (store, policy) = (open_store(db)?, Policy::embedded());
    let host = active_host(&store, name)?;
    let (finding, m, s) = last_seen(&store, &host, key, profile, policy)?.ok_or_else(|| invalid("FINDING_NOT_FOUND", key))?;
    let target = s.snapshot.targets.iter().find(|t| t.id == finding.target);
    let target = target.ok_or_else(|| invalid("TARGET_NOT_FOUND", &finding.target))?;
    let p = fleet_packet(&finding, &s.snapshot, target, &host.id, host.mode, m.vantage, profile, policy)?;
    Ok(Ok_ {
        data: serde_json::to_value(&p).expect("serializable"),
        exit: 0,
        meta: Meta { snapshot_id: Some(m.snapshot_id), captured_at: Some(m.captured_at), ..Meta::default() },
        text: None,
    })
}

fn fleet_prompt_cmd(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--host", "--auto", "--profile"])?;
    let opts = FleetReportOptions {
        profile: a.profile_or_default()?,
        max_age: DEFAULT_MAX_AGE,
        now: now(),
        strict: false,
        redact_graph: false,
        host_filter: None,
    };
    let r = build_fleet_report(&open_store(db)?, Policy::embedded(), &opts)?;
    let text = render_fleet_prompt(&r, &a.pos, a.get("--host"), a.has("--auto")).map_err(|code| {
        invalid(code, match code {
            "UNKNOWN_HOST" => "no such host in the fleet",
            "INVALID_ISSUE" => "an issue ID is at least 4 hexadecimal digits; `pqc fleet report` lists them",
            "ISSUE_NOT_FOUND" => "no such issue there; `pqc fleet report` lists them",
            "AMBIGUOUS_ISSUE" => "several issue IDs begin with that; give more digits",
            "NO_ACTIONABLE_ISSUES" => "nothing to fix under this profile",
            other => other,
        })
    })?;
    Ok(Ok_ { data: Value::Null, exit: 0, meta: Meta { as_of: Some(opts.now), ..Meta::default() }, text: Some(text) })
}

fn fleet_import(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--host", "--profile", "--strict", "--expect-resolved"])?;
    let host = host_id(a.req("--host")?, "--host")?;
    let profile = a.profile_or_default()?;
    let expect = expect_resolved(&a)?;
    let path = match a.pos.as_slice() {
        [] => "-",
        [path] => path,
        _ => return Err(invalid("USAGE", "fleet import takes one bundle")),
    };
    let bytes = read_bundle(path).map_err(|e| bad_field("FILE", e.to_string()))?;
    let policy = Policy::embedded();
    let at = now();
    let m = validate_and_materialize_bundle(&bytes, host, at, policy).map_err(|e| invalid(e.code, e.detail))?;
    if m.host_facts.hostname != host {
        eprintln!("pqc: note: importing as {host} a bundle from a machine that calls itself {}", m.host_facts.hostname);
    }

    let mut store = open_store(db)?;
    match store.get_fleet_host(host)? {
        // This machine's results must not be another's.
        Some(h) if h.active && h.mode == HostMode::Local && m.host_facts.hostname != host => {
            let detail = format!("{host} is this machine, and the bundle is from one that calls itself {}", m.host_facts.hostname);
            return Err(invalid("HOST_MISMATCH", detail));
        }
        Some(h) if h.active => {}
        Some(_) => return Err(invalid("UNKNOWN_HOST", format!("{host} was removed from the fleet; add it again first"))),
        None => store.upsert_fleet_host(&FleetHost {
            id: host.into(),
            ssh_target: None,
            mode: HostMode::Import,
            probe_endpoints: vec![],
            default_sudo: false,
            remote_bin: None,
            active: true,
            added_at: at,
        })?,
    }
    // Compared with what was known before this bundle.
    let outcome = match &expect {
        Some(key) => Some(evaluate_expect_resolved(
            &store, host, Vantage::Local, &m.snapshot, m.captured_at, key, profile, policy, at, DEFAULT_MAX_AGE,
        )?),
        None => None,
    };
    let assessment = evaluate(&m.snapshot, policy, profile);
    let request_id = format!("fleet-import:{host}:{}", m.digest);
    let duplicate = store.request(&request_id)?.is_some();
    let id = store.commit_host_snapshot_with_meta(
        host, Vantage::Local, Some(&m.digest), &m.host_facts, Some(&fleet_ssh::bundle_meta(&m)), &request_id, &m.digest,
        m.captured_at, &m.inventory, &m.plan, &m.snapshot, &assessment,
    )?;
    // A bundle imported before may have been evaluated under another profile.
    store.save_assessment(id, &assessment)?;
    // The host was examined when the bundle was made, so an old bundle does
    // not clear the error of a later attempt.
    store.record_host_attempt(host, Vantage::Local, m.captured_at.min(at), None)?;

    let gate = disposition(&assessment, &store.decisions(profile, &policy.hash)?, at, a.has("--strict"));
    Ok(Ok_ {
        exit: outcome.map_or(gate_exit(gate.status), |o| o.exit_code()),
        data: json!({
            "host": host, "bundle_digest": m.digest, "duplicate": duplicate, "assessment": assessment, "gate": gate,
            "expect_resolved": outcome.map(|o| json!({"finding": expect, "outcome": o})),
        }),
        meta: Meta { snapshot_id: Some(id), captured_at: Some(m.captured_at), as_of: Some(at), request_id: Some(request_id) },
        text: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqc_core::evidence::{Binding, Check, Evidence, Facts, Reason, Role, context};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "pqc-cli-test-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[cfg(unix)]
    #[test]
    fn acquire_lock_never_follows_a_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = temp_dir("lock-symlink");
        let db = dir.join("pqc.db");
        let victim = dir.join("victim");
        fs::write(&victim, "untouched").unwrap();
        // Planted at an existing file, then at one that would be created.
        for target in [&victim, &dir.join("absent")] {
            symlink(target, dir.join("acquire.lock")).unwrap();
            let e = acquire_lock(&db).unwrap_err();
            assert_eq!((e.code, e.exit), ("STORAGE_ERROR", 5));
            assert!(e.detail.to_ascii_lowercase().contains("symbolic link"), "{}", e.detail);
            fs::remove_file(dir.join("acquire.lock")).unwrap();
        }
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(!dir.join("absent").exists());

        // A hard link is indistinguishable from a lock file, so never truncate.
        fs::hard_link(&victim, dir.join("acquire.lock")).unwrap();
        drop(acquire_lock(&db).unwrap());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
        fs::remove_file(dir.join("acquire.lock")).unwrap();

        let held = acquire_lock(&db).unwrap();
        assert_eq!(held.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(acquire_lock(&db).unwrap_err().code, "BUSY");
    }

    fn seed_snapshot(store: &mut Store, req_id: &str, captured_at: i64, alg: &str) -> i64 {
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[{"id":"this-machine","owner":"ops","modes":["local"],"local":{"roots":["/x"]}}]}"#,
        )
        .unwrap();
        let policy = Policy::embedded();
        let plan = scope::plan(&inv, None, false, &policy.hash).unwrap();
        let mut ev = Evidence::default();
        let ak = context("file", &["/x/authorized_keys"]);
        ev.cover("this-machine", &ak, "/x/authorized_keys", Check::FileRead, true, true, Reason::Ok);
        ev.observe(
            "this-machine",
            &ak,
            "/x/authorized_keys:1",
            Role::SshUserAuth,
            Facts::Key {
                algorithm: alg.into(),
                bits: None,
                fingerprint: format!("fp-{alg}"),
                binding: Binding::Accepted,
                set: Some(ak.clone()),
            },
        );
        let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), inv.targets.clone(), ev);
        let a = evaluate(&snap, policy, Profile::ImmediateHybrid);
        let req_hash = hash("pqc/request/v1", &(req_id, &inv));
        store.commit_scan(req_id, &req_hash, captured_at, &inv, &plan, &snap, &a).unwrap()
    }

    #[test]
    fn report_cmd_renders_latest_snapshot_to_stdout() {
        let dir = temp_dir("stdout");
        let db = dir.join("pqc.db");
        let mut store = Store::open(&db).unwrap();
        seed_snapshot(&mut store, "r1", 1_796_250_000, "ssh-key:ssh-ed25519");
        drop(store);

        let args = vec!["--db".into(), db.display().to_string(), "report".into()];
        let (op, res) = run(&args);
        assert_eq!(op, "report");
        let ok = res.expect("report succeeds");
        assert_eq!(ok.exit, 0);
        let html = ok.text.expect("HTML printed to stdout");
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("FAIL"));
        assert!(html.contains("/x/authorized_keys"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn report_cmd_writes_output_file_with_delta_and_profile() {
        let dir = temp_dir("file");
        let db = dir.join("pqc.db");
        let out = dir.join("report.html");
        let mut store = Store::open(&db).unwrap();
        seed_snapshot(&mut store, "r1", 1_796_250_000, "ssh-key:ssh-ed25519");
        let id2 = seed_snapshot(&mut store, "r2", 1_796_253_600, "ssh-key:ecdsa-sha2-nistp384");
        drop(store);

        let args = vec![
            "--db".into(),
            db.display().to_string(),
            "report".into(),
            "--snapshot".into(),
            id2.to_string(),
            "--output".into(),
            out.display().to_string(),
        ];
        let (op, res) = run(&args);
        assert_eq!(op, "report");
        let ok = res.expect("report --output succeeds");
        assert_eq!(ok.exit, 0);
        assert!(ok.text.is_none());
        assert_eq!(ok.data["snapshot_id"], id2);
        let html = fs::read_to_string(&out).unwrap();
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("PASS"));
        assert!(html.contains("Since check #1"));
        assert!(html.contains("2 fixed"));

        // Re-render the same snapshot under strict CNSA 2.0: P-384 fails there.
        let args_strict = vec![
            "--db".into(),
            db.display().to_string(),
            "report".into(),
            "--snapshot".into(),
            id2.to_string(),
            "--profile".into(),
            "CNSA_2_0_STRICT".into(),
        ];
        let (_, res_strict) = run(&args_strict);
        let html_strict = res_strict.expect("strict report succeeds").text.expect("stdout HTML");
        assert!(html_strict.contains("CNSA_2_0_STRICT"));
        assert!(html_strict.contains("FAIL"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn report_cmd_errors_on_empty_store() {
        let dir = temp_dir("empty");
        let db = dir.join("pqc.db");
        let _ = Store::open(&db).unwrap();

        let args = vec!["--db".into(), db.display().to_string(), "report".into()];
        let (op, res) = run(&args);
        assert_eq!(op, "report");
        let err = res.err().expect("empty store fails");
        assert_eq!(err.code, "SNAPSHOT_NOT_FOUND");
        assert_eq!(err.exit, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_accepts_html_flag() {
        let dir = temp_dir("check-html-flag");
        let db = dir.join("pqc.db");
        let out = dir.join("report.html");
        // Pass an invalid profile so check stops right after flag parsing without scanning.
        let args = vec![
            "--db".into(),
            db.display().to_string(),
            "check".into(),
            "--html".into(),
            out.display().to_string(),
            "--profile".into(),
            "NOT_A_PROFILE".into(),
        ];
        let (op, res) = run(&args);
        assert_eq!(op, "check");
        let err = res.err().expect("invalid profile fails");
        assert_eq!(err.code, "INVALID_REQUEST");
        assert_eq!(err.field, Some("--profile"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prompt_cmd_outputs_batch_and_single_issue_prompts() {
        let dir = temp_dir("prompt");
        let db = dir.join("pqc.db");
        let mut store = Store::open(&db).unwrap();
        let id1 = seed_snapshot(&mut store, "r1", 1_796_250_000, "ssh-key:ssh-ed25519");
        let id2 = seed_snapshot(&mut store, "r2", 1_796_253_600, "ssh-key:ecdsa-sha2-nistp384");
        drop(store);

        // Batch prompt on failing snapshot #1.
        let args = vec![
            "--db".into(),
            db.display().to_string(),
            "prompt".into(),
            "--snapshot".into(),
            id1.to_string(),
        ];
        let (op, res) = run(&args);
        assert_eq!(op, "prompt");
        let text = res.expect("prompt succeeds").text.expect("plain text prompt");
        assert!(text.contains("/x/authorized_keys"));
        assert!(text.contains("pqc diff --from 1 --to <NEW_SNAPSHOT_ID> --profile IMMEDIATE_HYBRID"));

        // Single issue #1.
        let args_one = vec![
            "--db".into(),
            db.display().to_string(),
            "prompt".into(),
            "1".into(),
            "--snapshot".into(),
            id1.to_string(),
        ];
        let (_, res_one) = run(&args_one);
        let text_one = res_one.expect("prompt 1 succeeds").text.expect("plain text prompt");
        assert!(text_one.contains("Issue: [CRITICAL]"));

        // Out-of-range issue number fails with INVALID_ISSUE.
        let args_bad = vec![
            "--db".into(),
            db.display().to_string(),
            "prompt".into(),
            "99".into(),
            "--snapshot".into(),
            id1.to_string(),
        ];
        let (_, res_bad) = run(&args_bad);
        let err_bad = res_bad.err().expect("invalid issue fails");
        assert_eq!(err_bad.code, "INVALID_ISSUE");
        assert_eq!(err_bad.exit, 2);

        // Latest snapshot #2 passes -> NO_ACTIONABLE_ISSUES.
        let args_pass = vec![
            "--db".into(),
            db.display().to_string(),
            "prompt".into(),
            "--snapshot".into(),
            id2.to_string(),
        ];
        let (_, res_pass) = run(&args_pass);
        let err_pass = res_pass.err().expect("passing snapshot has no prompt");
        assert_eq!(err_pass.code, "NO_ACTIONABLE_ISSUES");
        assert_eq!(err_pass.exit, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_includes_agent_prompt_only_when_actionable() {
        let dir = temp_dir("render-prompt");
        let db = dir.join("pqc.db");
        let mut store = Store::open(&db).unwrap();
        let id_fail = seed_snapshot(&mut store, "r1", 1_796_250_000, "ssh-key:ssh-ed25519");
        let id_pass = seed_snapshot(&mut store, "r2", 1_796_253_600, "ssh-key:ecdsa-sha2-nistp384");
        let policy = Policy::embedded();

        let s_fail = store.snapshot(id_fail).unwrap();
        let a_fail = evaluate(&s_fail.snapshot, policy, Profile::ImmediateHybrid);
        let g_fail = disposition(&a_fail, &[], 1_796_250_000, false);
        let r_fail = report(&s_fail.snapshot, &a_fail);
        let out_fail = render(&r_fail, &g_fail, None, &[], Profile::ImmediateHybrid, &["web1".into()], id_fail, 1_796_250_000);
        assert!(out_fail.contains("REQUIRES OPERATOR ACTION (1)"));
        assert!(out_fail.contains("0 automatic fixes, 1 requiring operator action"));
        assert!(out_fail.contains("AGENT PROMPT"));
        assert!(out_fail.contains("pqc prompt <N>"));
        assert!(out_fail.contains("Remediate this post-quantum cryptography issue"));

        // `prompt --auto` errors cleanly when only operator-action issues exist, and rejects combining with issue numbers.
        let (_, res_auto_none) = run(&[
            "--db".into(),
            db.display().to_string(),
            "prompt".into(),
            "--auto".into(),
            "--snapshot".into(),
            id_fail.to_string(),
        ]);
        assert_eq!(res_auto_none.err().expect("no auto fixes").code, "NO_ACTIONABLE_ISSUES");
        let (_, res_auto_both) = run(&[
            "--db".into(),
            db.display().to_string(),
            "prompt".into(),
            "--auto".into(),
            "1".into(),
            "--snapshot".into(),
            id_fail.to_string(),
        ]);
        assert_eq!(res_auto_both.err().expect("invalid combo").code, "INVALID_REQUEST");

        let s_pass = store.snapshot(id_pass).unwrap();
        let a_pass = evaluate(&s_pass.snapshot, policy, Profile::ImmediateHybrid);
        let g_pass = disposition(&a_pass, &[], 1_796_253_600, false);
        let r_pass = report(&s_pass.snapshot, &a_pass);
        let out_pass = render(&r_pass, &g_pass, None, &[], Profile::ImmediateHybrid, &["web1".into()], id_pass, 1_796_253_600);
        assert!(!out_pass.contains("AGENT PROMPT"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prompt_auto_selects_only_automatic_fixes_and_render_segments_sections() {
        let dir = temp_dir("prompt-auto");
        let db = dir.join("pqc.db");
        let mut store = Store::open(&db).unwrap();
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[{"id":"this-machine","owner":"ops","modes":["local"],"local":{"roots":["/x"],"tailscale":true,"tailscale_version":[1,104,7]}}]}"#,
        )
        .unwrap();
        let policy = Policy::embedded();
        let plan = scope::plan(&inv, None, false, &policy.hash).unwrap();
        let mut ev = Evidence::default();
        let ak = context("file", &["/x/authorized_keys"]);
        ev.cover("this-machine", &ak, "/x/authorized_keys", Check::FileRead, true, true, Reason::Ok);
        ev.observe(
            "this-machine",
            &ak,
            "/x/authorized_keys:1",
            Role::SshUserAuth,
            Facts::Key {
                algorithm: "ssh-key:ssh-ed25519".into(),
                bits: None,
                fingerprint: "fp-ed".into(),
                binding: Binding::Accepted,
                set: Some(ak.clone()),
            },
        );
        let ts = context("tailscale", &[]);
        ev.cover("this-machine", &ts, "tailscale", Check::Scope, true, true, Reason::Ok);
        ev.observe(
            "this-machine",
            &ts,
            "tailscale",
            Role::ManagedVpnKex,
            Facts::Offer {
                row: "tailscale".into(),
                axis: pqc_core::evidence::Axis::Kex,
                offered: vec![],
                selected: Some("vpn-kex:wireguard".into()),
                outcome: pqc_core::evidence::Outcome::Configured,
            },
        );
        let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), inv.targets.clone(), ev);
        let a = evaluate(&snap, policy, Profile::ImmediateHybrid);
        let req_hash = hash("pqc/request/v1", &("mixed", &inv));
        let id = store.commit_scan("mixed", &req_hash, 1_796_250_000, &inv, &plan, &snap, &a).unwrap();

        let s = store.snapshot(id).unwrap();
        let a = evaluate(&s.snapshot, policy, Profile::ImmediateHybrid);
        let g = disposition(&a, &[], 1_796_250_000, false);
        let r = report(&s.snapshot, &a);
        let rendered = render(&r, &g, None, &[], Profile::ImmediateHybrid, &["web1".into()], id, 1_796_250_000);
        assert!(rendered.contains("AUTOMATIC FIXES (1)"));
        assert!(rendered.contains("REQUIRES OPERATOR ACTION (1)"));
        assert!(rendered.contains("1 automatic fix, 1 requiring operator action"));
        assert!(rendered.contains("pqc prompt --auto"));
        assert!(rendered.find("Tailscale").unwrap() < rendered.find("/x/authorized_keys").unwrap());

        let (_, res_auto) = run(&[
            "--db".into(),
            db.display().to_string(),
            "prompt".into(),
            "--auto".into(),
            "--snapshot".into(),
            id.to_string(),
        ]);
        let auto_txt = res_auto.expect("prompt --auto succeeds").text.unwrap();
        assert!(auto_txt.contains("Tailscale"));
        assert!(!auto_txt.contains("/x/authorized_keys"));

        // Issue #1 is the automatic Tailscale fix, matching rendered numbering.
        let (_, res_1) = run(&[
            "--db".into(),
            db.display().to_string(),
            "prompt".into(),
            "1".into(),
            "--snapshot".into(),
            id.to_string(),
        ]);
        assert!(res_1.expect("prompt 1 succeeds").text.unwrap().contains("Tailscale"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn html_output_never_overwrites_the_state_database() {
        let dir = temp_dir("html-db-guard");
        let db = dir.join("pqc.db");
        fs::write(&db, "database bytes").unwrap();
        let wal = dir.join("pqc.db-wal");
        fs::write(&wal, "wal bytes").unwrap();
        let link = dir.join("link.html");
        std::os::unix::fs::symlink(&db, &link).unwrap();
        let hard = dir.join("hard.html");
        fs::hard_link(&db, &hard).unwrap();
        for path in [&db, &wal, &link, &hard] {
            let err = write_html_file(&path.to_string_lossy(), &db, "<html></html>").unwrap_err();
            assert_eq!(err.code, "INVALID_OUTPUT_PATH");
        }
        assert_eq!(fs::read_to_string(&db).unwrap(), "database bytes");
        assert_eq!(fs::read_to_string(&wal).unwrap(), "wal bytes");

        let ok = dir.join("report.html");
        write_html_file(&ok.to_string_lossy(), &db, "<html></html>").unwrap();
        assert_eq!(fs::read_to_string(&ok).unwrap(), "<html></html>");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn databases_and_reports_are_private_and_never_written_through_a_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = temp_dir("private-files");
        let (db, page) = (dir.join("pqc.db"), dir.join("fleet.html"));
        let html = |db: &Path| cli(db, &["fleet", "report", "--html", page.to_str().unwrap()]);
        cli(&db, &["fleet", "add", "web1"]).unwrap();
        html(&db).unwrap();
        // While it is open, so that it has its other files.
        let store = open_store(&db).unwrap();
        store.list_fleet_hosts(true).unwrap();
        for name in ["pqc.db", "pqc.db-wal", "pqc.db-shm", "fleet.html"] {
            assert_eq!(mode(&dir.join(name)), 0o600, "{name}");
        }
        drop(store);

        // A report replaces all of a longer file.
        fs::write(&page, "x".repeat(1 << 20)).unwrap();
        html(&db).unwrap();
        let text = fs::read_to_string(&page).unwrap();
        assert!(text.ends_with("</html>\n") || text.ends_with("</html>"), "{}", &text[text.len() - 20..]);

        // To a file that exists, and to one that would be created.
        let (victim, absent) = (dir.join("victim"), dir.join("absent"));
        let bundle = bundle(&dir, now(), Some(GOOD));
        for target in [&victim, &absent] {
            fs::write(&victim, "").unwrap();
            fs::remove_file(&page).unwrap();
            symlink(target, &page).unwrap();
            let e = html(&db).err().unwrap();
            assert_eq!((e.code, e.exit), ("STORAGE_ERROR", 5));
            assert!(e.detail.contains("symbolic link"), "{}", e.detail);

            // SQLite would make an empty file a database.
            let link = dir.join("link.db");
            symlink(target, &link).unwrap();
            let commands: [&[&str]; 14] = [
                &["scan", "--inventory", "@x"], &["report"], &["prompt"], &["evaluate", "--snapshot", "1", "--profile", "IMMEDIATE_HYBRID"],
                &["show", "history"], &["diff", "--from", "1", "--to", "2", "--profile", "IMMEDIATE_HYBRID"], &["diff", "--host", "web1"],
                &["packet", "--snapshot", "1", "--profile", "IMMEDIATE_HYBRID", "--target", "x", "--finding", "x"],
                &["fleet", "add", "web1"], &["fleet", "remove", "web1"], &["fleet", "list"], &["fleet", "scan"], &["fleet", "report"],
                &["fleet", "import", "--host", "web1", &bundle],
            ];
            for args in commands {
                assert_eq!(fails(&link, args), ("STORAGE_ERROR", 5), "{args:?}");
            }
            fs::remove_file(&link).unwrap();
        }
        assert_eq!(fs::read_to_string(&victim).unwrap(), "");
        assert!(!absent.exists());

        // Only the file itself must not be a link.
        symlink(&dir, dir.join("sub")).unwrap();
        cli(&dir.join("sub/pqc.db"), &["fleet", "list"]).unwrap();
        // Discovery needs no database, so it makes none.
        cli(&absent, &["fleet", "discover"]).unwrap();
        assert!(!absent.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn target_labels_name_each_machine_once() {
        let labels = |local: &str, listener: &str| {
            let inv = Inventory::parse(
                format!(
                    r#"{{"v":1,"targets":[{{"id":"{local}","owner":"o","modes":["local"],"local":{{"roots":["/x"]}}}},
                    {{"id":"{listener}","owner":"o","modes":["active"],"endpoint":{{"transport":"ssh","host":"127.0.0.1","port":22,"allowed_ips":["127.0.0.1"]}}}},
                    {{"id":"edge","owner":"o","modes":["active"],"endpoint":{{"transport":"tls","host":"example.org","port":443,"allowed_ips":["192.0.2.1"]}}}}]}}"#
                )
                .as_bytes(),
            )
            .unwrap();
            target_labels(&Snapshot::seal(inv.hash(), "p".into(), inv.targets, Evidence::default()))
        };
        let listener = scope::listener_target_id("web1", scope::Transport::Ssh, "127.0.0.1".parse().unwrap(), 22);
        assert_eq!(labels("web1", &listener), ["web1", "example.org"]);
        // Snapshots saved before hostnames identified machines.
        assert_eq!(labels("this-machine", "this-machine-ssh-22"), ["this machine", "example.org"]);

        // A host that is only named so.
        let mut named = scope::Target { id: "this-machine-example-org-22".into(), owner: "o".into(), modes: vec![], local: None, endpoint: None };
        named.endpoint = Some(scope::Endpoint {
            transport: scope::Transport::Ssh, host: "this-machine.example.org".into(), port: 22, allowed_ips: vec![], sni: None,
        });
        assert_eq!(target_labels(&Snapshot::seal("s".into(), "p".into(), vec![named], Evidence::default())), ["this-machine.example.org"]);
    }

    #[test]
    fn host_labels_drop_url_secrets_paths_and_queries() {
        let label = host_label("https://user:secret@example.org/admin?token=leaked").unwrap();
        assert_eq!(label, "example.org");
        for leak in ["secret", "user", "admin", "token", "leaked", "https"] {
            assert!(!label.contains(leak), "{label} leaks {leak}");
        }
        assert_eq!(host_label("Example.COM").unwrap(), "example.com");
        assert_eq!(host_label("example.com:8443").unwrap(), "example.com:8443");
        assert_eq!(host_label("ssh://git@example.com/repo").unwrap(), "example.com");
        assert_eq!(host_label("*.example.com").unwrap_err().code, "HOST_UNREACHABLE");
    }

    /// An invalid name would otherwise silently become the OS hostname.
    #[test]
    fn host_names_are_validated_before_anything_runs() {
        let dir = temp_dir("host-flag");
        let db = dir.join("state").join("pqc.db");
        for bad in ["", "this-machine", "Web1", "a--b", "web1.example.org"] {
            for cmd in [&["collect"][..], &["check"], &[]] {
                let mut args = vec!["--db".to_string(), db.display().to_string()];
                args.extend(cmd.iter().chain(&["--host", bad]).map(|s| s.to_string()));
                let err = run(&args).1.err().expect("invalid host name fails");
                assert_eq!((err.code, err.exit, err.field), ("INVALID_REQUEST", 2, Some("--host")), "{cmd:?} {bad:?}");
                assert!(!db.exists() && !db.with_file_name("acquire.lock").exists());
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_never_touches_the_state_directory() {
        let dir = temp_dir("collect-state");
        let db = dir.join("state").join("pqc.db");
        let run = |extra: &[&str]| {
            let mut args = vec!["--db".to_string(), db.display().to_string(), "collect".into()];
            args.extend(extra.iter().map(|s| s.to_string()));
            let (op, res) = run(&args);
            assert_eq!(op, "collect");
            res.err().expect("bad arguments fail").code
        };
        assert_eq!(run(&["web1.invalid"]), "USAGE");
        assert_eq!(run(&["--html", "x"]), "UNKNOWN_FLAG");
        assert_eq!(run(&["--host", "a--b"]), "INVALID_REQUEST");
        assert!(!db.parent().unwrap().exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn version_flag_returns_pkg_version() {
        for flag in ["-V", "--version", "version"] {
            let (op, res) = run(&[flag.into()]);
            assert_eq!(op, "version");
            let ok = res.expect("version succeeds");
            assert_eq!(ok.exit, 0);
            assert_eq!(ok.text.as_deref(), Some(concat!("pqc ", env!("CARGO_PKG_VERSION"), "\n")));
        }
        let (_, bad) = run(&["--version".into(), "extra".into()]);
        assert_eq!(bad.err().expect("extra arg rejected").code, "USAGE");
    }

    #[test]
    fn incomplete_check_is_never_an_all_clear() {
        let empty = Report { issues: vec![], unchecked: vec!["/x: timed out".into()], unreadable: 1, ok: 1 };
        let mut gate = Gate { status: GateStatus::Partial, as_of: 0, open: vec![], accepted: vec![], expired: vec![], external: vec![], strict: false };
        let text = |g: &Gate| render(&empty, g, None, &[], Profile::ImmediateHybrid, &[], 1, 0);
        assert!(!text(&gate).contains("No problems found"));
        assert!(text(&gate).contains("1 private file unreadable"));
        gate.status = GateStatus::Pass;
        assert!(text(&gate).contains("No problems found"));
    }

    fn cli(db: &Path, args: &[&str]) -> Result<Ok_, Fail> {
        let mut raw = vec!["--db".to_string(), db.display().to_string()];
        raw.extend(args.iter().map(|s| s.to_string()));
        run(&raw).1
    }

    /// Error code and exit status of a command that must fail.
    fn fails(db: &Path, args: &[&str]) -> (&'static str, i32) {
        let e = cli(db, args).err().unwrap_or_else(|| panic!("{args:?} succeeded"));
        (e.code, e.exit)
    }

    const WEAK: &str = "ssh-kex:curve25519-sha256";
    const GOOD: &str = "ssh-kex:mlkem768x25519-sha256";

    /// What `web1` reports: one SSH key exchange method, or with none nothing
    /// at all. Returns the path of the bundle.
    fn bundle(dir: &Path, captured_at: i64, kex: Option<&str>) -> String {
        let origin = json!({"listener_index": null, "context_kind": "sshd-t",
            "context_parts": ["sshd://effective-config"], "locator": "sshd://effective-config"});
        let with = |extra: Value| {
            let mut v = origin.clone();
            v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            v
        };
        let obs = kex.map(|k| with(json!({"role": "SSH_KEX", "source": "OPENSSH_SERVER", "key_material": null, "facts":
            {"kind": "OFFER", "row": "sshd-t", "axis": "KEX", "offered": [k], "selected": k, "outcome": "CONFIGURED"}})));
        let cov = kex.map(|_| with(json!({"check": "FILE_READ", "required": true, "complete": true, "reason": "OK"})));
        let b = json!({"bundle_v": 1, "collector_version": "0.2.1", "captured_at": captured_at,
            "host_facts": {"hostname": "web1", "os": "linux", "arch": "x86_64", "is_root": true,
                           "init_system": "systemd", "crypto_policies": false},
            "listeners": [], "observations": Vec::from_iter(obs), "coverage": Vec::from_iter(cov), "notes": [],
            "service_bindings": [{"listener_index": null, "source": "OPENSSH_SERVER", "port": 22,
                                  "default_server": true, "ambiguous": false}]});
        let path = dir.join(format!("bundle-{captured_at}-{}.json", kex.unwrap_or("none").replace(':', "-")));
        fs::write(&path, canonical(&b)).unwrap();
        path.display().to_string()
    }

    #[test]
    fn fleet_add_records_how_to_reach_a_host() {
        let dir = temp_dir("fleet-add");
        let db = dir.join("pqc.db");
        let add = |args: &[&str]| cli(&db, &[&["fleet", "add"], args].concat());
        let ok = add(&["web1"]).unwrap();
        assert_eq!((ok.exit, &ok.data["created"], &ok.data["host"]["mode"]), (0, &json!(true), &json!("ssh")));
        assert_eq!(ok.data["host"]["ssh_target"], "web1");

        // Adding a host again replaces its settings.
        let ok = add(&[
            "web1", "ops@web1.example.org", "--sudo", "--remote-bin", "/usr/local/bin/pqc", "--endpoint", "ssh://web1.example.org:2222",
            "--endpoint", "tls://web1.example.org?sni=www.example.org", "--endpoint", "ssh://WEB1.example.org:2222",
        ])
        .unwrap();
        assert_eq!(ok.data["created"], false);
        let h = Store::open(&db).unwrap().get_fleet_host("web1").unwrap().unwrap();
        assert_eq!((h.mode, h.ssh_target.as_deref(), h.remote_bin.as_deref()), (HostMode::Ssh, Some("ops@web1.example.org"), Some("/usr/local/bin/pqc")));
        assert!(h.default_sudo && h.active);
        let eps: Vec<_> = h.probe_endpoints.iter().map(|e| (e.transport, e.port, e.sni.as_deref())).collect();
        assert_eq!(eps, [(scope::Transport::Ssh, 2222, None), (scope::Transport::Tls, 443, Some("www.example.org"))]);

        let mode = |args: &[&str]| {
            let ok = add(args).unwrap();
            assert_eq!(ok.data["host"]["ssh_target"], Value::Null);
            ok.data["host"]["mode"].as_str().unwrap().to_string()
        };
        assert_eq!(mode(&["nas", "--probe-only", "--endpoint", "tls://nas.example.org"]), "probe_only");
        assert_eq!(mode(&["airgap", "--import", "--endpoint", "ssh://192.0.2.7"]), "import");
        assert_eq!(mode(&["laptop", "--local"]), "local");
        // This machine's name is its hostname unless given.
        assert_eq!(add(&["--local"]).unwrap().data["host"]["id"], json!(pqc_core::capture_hostname()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fleet_add_rejects_what_it_cannot_use() {
        let dir = temp_dir("fleet-add-bad");
        let db = dir.join("pqc.db");
        let add = |args: &[&str]| fails(&db, &[&["fleet", "add"], args].concat());
        for bad in ["Web1", "a--b", "this-machine", "web1.example.org", ""] {
            assert_eq!(add(&[bad]), ("INVALID_REQUEST", 2), "{bad:?}");
        }
        for bad in ["-oProxyCommand=sh", "-lroot", "ops@-lroot", "ssh://-lroot", "web1 reboot", "web1;reboot", "$(reboot)", "", "a\nb"] {
            assert_eq!(add(&["web1", bad]), ("INVALID_REQUEST", 2), "{bad:?}");
        }
        for bad in ["pqc", "/opt/pqc;reboot", "/opt/a b", "/opt/$HOME", "/", ""] {
            assert_eq!(add(&["web1", "--remote-bin", bad]), ("INVALID_REQUEST", 2), "{bad:?}");
        }
        for bad in ["web1.example.org:443", "https://web1.example.org", "ssh://web1?sni=a"] {
            assert_eq!(add(&["web1", "--endpoint", bad]), ("INVALID_ENDPOINT", 2), "{bad:?}");
        }
        for bad in [
            &["web1", "--local", "--import"][..], &["web1", "--local", "--probe-only", "--endpoint", "ssh://a"],
            &["web1", "--import", "--probe-only", "--endpoint", "ssh://a"], &["web1", "--probe-only"],
            &["web1", "ops@web1", "--local"], &["web1", "ops@web1", "--import"], &["web1", "--local", "--sudo"],
            &["web1", "--import", "--remote-bin", "/opt/pqc"],
        ] {
            assert_eq!(add(bad), ("INVALID_REQUEST", 2), "{bad:?}");
        }
        assert_eq!(add(&[]), ("USAGE", 2));
        assert_eq!(add(&["a", "b", "c"]), ("USAGE", 2));
        assert_eq!(add(&["a", "--sudo", "--sudo"]), ("DUPLICATE_FLAG", 2));
        assert_eq!(add(&["a", "--endpoint"]), ("MISSING_VALUE", 2));
        assert_eq!(fails(&db, &["fleet"]), ("USAGE", 2));
        assert_eq!(fails(&db, &["fleet", "nonsense"]), ("USAGE", 2));
        assert!(Store::open(&db).unwrap().list_fleet_hosts(true).unwrap().is_empty());

        // Its past snapshots would become this machine's, or the reverse.
        cli(&db, &["fleet", "add", "web1"]).unwrap();
        cli(&db, &["fleet", "remove", "web1"]).unwrap();
        assert_eq!(add(&["web1", "--local"]), ("HOST_MODE_CONFLICT", 2));
        cli(&db, &["fleet", "add", "laptop", "--local"]).unwrap();
        assert_eq!(add(&["laptop"]), ("HOST_MODE_CONFLICT", 2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fleet_list_shows_active_hosts_and_how_fresh_they_are() {
        let dir = temp_dir("fleet-list");
        let db = dir.join("pqc.db");
        for h in ["web1", "web2"] {
            cli(&db, &["fleet", "add", h]).unwrap();
        }
        let at = now() - 7200;
        let id = cli(&db, &["fleet", "import", "--host", "web1", &bundle(&dir, at, Some(GOOD))]).unwrap().meta.snapshot_id;
        Store::open(&db).unwrap().record_host_attempt("web1", Vantage::Probe, at, Some("gone\u{1b}[2J\u{202e}")).unwrap();

        let list = |args: &[&str]| cli(&db, &[&["fleet", "list", "--json"], args].concat()).unwrap().data["hosts"].take();
        let hosts = list(&[]);
        assert_eq!((&hosts[0]["id"], &hosts[1]["id"], hosts.as_array().unwrap().len()), (&json!("web1"), &json!("web2"), 2));
        let v = &hosts[0]["vantages"];
        assert_eq!((&v[0]["vantage"], &v[0]["snapshot_id"], &v[0]["captured_at"], &v[0]["error"]), (&json!("local"), &json!(id), &json!(at), &Value::Null));
        assert_eq!((&v[1]["vantage"], &v[1]["snapshot_id"], &v[1]["attempted_at"]), (&json!("probe"), &Value::Null, &json!(at)));
        assert_eq!(hosts[1]["vantages"], json!([]));

        let text = render_hosts(hosts.as_array().unwrap(), at + 7200);
        assert!(text.contains("web1") && text.contains("local 2 hours ago"), "{text}");
        // Errors may quote a remote host.
        assert!(text.contains("gone") && !text.contains('\u{1b}') && !text.contains('\u{202e}'), "{text}");
        assert!(text.contains("web2") && text.contains("never"), "{text}");
        assert!(render_hosts(&[], 0).contains("pqc fleet add"));

        assert_eq!(cli(&db, &["fleet", "remove", "web2"]).unwrap().data, json!({"host": "web2", "active": false}));
        assert_eq!(list(&[]).as_array().unwrap().len(), 1);
        let all = list(&["--all"]);
        assert_eq!((&all[1]["id"], &all[1]["active"]), (&json!("web2"), &json!(false)));
        assert!(render_hosts(all.as_array().unwrap(), 0).contains("removed"));
        assert_eq!(fails(&db, &["fleet", "remove", "nope"]), ("UNKNOWN_HOST", 2));
        assert_eq!(fails(&db, &["fleet", "remove"]), ("USAGE", 2));
        assert_eq!(fails(&db, &["fleet", "list", "web1"]), ("USAGE", 2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn durations_have_units() {
        for (s, want) in [("90", 90), ("90s", 90), ("30m", 1800), ("12h", 43_200), ("7d", DEFAULT_MAX_AGE), ("2w", 1_209_600), ("0", 0)] {
            assert_eq!(parse_duration(s), Some(want), "{s}");
        }
        for s in ["", "d", "-1d", "+1d", "1.5d", "1y", "1 d", "7dd", "99999999999999999999", "9223372036854775807w", "1é"] {
            assert_eq!(parse_duration(s), None, "{s}");
        }
    }

    #[test]
    fn scans_are_summarized_as_text() {
        let gate = json!({"open": ["a", "b"], "expired": ["c"]});
        let v = |vantage: &str, status: &str| json!({"vantage": vantage, "status": status, "captured_at": 0, "gate": gate, "error": null});
        let down = json!({"vantage": "local", "status": "failed", "captured_at": null, "error": {"code": "UNREACHABLE", "detail": "no answer"}});
        let data = json!({"profile": "IMMEDIATE_HYBRID", "status": "partial", "expect_resolved": {"finding": "abc", "outcome": "RESOLVED"}, "hosts": [
            {"host": "web1", "status": "fail", "vantages": [v("local", "fail"), v("probe", "pass")],
             "vantage_disagreement": [{"locator": "192.0.2.1:22", "detail": "differs"}], "notes": [{"code": "X", "detail": "take <care>"}]},
            {"host": "web2", "status": "failed", "vantages": [down], "vantage_disagreement": [], "notes": []},
        ]});
        let text = render_scan(&data, 7200);
        for want in [
            "FAIL\n", "on the host: 3 problems (2 hours ago)", "over the network: no problems", "disagreement at 192.0.2.1:22: differs",
            "note: take <care>", "UNREACHABLE: no answer\n", "Result: INCOMPLETE", "Finding abc: RESOLVED",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }

        let c = |rostered: bool| json!({"name": "web1", "ssh_target": "ops@web1", "source": "ssh_config", "rostered": rostered});
        assert!(render_candidates(&[c(false)]).contains("pqc fleet add web1 ops@web1"));
        assert!(render_candidates(&[c(true)]).contains("already"));
        assert!(render_candidates(&[]).contains("pqc fleet add"));
    }

    #[test]
    fn fleet_import_saves_a_bundle_once_with_its_metadata() {
        let dir = temp_dir("fleet-import");
        let db = dir.join("pqc.db");
        let at = now() - 100;
        let weak = bundle(&dir, at, Some(WEAK));
        let ok = cli(&db, &["fleet", "import", "--host", "web1", &weak]).unwrap();
        assert_eq!((ok.exit, &ok.data["duplicate"], &ok.data["gate"]["status"]), (3, &json!(false), &json!("fail")));
        assert!(ok.data["expect_resolved"].is_null());
        let id = ok.meta.snapshot_id.unwrap();
        let store = Store::open(&db).unwrap();
        assert_eq!(store.get_fleet_host("web1").unwrap().unwrap().mode, HostMode::Import);
        let m = store.host_snapshot_meta(id).unwrap().unwrap();
        assert_eq!((m.captured_at, m.vantage, m.host_facts.hostname.as_str()), (at, Vantage::Local, "web1"));
        assert_eq!(m.bundle_meta["service_bindings"][0]["port"], 22);
        let obs = &store.snapshot(id).unwrap().snapshot.observations[0].id;
        assert_eq!(m.bundle_meta["obs_meta"][obs], json!(["OPENSSH_SERVER", null]));
        assert_eq!(store.host_attempts("web1").unwrap()[0].error, None);
        // A failure since the bundle was made outlives importing it.
        Store::open(&db).unwrap().record_host_attempt("web1", Vantage::Local, at + 50, Some("timed out")).unwrap();
        cli(&db, &["fleet", "import", "--host", "web1", &weak]).unwrap();
        assert!(store.host_attempts("web1").unwrap()[0].error.is_some());
        cli(&db, &["fleet", "import", "--host", "web1", &bundle(&dir, at + 60, Some(WEAK))]).unwrap();
        assert_eq!(store.host_attempts("web1").unwrap()[0].error, None);

        // The same bundle again, evaluated differently.
        let strict = cli(&db, &["fleet", "import", "--host", "web1", "--profile", "CNSA_2_0_STRICT", &weak]).unwrap();
        assert_eq!((strict.meta.snapshot_id, &strict.data["duplicate"]), (Some(id), &json!(true)));
        assert_eq!(strict.data["assessment"]["profile"], "CNSA_2_0_STRICT");
        assert_eq!(cli(&db, &["show", "assessment", &id.to_string(), "CNSA_2_0_STRICT"]).unwrap().exit, 0);

        let good = cli(&db, &["fleet", "import", "--host", "web1", &bundle(&dir, at + 1, Some(GOOD))]).unwrap();
        assert_eq!((good.exit, &good.data["gate"]["status"]), (0, &json!("pass")));
        assert!(good.meta.snapshot_id.unwrap() > id);

        // Importing what `pqc collect` prints, rather than only its data.
        let data: Value = serde_json::from_slice(&fs::read(bundle(&dir, at + 2, Some(GOOD))).unwrap()).unwrap();
        let env = dir.join("envelope.json");
        fs::write(&env, canonical(&json!({"v": 1, "op": "collect", "exit": 0, "error": null, "meta": {}, "data": data}))).unwrap();
        assert_eq!(cli(&db, &["fleet", "import", "--host", "web1", env.to_str().unwrap()]).unwrap().exit, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fleet_import_never_passes_an_empty_bundle() {
        let dir = temp_dir("fleet-empty");
        let db = dir.join("pqc.db");
        let ok = cli(&db, &["fleet", "import", "--host", "web1", &bundle(&dir, now(), None)]).unwrap();
        assert_eq!((ok.exit, &ok.data["gate"]["status"]), (4, &json!("partial")));
        let c = &Store::open(&db).unwrap().snapshot(ok.meta.snapshot_id.unwrap()).unwrap().snapshot.coverage[0];
        assert!(c.gap());
        assert_eq!((c.check, c.reason), (Check::Scope, Reason::NothingToExamine));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fleet_import_refuses_bad_bundles_and_removed_hosts() {
        let dir = temp_dir("fleet-import-bad");
        let db = dir.join("pqc.db");
        let import = |args: &[&str]| fails(&db, &[&["fleet", "import"], args].concat());
        let good = bundle(&dir, now(), Some(GOOD));
        let junk = dir.join("junk.json");
        fs::write(&junk, "{\"hello\":").unwrap();
        let junk = junk.to_str().unwrap();
        let big = dir.join("big.json");
        fs::write(&big, vec![b' '; pqc_core::bundle::MAX_BUNDLE_BYTES + 1]).unwrap();
        assert_eq!(import(&["--host", "web1", junk]), ("MALFORMED_BUNDLE", 2));
        assert_eq!(import(&["--host", "web1", big.to_str().unwrap()]), ("BUNDLE_TOO_LARGE", 2));
        assert_eq!(import(&["--host", "web1", &bundle(&dir, now() + 9999, Some(GOOD))]), ("INVALID_BUNDLE", 2));
        assert_eq!(import(&["--host", "web1", "/nonexistent/bundle"]), ("INVALID_REQUEST", 2));
        assert_eq!(import(&["--host", "Web1", &good]), ("INVALID_REQUEST", 2));
        assert_eq!(import(&[&good]), ("INVALID_REQUEST", 2));
        assert_eq!(import(&["--host", "web1", &good, &good]), ("USAGE", 2));
        assert_eq!(import(&["--host", "web1", "--expect-resolved", "abc", &good]), ("INVALID_REQUEST", 2));
        assert_eq!(import(&["--host", "web1", "--profile", "nope", &good]), ("INVALID_REQUEST", 2));
        assert!(Store::open(&db).unwrap().list_fleet_hosts(true).unwrap().is_empty());

        cli(&db, &["fleet", "add", "web1"]).unwrap();
        cli(&db, &["fleet", "remove", "web1"]).unwrap();
        assert_eq!(import(&["--host", "web1", &good]), ("UNKNOWN_HOST", 2));
        assert!(Store::open(&db).unwrap().history().unwrap().is_empty());

        // A name this machine's own scans use.
        let dir2 = temp_dir("fleet-import-own");
        let db = dir2.join("pqc.db");
        seed_scan(&mut Store::open(&db).unwrap(), "web1");
        assert_eq!(fails(&db, &["fleet", "import", "--host", "web1", &good]), ("TARGET_ID_COLLISION", 2));
        assert!(Store::open(&db).unwrap().list_fleet_hosts(true).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn another_machines_bundle_is_never_this_machines() {
        let dir = temp_dir("fleet-import-local");
        let db = dir.join("pqc.db");
        // It is from `web1`.
        let b = bundle(&dir, now(), Some(WEAK));
        cli(&db, &["fleet", "add", "laptop", "--local"]).unwrap();
        assert_eq!(fails(&db, &["fleet", "import", "--host", "laptop", &b]), ("HOST_MISMATCH", 2));
        assert!(Store::open(&db).unwrap().history().unwrap().is_empty());
        cli(&db, &["fleet", "add", "web1", "--local"]).unwrap();
        cli(&db, &["fleet", "import", "--host", "web1", &b]).unwrap();
        // Other hosts may be named whatever the operator likes.
        cli(&db, &["fleet", "import", "--host", "edge", &b]).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn packets_for_fleet_hosts_come_only_from_fleet_packet() {
        let dir = temp_dir("fleet-legacy-packet");
        let db = dir.join("pqc.db");
        let ok = cli(&db, &["fleet", "import", "--host", "web1", &bundle(&dir, now(), Some(WEAK))]).unwrap();
        let key = ok.data["gate"]["open"][0].as_str().unwrap();
        let id = ok.meta.snapshot_id.unwrap().to_string();
        let args = ["packet", "--snapshot", &id, "--profile", "IMMEDIATE_HYBRID", "--target", "web1", "--finding", key];
        let e = cli(&db, &args).err().unwrap();
        assert_eq!((e.code, e.exit), ("INVALID_REQUEST", 2));
        assert!(e.detail.contains(&format!("pqc fleet packet --host web1 --finding {key}")), "{}", e.detail);
        assert_eq!(cli(&db, &["fleet", "packet", "--host", "web1", "--finding", key]).unwrap().exit, 0);

        // Snapshots of no fleet host are as before.
        let id = seed_scan(&mut Store::open(&db).unwrap(), "mine").to_string();
        let args = ["packet", "--snapshot", &id, "--profile", "IMMEDIATE_HYBRID", "--target", "mine", "--finding", key];
        assert_eq!(fails(&db, &args), ("FINDING_NOT_FOUND", 2));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A standalone scan of `target`, with nothing found.
    fn seed_scan(store: &mut Store, target: &str) -> i64 {
        let inv = json!({"v": 1, "targets": [{"id": target, "owner": "ops", "modes": ["local"], "local": {"roots": ["/x"]}}]});
        let inv = Inventory::parse(&canonical(&inv)).unwrap();
        let policy = Policy::embedded();
        let plan = scope::plan(&inv, None, false, &policy.hash).unwrap();
        let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), inv.targets.clone(), Evidence::default());
        let a = evaluate(&snap, policy, Profile::ImmediateHybrid);
        store.commit_scan(&format!("seed-{target}"), &"h".to_string(), 1_796_250_000, &inv, &plan, &snap, &a).unwrap()
    }

    #[test]
    fn fleet_import_can_verify_a_fix() {
        let dir = temp_dir("fleet-verify");
        let db = dir.join("pqc.db");
        let at = now() - 1000;
        let first = cli(&db, &["fleet", "import", "--host", "web1", &bundle(&dir, at, Some(WEAK))]).unwrap();
        let key = first.data["gate"]["open"][0].as_str().unwrap().to_string();
        let verify = |t: i64, kex: Option<&str>| {
            let ok = cli(&db, &["fleet", "import", "--host", "web1", "--expect-resolved", &key, &bundle(&dir, t, kex)]).unwrap();
            assert_eq!(ok.data["expect_resolved"]["finding"], json!(key));
            (ok.data["expect_resolved"]["outcome"].as_str().unwrap().to_string(), ok.exit)
        };
        let is = |o: &str, exit| (o.to_string(), exit);
        assert_eq!(verify(at - 1, Some(GOOD)), is("STALE_VERIFICATION_EVIDENCE", 4));
        assert_eq!(verify(at + 1, Some(WEAK)), is("STILL_PRESENT", 3));
        assert_eq!(verify(at + 2, None), is("UNOBSERVED", 4));
        assert_eq!(verify(at + 3, Some(GOOD)), is("RESOLVED", 0));
        assert_eq!(verify(at + 3, Some(GOOD)), is("STALE_VERIFICATION_EVIDENCE", 4));
        // Every one of them was saved, whatever it showed.
        assert_eq!(Store::open(&db).unwrap().history().unwrap().len(), 5);

        let d = cli(&db, &["diff", "--host", "web1"]).unwrap();
        assert_eq!((d.exit, &d.data["host"], &d.data["profile"]), (0, &json!("web1"), &json!("IMMEDIATE_HYBRID")));
        let changes = d.data["changes"].as_array().unwrap();
        assert!(changes.iter().all(|c| c["vantage"] == "local"));
        assert!(changes.iter().any(|c| c["change"] == "introduced"), "{changes:?}");
        let d = cli(&db, &["diff", "--host", "web1", "--vantage", "local", "--from", "1", "--to", "5", "--profile", "IMMEDIATE_HYBRID"]).unwrap();
        assert!(d.data["changes"].as_array().unwrap().iter().any(|c| c["key"] == json!(key) && c["change"] == "resolved"), "{}", d.data);

        // Newer than the problem, but too old to describe the host now.
        let dir2 = temp_dir("fleet-verify-old");
        let db = dir2.join("pqc.db");
        let day = 86400;
        cli(&db, &["fleet", "import", "--host", "web1", &bundle(&dir2, now() - 9 * day, Some(WEAK))]).unwrap();
        let ok = cli(&db, &["fleet", "import", "--host", "web1", "--expect-resolved", &key, &bundle(&dir2, now() - 8 * day, Some(GOOD))]).unwrap();
        assert_eq!((&ok.data["expect_resolved"]["outcome"], ok.exit), (&json!("STALE_VERIFICATION_EVIDENCE"), 4));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn fleet_reports_are_summarized_as_text() {
        let dir = temp_dir("fleet-text");
        let db = dir.join("pqc.db");
        let at = now();
        cli(&db, &["fleet", "import", "--host", "web1", &bundle(&dir, at, Some(WEAK))]).unwrap();
        cli(&db, &["fleet", "import", "--host", "web2", &bundle(&dir, at - 9 * 86400, Some(GOOD))]).unwrap();
        cli(&db, &["fleet", "add", "nas"]).unwrap();
        let store = Store::open(&db).unwrap();
        let opts = FleetReportOptions {
            profile: Profile::ImmediateHybrid, max_age: DEFAULT_MAX_AGE, now: at, strict: false, redact_graph: false, host_filter: None,
        };
        let mut r = build_fleet_report(&store, Policy::embedded(), &opts).unwrap();
        // Whatever reaches a report is not trusted to have been escaped.
        r.hosts[0].gaps = (0..7).map(|n| format!("gap {n}\u{1b}[2J")).collect();
        r.hosts[0].last_error = Some("gone\u{1b}[2J".into());
        r.issues[0].title.push_str("\u{1b}[2J");
        let text = render_fleet(&r);
        let id = &r.issues[0].display_id;
        for want in [
            "post-quantum check of 3 hosts", "linux/x86_64", "just now", "9 days ago — stale", "never", "last attempt failed: gone", "gap 4",
            "…and 2 more", "AUTOMATIC FIXES (1)", id, "SSH server allows weak key exchange", "On: web1", "INCOMPLETE",
            "1 automatic fix, 0 requiring operator action. 3 hosts, 1 failing, 1 stale, 1 incomplete.", "pqc fleet prompt",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        assert!(!text.contains("gap 5") && !text.contains("\u{1b}[2J"), "{text}");
        let row = |h: &str| text.lines().find(|l| l.starts_with(h)).unwrap().to_string();
        assert!(row("web1").contains("FAIL") && row("web2").contains("STALE") && row("nas").contains("PARTIAL"));

        r.redacted = true;
        assert!(render_fleet(&r).contains("left out") && !render_fleet(&r).contains("pqc fleet prompt"));
        r.issues.clear();
        r.hosts.clear();
        assert!(render_fleet(&r).contains("pqc fleet add"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_arguments_are_checked() {
        let dir = temp_dir("diff-args");
        let db = dir.join("pqc.db");
        for h in ["web1", "web2"] {
            cli(&db, &["fleet", "import", "--host", h, &bundle(&dir, now(), Some(GOOD))]).unwrap();
        }
        let diff = |args: &[&str]| fails(&db, &[&["diff"], args].concat());
        assert_eq!(diff(&["--host", "web1", "--from", "1", "--to", "2"]), ("HOST_MISMATCH", 2));
        assert_eq!(diff(&["--host", "web1", "--from", "1", "--to", "1", "--vantage", "probe"]), ("VANTAGE_MISMATCH", 2));
        assert_eq!(diff(&["--host", "web1", "--from", "1"]), ("INVALID_REQUEST", 2));
        assert_eq!(diff(&["--host", "web1", "--vantage", "both"]), ("INVALID_REQUEST", 2));
        assert_eq!(diff(&["--host", "nope"]), ("UNKNOWN_HOST", 2));
        assert_eq!(diff(&["--from", "1", "--to", "2", "--profile", "IMMEDIATE_HYBRID", "--vantage", "local"]), ("INVALID_REQUEST", 2));
        // Without a host, as before.
        assert_eq!(diff(&["--from", "1", "--to", "2"]), ("INVALID_REQUEST", 2));
        assert!(cli(&db, &["diff", "--from", "1", "--to", "2", "--profile", "IMMEDIATE_HYBRID"]).unwrap().data["from"].is_string());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commands_about_this_machine_ignore_the_fleet() {
        let dir = temp_dir("unscoped");
        let db = dir.join("pqc.db");
        cli(&db, &["fleet", "import", "--host", "web1", &bundle(&dir, now(), Some(WEAK))]).unwrap();
        assert_eq!(fails(&db, &["report"]), ("SNAPSHOT_NOT_FOUND", 2));
        assert_eq!(fails(&db, &["prompt"]), ("SNAPSHOT_NOT_FOUND", 2));
        assert_eq!(cli(&db, &["show", "history"]).unwrap().data, json!({"entries": []}));
        assert_eq!(cli(&db, &["show", "inventory"]).unwrap().data, json!({"targets": []}));

        let mine = seed_snapshot(&mut Store::open(&db).unwrap(), "r1", 1_796_250_000, "ssh-key:ssh-ed25519");
        assert_eq!(cli(&db, &["report"]).unwrap().meta.snapshot_id, Some(mine));
        assert_eq!(cli(&db, &["prompt"]).unwrap().meta.snapshot_id, Some(mine));
        let history = cli(&db, &["show", "history"]).unwrap().data;
        assert_eq!(history["entries"].as_array().unwrap().len(), 1);
        assert_eq!(history["entries"][0]["snapshot_id"], mine);
        let inv = cli(&db, &["show", "inventory"]).unwrap().data;
        assert_eq!((inv["targets"].as_array().unwrap().len(), &inv["targets"][0]["id"]), (1, &json!("this-machine")));
        // A remote snapshot can still be asked for.
        assert_eq!(cli(&db, &["report", "--snapshot", "1"]).unwrap().meta.snapshot_id, Some(1));
        let _ = fs::remove_dir_all(&dir);
    }
}
