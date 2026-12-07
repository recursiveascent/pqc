//! `pqc`: post-quantum readiness check. `pqc` alone audits this machine;
//! `pqc HOST...` adds hosts. On a terminal it prints a plain-language
//! report; otherwise (or with `--json`) one versioned JSON response on
//! stdout. Progress and diagnostics go to stderr.

use pqc_core::bundle::collect_local_bundle;
use pqc_core::evidence::Snapshot;
use pqc_core::packet::{PacketError, packet};
use pqc_core::policy::{Assessment, Gate, GateStatus, Policy, blocks, diff, disposition, evaluate};
use pqc_core::report::{HtmlOptions, Report, Section, SinceLast, batch_auto_prompt, batch_prompt, issues_prompt, plural, render_html, report, severity_word, step_lines};
use pqc_core::scope::{Inventory, ScopeError};
use pqc_core::store::{DecisionInput, Store, StoreError};
use pqc_core::{Profile, canonical, collect, discover, hash, scope};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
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
  decision --input FILE
  packet   --snapshot N --profile PROFILE --target ID --finding HASH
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
            StoreError::Conflict(c) => invalid(c, c),
            StoreError::NotFound(c) => invalid(c, c),
            StoreError::Invalid(d) => invalid("CONSTRAINT_VIOLATION", d),
            StoreError::Integrity(d) => Fail { code: "STORAGE_ERROR", exit: 5, retryable: false, field: None, detail: d },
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
}

const BOOL_FLAGS: &[&str] = &["--active", "--auto", "--public", "--json", "--strict"];

impl Args {
    fn parse(raw: &[String], allowed: &[&str]) -> Result<Args, Fail> {
        let mut a = Args { pos: vec![], flags: BTreeMap::new() };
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
                if a.flags.insert(name.to_string(), v).is_some() {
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
    const COMMANDS: &[&str] = &["check", "collect", "report", "prompt", "scan", "evaluate", "show", "diff", "decision", "packet"];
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
    let profile = match a.get("--profile") {
        Some(p) => parse_profile(p, "--profile")?,
        None => Profile::ImmediateHybrid,
    };
    let active = a.has("--active");
    let target = a.get("--target");
    let mut store = Store::open(db)?;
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

/// Open a lock file, creating it if need be. Run as root against a directory
/// others can write to, following a planted symlink would let them choose
/// which file is created, so a symlink is an error.
fn open_lock(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    opts.open(path)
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

fn write_html_file(path: &str, db: &Path, html: &str) -> Result<(), Fail> {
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
    fs::write(path, html).map_err(|e| Fail {
        code: "STORAGE_ERROR",
        exit: 5,
        retryable: false,
        field: None,
        detail: format!("could not write {path}: {e}"),
    })
}

fn target_labels(snapshot: &Snapshot) -> Vec<String> {
    let mut labels = vec![];
    for t in &snapshot.targets {
        let lbl = if discover::is_legacy_local(&t.id) {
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
    let profile = match a.get("--profile") {
        Some(p) => parse_profile(p, "--profile")?,
        None => Profile::ImmediateHybrid,
    };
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
    let mut disc = discover::this_machine_as(host).1;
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
    let labels: Vec<String> = hosts.iter().map(|(_, l)| l.clone()).collect();
    let mut checked = vec!["this machine".to_string()];
    checked.extend(labels.iter().cloned());
    let checked_label = checked.join(", ");

    let ev = collect::run(&inv, &plan, policy, &mut |s| eprintln!("pqc: {s}…"));
    let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), inv.targets.clone(), ev);
    let assessment = evaluate(&snap, policy, profile);
    let captured_at = now();
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let request_id = format!("check-{t}-{}", std::process::id());
    let request_hash = hash("pqc/request/v1", &("check", &inv, profile));
    let mut store = Store::open(db)?;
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
    let text = human.then(|| render(&rep, &gate, since.as_ref(), &disc.notes, profile, &labels, id, captured_at));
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
        Some(h) if !pqc_core::valid_host_id(h) => {
            Err(bad_field("--host", "use 1-32 lowercase letters, digits and single hyphens, not starting with this-machine"))
        }
        h => Ok(h),
    }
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
    let profile = match a.get("--profile") {
        Some(p) => parse_profile(p, "--profile")?,
        None => Profile::ImmediateHybrid,
    };
    let strict = a.has("--strict");
    let at = as_of(&a)?;
    let store = Store::open(db)?;
    let id = match a.get("--snapshot") {
        Some(_) => a.int("--snapshot")?,
        None => store
            .history()?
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
    let profile = match a.get("--profile") {
        Some(p) => parse_profile(p, "--profile")?,
        None => Profile::ImmediateHybrid,
    };
    let store = Store::open(db)?;
    let id = match a.get("--snapshot") {
        Some(_) => a.int("--snapshot")?,
        None => store
            .history()?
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

#[allow(clippy::too_many_arguments)]
fn render(r: &Report, gate: &Gate, since: Option<&Value>, notes: &[String], profile: Profile, hosts: &[String], id: i64, now: i64) -> String {
    use std::fmt::Write;
    let color = std::env::var_os("NO_COLOR").is_none();
    let bold = |s: &str| if color { format!("\x1b[1m{s}\x1b[0m") } else { s.to_string() };
    let red = |s: &str| if color { format!("\x1b[1;31m{s}\x1b[0m") } else { s.to_string() };
    let mut o = String::new();
    let mut checked = vec!["this machine".to_string()];
    checked.extend(hosts.iter().cloned());
    let _ = writeln!(o, "\n{}  (profile {})", bold(&format!("pqc: post-quantum check of {}", checked.join(", "))), profile.as_str());

    let sections = [
        (Section::Automatic, "AUTOMATIC FIXES", "local upgrades and config changes — no key distribution or migration", "Fix"),
        (Section::OperatorAction, "REQUIRES OPERATOR ACTION", "key rotation, distribution, or data migration", "Fix"),
        (Section::CheckManually, "CHECK", "", "What to do"),
        (Section::WaitingOnOthers, "WAITING ON OTHERS", "", "What you can do"),
    ];
    let mut n = 0;
    for (sec, heading, subtitle, fix_label) in sections {
        let items: Vec<_> = r.issues.iter().filter(|i| i.section() == sec).collect();
        if items.is_empty() {
            continue;
        }
        if subtitle.is_empty() {
            let _ = writeln!(o, "\n{}", bold(&format!("{heading} ({})", items.len())));
        } else {
            let _ = writeln!(o, "\n{} ({subtitle})", bold(&format!("{heading} ({})", items.len())));
        }
        for i in items {
            n += 1;
            let mut sev = severity_word(i.severity).to_uppercase();
            if i.conditional {
                sev.push_str(" IF IN USE");
            }
            let sev = if i.severity == Some(pqc_core::Tier::P0) { red(&sev) } else { sev };
            let _ = writeln!(o, "\n {n:>2}. {sev}  {}", i.title);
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
    let mut store = Store::open(db)?;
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
    let store = Store::open(db)?;
    let pos: Vec<&str> = a.pos.iter().map(String::as_str).collect();
    let num = |s: &str| s.parse::<i64>().map_err(|_| invalid("USAGE", "snapshot id must be an integer"));
    let (data, meta) = match pos.as_slice() {
        ["inventory"] => (json!({"targets": store.targets()?}), Meta::default()),
        ["history"] => (json!({"entries": store.history()?}), Meta::default()),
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
    let a = Args::parse(raw, &["--from", "--to", "--profile"])?;
    let profile = a.profile("--profile")?;
    let store = Store::open(db)?;
    // Both sides are re-evaluated under the current bundle so posture
    // comparisons never mix policy semantics.
    let (from, _) = assess(&store, a.int("--from")?, profile)?;
    let (to, _) = assess(&store, a.int("--to")?, profile)?;
    let data = json!({"from": from.evidence_hash, "to": to.evidence_hash, "profile": profile,
                      "policy_hash": to.policy_hash, "changes": diff(&from, &to)});
    Ok(Ok_ { data, exit: 0, meta: Meta::default(), text: None })
}

fn decision(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--input"])?;
    let bytes = fs::read(a.req("--input")?).map_err(|e| bad_field("--input", e.to_string()))?;
    let input: DecisionInput = serde_json::from_slice(&bytes).map_err(|e| bad_field("--input", e.to_string()))?;
    let mut store = Store::open(db)?;
    let d = store.record_decision(&input, &Policy::embedded().hash)?;
    Ok(Ok_ { data: serde_json::to_value(&d).expect("serializable"), exit: 0, meta: Meta::default(), text: None })
}

fn packet_cmd(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--snapshot", "--profile", "--target", "--finding"])?;
    let (id, profile) = (a.int("--snapshot")?, a.profile("--profile")?);
    let (target_id, key) = (a.req("--target")?, a.req("--finding")?);
    let store = Store::open(db)?;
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
    let p = packet(finding, &s.snapshot, target, &s.inventory.hash(), profile, Policy::embedded()).map_err(|e| match e {
        PacketError::FindingCompliant => invalid("FINDING_COMPLIANT", "finding passes the profile"),
        PacketError::EvidenceMismatch => invalid("EVIDENCE_MISMATCH", "evidence does not belong to target"),
        PacketError::InvalidIdentifier => invalid("INVALID_IDENTIFIER", "non-catalog identifier in evidence"),
    })?;
    Ok(Ok_ {
        data: serde_json::to_value(&p).expect("serializable"),
        exit: 0,
        meta: Meta { snapshot_id: Some(id), captured_at: Some(s.captured_at), ..Meta::default() },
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
            assert!(e.detail.contains("symbolic links"), "{}", e.detail);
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
        let out_fail = render(&r_fail, &g_fail, None, &[], Profile::ImmediateHybrid, &[], id_fail, 1_796_250_000);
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
        let out_pass = render(&r_pass, &g_pass, None, &[], Profile::ImmediateHybrid, &[], id_pass, 1_796_253_600);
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
        let rendered = render(&r, &g, None, &[], Profile::ImmediateHybrid, &[], id, 1_796_250_000);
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
}
