//! `pqc`: agent-first CLI. One versioned JSON response on stdout; human
//! diagnostics on stderr only.

use pqc_core::evidence::Snapshot;
use pqc_core::packet::{PacketError, packet};
use pqc_core::policy::{Assessment, GateStatus, Policy, diff, disposition, evaluate};
use pqc_core::scope::{Inventory, ScopeError};
use pqc_core::store::{DecisionInput, Store, StoreError};
use pqc_core::{Profile, canonical, collect, hash, scope};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: pqc [--db PATH] [--format json] COMMAND
  scan     --inventory FILE|@HASH [--target ID] [--active] [--profile PROFILE] [--request-id ID]
  evaluate --snapshot N --profile PROFILE
  show     (inventory | history | snapshot N | assessment N PROFILE) [--as-of UNIX_SECONDS]
  diff     --from N --to N --profile PROFILE
  decision --input FILE
  packet   --snapshot N --profile PROFILE --target ID --finding HASH
profiles: IMMEDIATE_HYBRID (default), CNSA_2_0_STRICT, STOPGAP_NO_256_ECC";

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
}

struct Args {
    pos: Vec<String>,
    flags: BTreeMap<String, String>,
}

const BOOL_FLAGS: &[&str] = &["--active", "--public"];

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
    while i < raw.len() && raw[i].starts_with("--") {
        match (raw[i].as_str(), raw.get(i + 1)) {
            ("--db", Some(p)) => db = Some(PathBuf::from(p)),
            ("--format", Some(f)) if f == "json" => {}
            ("--format", Some(_)) => return ("".into(), Err(bad_field("--format", "only json is supported"))),
            _ => return ("".into(), Err(invalid("USAGE", format!("unexpected {}", raw[i])))),
        }
        i += 2;
    }
    let Some(op) = raw.get(i).cloned() else {
        return ("".into(), Err(invalid("USAGE", "missing command")));
    };
    let rest = &raw[i + 1..];
    let result = (|| {
        let db = match db {
            Some(p) => p,
            None => state_dir()?.join("pqc.db"),
        };
        if let Some(parent) = db.parent().filter(|p| !p.as_os_str().is_empty()) {
            private_dir(parent)?;
        }
        match op.as_str() {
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
fn scan_result(store: &Store, id: i64, profile: Profile, as_of: i64) -> Result<Ok_, Fail> {
    let policy = Policy::embedded();
    let s = store.snapshot(id)?;
    let a = store
        .assessment(id, profile, &policy.hash)?
        .ok_or_else(|| invalid("NOT_EVALUATED", "snapshot has no assessment for this profile and policy"))?;
    let gate = disposition(&a, &store.decisions(profile, &policy.hash)?, as_of);
    Ok(Ok_ {
        exit: gate_exit(gate.status),
        data: json!({"snapshot": s.snapshot, "assessment": a, "gate": gate}),
        meta: Meta { snapshot_id: Some(id), captured_at: Some(s.captured_at), as_of: Some(as_of), request_id: Some(s.request_id) },
    })
}

fn scan(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--inventory", "--target", "--active", "--public", "--profile", "--request-id"])?;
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
            Some((id, h)) if h == request_hash => scan_result(store, id, profile, now()).map(Some),
            Some(_) => Err(invalid("REQUEST_ID_CONFLICT", "request id reused with different inputs")),
            None => Ok(None),
        }
    };
    if let Some(done) = replay(&store)? {
        return Ok(done);
    }

    // Live acquisition is serialized per state directory across processes.
    let _lock = if active {
        let dir = db.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let f = File::create(dir.join("acquire.lock"))
            .map_err(|e| Fail { code: "STORAGE_ERROR", exit: 5, retryable: false, field: None, detail: e.to_string() })?;
        match f.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(Fail { code: "BUSY", exit: 6, retryable: true, field: None, detail: "another live acquisition holds the lock".into() });
            }
            Err(TryLockError::Error(e)) => {
                return Err(Fail { code: "STORAGE_ERROR", exit: 5, retryable: false, field: None, detail: e.to_string() });
            }
        }
        std::thread::sleep(Duration::from_secs(1));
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
    scan_result(&store, id, profile, captured_at)
}

fn evaluate_cmd(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--snapshot", "--profile"])?;
    let (id, profile) = (a.int("--snapshot")?, a.profile("--profile")?);
    let mut store = Store::open(db)?;
    let s = store.snapshot(id)?;
    store.save_assessment(id, &evaluate(&s.snapshot, Policy::embedded(), profile))?;
    scan_result(&store, id, profile, now()).map(|mut r| {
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
    let a = Args::parse(raw, &["--as-of"])?;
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
            let r = scan_result(&store, num(n)?, parse_profile(p, "profile")?, as_of(&a)?)?;
            (json!({"assessment": r.data["assessment"], "gate": r.data["gate"]}), r.meta)
        }
        _ => return Err(invalid("USAGE", "show (inventory | history | snapshot N | assessment N PROFILE)")),
    };
    Ok(Ok_ { data, exit: 0, meta })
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
    Ok(Ok_ { data, exit: 0, meta: Meta::default() })
}

fn decision(db: &Path, raw: &[String]) -> Result<Ok_, Fail> {
    let a = Args::parse(raw, &["--input"])?;
    let bytes = fs::read(a.req("--input")?).map_err(|e| bad_field("--input", e.to_string()))?;
    let input: DecisionInput = serde_json::from_slice(&bytes).map_err(|e| bad_field("--input", e.to_string()))?;
    let mut store = Store::open(db)?;
    let d = store.record_decision(&input, &Policy::embedded().hash)?;
    Ok(Ok_ { data: serde_json::to_value(&d).expect("serializable"), exit: 0, meta: Meta::default() })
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
    })
}
