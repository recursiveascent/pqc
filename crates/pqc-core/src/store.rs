//! SQLite state store. Collection happens outside any transaction; each
//! publication is one `BEGIN IMMEDIATE` transaction, so a killed process
//! publishes nothing.

use crate::evidence::{Coverage, Observation, Snapshot};
use crate::policy::{Assessment, BUNDLE, Decision, Finding, Policy};
use crate::scope::{Inventory, Plan, Target};
use crate::{H, Profile, canonical, hash};
use rusqlite::{Connection, ErrorCode, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

const MIGRATIONS: &[&str] = &[include_str!("../migrations/0001_init.sql")];

#[derive(Debug)]
pub enum StoreError {
    /// Lock not acquired within the busy timeout; retryable.
    Busy,
    /// A request or decision conflicts with committed state.
    Conflict(&'static str),
    NotFound(&'static str),
    Invalid(String),
    Integrity(String),
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => StoreError::Busy,
            Some(ErrorCode::ConstraintViolation) => StoreError::Invalid(e.to_string()),
            _ => StoreError::Integrity(e.to_string()),
        }
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError::Integrity(e.to_string())
    }
}

type R<T> = Result<T, StoreError>;

pub struct Store {
    conn: Connection,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct HistoryEntry {
    pub snapshot_id: i64,
    pub captured_at: i64,
    pub evidence_hash: H,
    pub state: String,
}

pub struct StoredSnapshot {
    pub id: i64,
    pub request_id: String,
    pub captured_at: i64,
    pub inventory: Inventory,
    pub plan: Plan,
    pub snapshot: Snapshot,
}

/// Decision request: the §4 fields plus optimistic concurrency.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct DecisionInput {
    pub id: String,
    pub snapshot_id: i64,
    pub profile: Profile,
    pub target: String,
    pub finding_key: H,
    pub expected_revision: i64,
    pub action: crate::policy::Action,
    pub actor: String,
    pub effective_at: i64,
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub isolation_note: String,
    pub rationale: String,
}

fn j(v: &impl Serialize) -> String {
    String::from_utf8(canonical(v)).expect("canonical JSON is UTF-8")
}

impl Store {
    pub fn open(path: &Path) -> R<Store> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let mode: String = conn.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::Integrity(format!("journal_mode is {mode}, not wal")));
        }
        conn.pragma_update(None, "synchronous", "FULL")?;
        let mut s = Store { conn };
        s.migrate()?;
        Ok(s)
    }

    fn migrate(&mut self) -> R<()> {
        let version = |c: &Connection| c.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0));
        if version(&self.conn)? as usize == MIGRATIONS.len() {
            return Ok(());
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = version(&tx)? as usize;
        if current > MIGRATIONS.len() {
            return Err(StoreError::Integrity(format!("schema version {current} is newer than this build")));
        }
        for (i, m) in MIGRATIONS.iter().enumerate().skip(current) {
            tx.execute_batch(m)?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
        }
        let bad: Option<String> = tx.query_row("PRAGMA foreign_key_check", [], |r| r.get(0)).optional()?;
        if let Some(t) = bad {
            return Err(StoreError::Integrity(format!("foreign key check failed in {t}")));
        }
        tx.commit()?;
        Ok(())
    }

    /// Committed snapshot id and request hash for a request id.
    pub fn request(&self, request_id: &str) -> R<Option<(i64, H)>> {
        Ok(self
            .conn
            .query_row("SELECT id, request_hash FROM snapshot WHERE request_id = ?1", [request_id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?)
    }

    /// Publish inventory, snapshot, observations and the initial assessment
    /// atomically. A concurrent commit of the same request id wins; its id
    /// is returned when the request hash matches.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_scan(
        &mut self,
        request_id: &str,
        request_hash: &H,
        captured_at: i64,
        inventory: &Inventory,
        plan: &Plan,
        snap: &Snapshot,
        assessment: &Assessment,
    ) -> R<i64> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((id, h)) = tx
            .query_row("SELECT id, request_hash FROM snapshot WHERE request_id = ?1", [request_id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .optional()?
        {
            return if &h == request_hash { Ok(id) } else { Err(StoreError::Conflict("REQUEST_ID_CONFLICT")) };
        }
        for t in inventory.targets.iter().filter(|t| plan.targets.contains(&t.id)) {
            tx.execute(
                "INSERT INTO target(id, spec, spec_hash) VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET spec = excluded.spec, spec_hash = excluded.spec_hash",
                params![t.id, j(t), hash("pqc/target/v1", t)],
            )?;
        }
        let state = if snap.partial() { "partial" } else { "complete" };
        tx.execute(
            "INSERT INTO snapshot(request_id, request_hash, captured_at, inventory, plan, evidence_hash, state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![request_id, request_hash, captured_at, j(inventory), j(plan), snap.evidence_hash, state],
        )?;
        let id = tx.last_insert_rowid();
        {
            let mut ins = tx.prepare(
                "INSERT INTO observation(snapshot_id, target_id, id, context_id, role, kind, outcome, facts)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for o in &snap.observations {
                let facts = serde_json::to_value(&o.facts)?;
                let kind = facts["kind"].as_str().unwrap_or("").to_string();
                let outcome = facts.get("binding").or(facts.get("outcome")).and_then(|v| v.as_str()).unwrap_or("").to_string();
                let role = serde_json::to_value(o.role)?.as_str().unwrap_or("").to_string();
                ins.execute(params![id, o.target, o.id, o.context, role, kind, outcome, j(o)])?;
            }
            for c in &snap.coverage {
                let check = serde_json::to_value(c.check)?.as_str().unwrap_or("").to_string();
                let outcome = if c.complete { "COMPLETE" } else { "INCOMPLETE" };
                ins.execute(params![id, c.target, c.id, c.context, check, "COVERAGE", outcome, j(c)])?;
            }
        }
        insert_assessment(&tx, id, assessment)?;
        tx.commit()?;
        Ok(id)
    }

    pub fn snapshot(&self, id: i64) -> R<StoredSnapshot> {
        let (request_id, captured_at, inv, plan, evidence_hash): (String, i64, String, String, String) = self
            .conn
            .query_row(
                "SELECT request_id, captured_at, inventory, plan, evidence_hash FROM snapshot WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?
            .ok_or(StoreError::NotFound("SNAPSHOT_NOT_FOUND"))?;
        let inventory: Inventory = serde_json::from_str(&inv)?;
        let plan: Plan = serde_json::from_str(&plan)?;
        let mut stmt = self.conn.prepare("SELECT kind, facts FROM observation WHERE snapshot_id = ?1 ORDER BY id")?;
        let rows = stmt.query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let (mut observations, mut coverage) = (vec![], vec![]);
        for row in rows {
            let (kind, facts) = row?;
            if kind == "COVERAGE" {
                coverage.push(serde_json::from_str::<Coverage>(&facts)?);
            } else {
                observations.push(serde_json::from_str::<Observation>(&facts)?);
            }
        }
        let targets: Vec<Target> =
            inventory.targets.iter().filter(|t| plan.targets.contains(&t.id)).cloned().collect();
        // Stored rows are attacker-reachable, so re-derive the evidence hash
        // rather than trusting the recorded one.
        observations.sort_by(|a, b| a.id.cmp(&b.id));
        coverage.sort_by(|a, b| a.id.cmp(&b.id));
        if hash("pqc/evidence/v1", &(&observations, &coverage)) != evidence_hash {
            return Err(StoreError::Integrity(format!("stored evidence for snapshot {id} differs from evidence_hash")));
        }
        let snapshot = Snapshot {
            scope_hash: inventory.hash(),
            plan_hash: hash("pqc/plan/v1", &plan),
            evidence_hash,
            targets,
            observations,
            coverage,
        };
        Ok(StoredSnapshot { id, request_id, captured_at, inventory, plan, snapshot })
    }

    /// Store an assessment; re-storing identical content is a no-op and
    /// differing content for the same key is an integrity error.
    pub fn save_assessment(&mut self, snapshot_id: i64, a: &Assessment) -> R<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_assessment(&tx, snapshot_id, a)?;
        tx.commit()?;
        Ok(())
    }

    pub fn assessment(&self, snapshot_id: i64, profile: Profile, policy_hash: &H) -> R<Option<Assessment>> {
        let found: Option<String> = self
            .conn
            .query_row(
                "SELECT result_hash FROM assessment WHERE snapshot_id = ?1 AND policy_hash = ?2 AND profile = ?3",
                params![snapshot_id, policy_hash, profile.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(result_hash) = found else { return Ok(None) };
        let stored = self.snapshot(snapshot_id)?;
        let mut stmt = self.conn.prepare(
            "SELECT detail FROM finding WHERE snapshot_id = ?1 AND policy_hash = ?2 AND profile = ?3",
        )?;
        let mut findings = vec![];
        for d in stmt.query_map(params![snapshot_id, policy_hash, profile.as_str()], |r| r.get::<_, String>(0))? {
            findings.push(serde_json::from_str::<Finding>(&d?)?);
        }
        // Re-derive ordering and coverage from the pure evaluator so stored
        // and fresh assessments are byte-identical.
        let fresh = crate::policy::evaluate(&stored.snapshot, Policy::embedded(), profile);
        if fresh.findings.len() != findings.len() || fresh.findings.iter().any(|f| !findings.contains(f)) {
            return Err(StoreError::Integrity("stored findings differ from evaluation".into()));
        }
        // The result hash covers coverage too, so dropped or edited coverage
        // rows cannot pass here even if the evidence hash was rewritten.
        if hash("pqc/assessment/v1", &fresh) != result_hash {
            return Err(StoreError::Integrity(format!("stored assessment {snapshot_id} differs from result_hash")));
        }
        Ok(Some(fresh))
    }

    /// Most recent earlier snapshot covering the same set of targets.
    pub fn previous(&self, before: i64, targets: &[String]) -> R<Option<(i64, i64)>> {
        let mut want = targets.to_vec();
        want.sort();
        let mut stmt = self.conn.prepare("SELECT id, captured_at, plan FROM snapshot WHERE id < ?1 ORDER BY id DESC")?;
        let rows = stmt.query_map([before], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)))?;
        for row in rows {
            let (id, at, plan) = row?;
            let mut got = serde_json::from_str::<Plan>(&plan)?.targets;
            got.sort();
            if got == want {
                return Ok(Some((id, at)));
            }
        }
        Ok(None)
    }

    pub fn history(&self) -> R<Vec<HistoryEntry>> {
        let mut stmt =
            self.conn.prepare("SELECT id, captured_at, evidence_hash, state FROM snapshot ORDER BY captured_at, id")?;
        let rows = stmt.query_map([], |r| {
            Ok(HistoryEntry { snapshot_id: r.get(0)?, captured_at: r.get(1)?, evidence_hash: r.get(2)?, state: r.get(3)? })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn targets(&self) -> R<Vec<Target>> {
        let mut stmt = self.conn.prepare("SELECT spec FROM target ORDER BY id")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = vec![];
        for s in rows {
            out.push(serde_json::from_str(&s?)?);
        }
        Ok(out)
    }

    /// Inventory captured by an earlier snapshot, by canonical digest.
    pub fn inventory_by_hash(&self, h: &str) -> R<Option<Inventory>> {
        // ponytail: linear scan over snapshots; add an indexed digest column
        // in a migration if histories reach thousands of snapshots.
        let mut stmt = self.conn.prepare("SELECT DISTINCT inventory FROM snapshot")?;
        for s in stmt.query_map([], |r| r.get::<_, String>(0))? {
            let inv: Inventory = serde_json::from_str(&s?)?;
            if inv.hash() == h {
                return Ok(Some(inv));
            }
        }
        Ok(None)
    }

    pub fn decisions(&self, profile: Profile, policy_hash: &H) -> R<Vec<Decision>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, snapshot_id, policy_hash, profile, target_id, finding_key, revision, action, actor,
                    effective_at, expires_at, isolation_note, rationale
             FROM decision WHERE profile = ?1 AND policy_hash = ?2 ORDER BY id",
        )?;
        let rows = stmt.query_map(params![profile.as_str(), policy_hash], row_decision)?;
        let mut out = vec![];
        for d in rows {
            out.push(d??);
        }
        Ok(out)
    }

    /// Append an operator decision with optimistic concurrency. An identical
    /// retry of the same decision id returns the stored decision.
    pub fn record_decision(&mut self, input: &DecisionInput, policy_hash: &H) -> R<Decision> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(
                "SELECT id, snapshot_id, policy_hash, profile, target_id, finding_key, revision, action, actor,
                        effective_at, expires_at, isolation_note, rationale FROM decision WHERE id = ?1",
                [&input.id],
                row_decision,
            )
            .optional()?;
        if let Some(d) = existing {
            let d = d?;
            let same = d.snapshot_id == input.snapshot_id
                && d.policy_hash == *policy_hash
                && d.profile == input.profile
                && d.target == input.target
                && d.finding_key == input.finding_key
                && d.revision == input.expected_revision + 1
                && d.action == input.action
                && d.actor == input.actor
                && d.effective_at == input.effective_at
                && d.expires_at == input.expires_at
                && d.isolation_note == input.isolation_note
                && d.rationale == input.rationale;
            return if same { Ok(d) } else { Err(StoreError::Conflict("DECISION_ID_CONFLICT")) };
        }
        let current: i64 = tx.query_row(
            "SELECT COALESCE(MAX(revision), 0) FROM decision
             WHERE policy_hash = ?1 AND profile = ?2 AND target_id = ?3 AND finding_key = ?4",
            params![policy_hash, input.profile.as_str(), input.target, input.finding_key],
            |r| r.get(0),
        )?;
        if current != input.expected_revision {
            return Err(StoreError::Conflict("STALE_REVISION"));
        }
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM finding WHERE snapshot_id = ?1 AND policy_hash = ?2 AND profile = ?3
                 AND target_id = ?4 AND finding_key = ?5",
                params![input.snapshot_id, policy_hash, input.profile.as_str(), input.target, input.finding_key],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::NotFound("FINDING_NOT_FOUND"));
        }
        let d = Decision {
            id: input.id.clone(),
            snapshot_id: input.snapshot_id,
            policy_hash: policy_hash.clone(),
            profile: input.profile,
            target: input.target.clone(),
            finding_key: input.finding_key.clone(),
            revision: current + 1,
            action: input.action,
            actor: input.actor.clone(),
            effective_at: input.effective_at,
            expires_at: input.expires_at,
            isolation_note: input.isolation_note.clone(),
            rationale: input.rationale.clone(),
        };
        tx.execute(
            "INSERT INTO decision(id, snapshot_id, policy_hash, profile, target_id, finding_key, revision, action,
                                  actor, effective_at, expires_at, isolation_note, rationale)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                d.id, d.snapshot_id, d.policy_hash, d.profile.as_str(), d.target, d.finding_key, d.revision,
                d.action.as_str(), d.actor, d.effective_at, d.expires_at, d.isolation_note, d.rationale
            ],
        )?;
        tx.commit()?;
        Ok(d)
    }
}

type DecisionRow = Result<Decision, StoreError>;

fn row_decision(r: &rusqlite::Row) -> rusqlite::Result<DecisionRow> {
    let profile: String = r.get(3)?;
    let action: String = r.get(7)?;
    let parse = || -> DecisionRow {
        Ok(Decision {
            id: r.get(0)?,
            snapshot_id: r.get(1)?,
            policy_hash: r.get(2)?,
            profile: Profile::parse(&profile).ok_or_else(|| StoreError::Integrity("bad profile".into()))?,
            target: r.get(4)?,
            finding_key: r.get(5)?,
            revision: r.get(6)?,
            action: serde_json::from_value(serde_json::Value::String(action.clone()))?,
            actor: r.get(8)?,
            effective_at: r.get(9)?,
            expires_at: r.get(10)?,
            isolation_note: r.get(11)?,
            rationale: r.get(12)?,
        })
    };
    Ok(parse())
}

fn insert_assessment(tx: &rusqlite::Transaction, snapshot_id: i64, a: &Assessment) -> R<()> {
    let result_hash = hash("pqc/assessment/v1", a);
    let prior: Option<String> = tx
        .query_row(
            "SELECT result_hash FROM assessment WHERE snapshot_id = ?1 AND policy_hash = ?2 AND profile = ?3",
            params![snapshot_id, a.policy_hash, a.profile.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    match prior {
        Some(h) if h == result_hash => return Ok(()),
        Some(_) => return Err(StoreError::Integrity("assessment differs from stored result".into())),
        None => {}
    }
    tx.execute(
        "INSERT INTO assessment(snapshot_id, policy_hash, profile, policy_bundle, result_hash)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![snapshot_id, a.policy_hash, a.profile.as_str(), BUNDLE, result_hash],
    )?;
    let mut ins = tx.prepare(
        "INSERT INTO finding(snapshot_id, policy_hash, profile, target_id, finding_key, context_id, rule,
                             severity, verdict, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    for f in &a.findings {
        ins.execute(params![
            snapshot_id,
            a.policy_hash,
            a.profile.as_str(),
            f.target,
            f.key,
            f.context,
            f.rule,
            f.severity.map(|t| t as i64),
            f.verdict.as_str(),
            j(f)
        ])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Binding, Check, Evidence, Facts, Reason, Role, context};
    use crate::policy::{Action, evaluate};

    fn fixture() -> (Inventory, Plan, Snapshot) {
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[{"id":"host-a","owner":"ops","modes":["local"],"local":{"roots":["/x"]}}]}"#,
        )
        .unwrap();
        let p = Policy::embedded();
        let plan = crate::scope::plan(&inv, None, false, &p.hash).unwrap();
        let mut ev = Evidence::default();
        let ctx = context("file", &["/x/authorized_keys"]);
        ev.observe("host-a", &ctx, "/x/authorized_keys:1", Role::SshUserAuth, Facts::Key {
            algorithm: "ssh-key:ssh-rsa".into(), bits: Some(2048), fingerprint: "ff".into(),
            binding: Binding::Accepted, set: Some(ctx.clone()),
        });
        ev.cover("host-a", &ctx, "/x/authorized_keys:9", Check::ArtifactParse, true, false, Reason::ParseError);
        let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), inv.targets.clone(), ev);
        (inv, plan, snap)
    }

    #[test]
    fn scan_roundtrip_idempotency_and_decisions() {
        let path = std::env::temp_dir().join(format!("pqc-store-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut s = Store::open(&path).unwrap();
        let (inv, plan, snap) = fixture();
        let p = Policy::embedded();
        let a = evaluate(&snap, p, Profile::ImmediateHybrid);
        let id = s.commit_scan("r1", &"h1".into(), 10, &inv, &plan, &snap, &a).unwrap();
        assert_eq!(s.commit_scan("r1", &"h1".into(), 11, &inv, &plan, &snap, &a).unwrap(), id);
        assert!(matches!(s.commit_scan("r1", &"h2".into(), 11, &inv, &plan, &snap, &a), Err(StoreError::Conflict(_))));

        let stored = s.snapshot(id).unwrap();
        assert_eq!(canonical(&stored.snapshot), canonical(&snap));
        let again = s.assessment(id, Profile::ImmediateHybrid, &p.hash).unwrap().unwrap();
        assert_eq!(canonical(&again), canonical(&a));
        s.save_assessment(id, &a).unwrap();

        // Reopening applies no migration and keeps data.
        drop(s);
        let mut s = Store::open(&path).unwrap();
        let f = &a.findings[0];
        let input = DecisionInput {
            id: "d1".into(), snapshot_id: id, profile: Profile::ImmediateHybrid, target: "host-a".into(),
            finding_key: f.key.clone(), expected_revision: 0, action: Action::Accept, actor: "ops".into(),
            effective_at: 0, expires_at: Some(100), isolation_note: "jump host only".into(), rationale: "rotation".into(),
        };
        let d = s.record_decision(&input, &p.hash).unwrap();
        assert_eq!(d.revision, 1);
        assert_eq!(s.record_decision(&input, &p.hash).unwrap(), d);
        let stale = DecisionInput { id: "d2".into(), ..input };
        assert!(matches!(s.record_decision(&stale, &p.hash), Err(StoreError::Conflict("STALE_REVISION"))));
        let no_note = DecisionInput { id: "d3".into(), expected_revision: 1, isolation_note: " ".into(), ..stale };
        assert!(matches!(s.record_decision(&no_note, &p.hash), Err(StoreError::Invalid(_))));
        assert_eq!(s.decisions(Profile::ImmediateHybrid, &p.hash).unwrap().len(), 1);
        assert_eq!(s.inventory_by_hash(&inv.hash()).unwrap(), Some(inv));
        let _ = std::fs::remove_file(&path);
    }

    fn temp(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("pqc-store-{name}-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn decision_id_does_not_survive_a_policy_change() {
        let path = temp("policy");
        let mut s = Store::open(&path).unwrap();
        let (inv, plan, snap) = fixture();
        let p = Policy::embedded();
        let a = evaluate(&snap, p, Profile::ImmediateHybrid);
        let id = s.commit_scan("r1", &"h1".into(), 10, &inv, &plan, &snap, &a).unwrap();
        let input = DecisionInput {
            id: "d1".into(), snapshot_id: id, profile: Profile::ImmediateHybrid, target: "host-a".into(),
            finding_key: a.findings[0].key.clone(), expected_revision: 0, action: Action::Accept,
            actor: "ops".into(), effective_at: 0, expires_at: Some(100),
            isolation_note: "jump host only".into(), rationale: "rotation".into(),
        };
        s.record_decision(&input, &p.hash).unwrap();
        // Reusing the id under an upgraded policy must not replay the old waiver.
        let upgraded: H = "policy-after-upgrade".into();
        assert!(matches!(s.record_decision(&input, &upgraded), Err(StoreError::Conflict("DECISION_ID_CONFLICT"))));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tampered_coverage_is_detected() {
        let path = temp("tamper");
        let mut s = Store::open(&path).unwrap();
        let (inv, plan, snap) = fixture();
        let p = Policy::embedded();
        let a = evaluate(&snap, p, Profile::ImmediateHybrid);
        assert!(a.partial());
        let id = s.commit_scan("r1", &"h1".into(), 10, &inv, &plan, &snap, &a).unwrap();

        // Deleting the required incomplete row would flip the scan to complete.
        let n = s.conn.execute("DELETE FROM observation WHERE snapshot_id = ?1 AND kind = 'COVERAGE'", [id]).unwrap();
        assert_eq!(n, 1);
        assert!(matches!(s.snapshot(id), Err(StoreError::Integrity(_))));
        assert!(matches!(s.assessment(id, Profile::ImmediateHybrid, &p.hash), Err(StoreError::Integrity(_))));

        // Rewriting the evidence hash hides it from `snapshot`, not from `assessment`.
        let rewritten = hash("pqc/evidence/v1", &(&snap.observations, &Vec::<Coverage>::new()));
        s.conn.execute("UPDATE snapshot SET evidence_hash = ?2 WHERE id = ?1", params![id, rewritten]).unwrap();
        assert!(s.snapshot(id).is_ok());
        assert!(matches!(s.assessment(id, Profile::ImmediateHybrid, &p.hash), Err(StoreError::Integrity(_))));
        let _ = std::fs::remove_file(&path);
    }
}
