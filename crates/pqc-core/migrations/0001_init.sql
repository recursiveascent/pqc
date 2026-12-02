CREATE TABLE target (
  id TEXT PRIMARY KEY,
  spec TEXT NOT NULL CHECK(json_valid(spec)),
  spec_hash TEXT NOT NULL
) STRICT;

CREATE TABLE snapshot (
  id INTEGER PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE,
  request_hash TEXT NOT NULL,
  captured_at INTEGER NOT NULL,
  inventory TEXT NOT NULL CHECK(json_valid(inventory)),
  plan TEXT NOT NULL CHECK(json_valid(plan)),
  evidence_hash TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('complete','partial'))
) STRICT;

CREATE TABLE observation (
  snapshot_id INTEGER NOT NULL REFERENCES snapshot(id),
  target_id TEXT NOT NULL REFERENCES target(id),
  id TEXT NOT NULL,
  context_id TEXT NOT NULL,
  role TEXT NOT NULL,
  kind TEXT NOT NULL,
  outcome TEXT NOT NULL,
  facts TEXT NOT NULL CHECK(json_valid(facts)),
  PRIMARY KEY(snapshot_id,target_id,id)
) STRICT;

CREATE TABLE assessment (
  snapshot_id INTEGER NOT NULL REFERENCES snapshot(id),
  policy_hash TEXT NOT NULL,
  profile TEXT NOT NULL CHECK(profile IN
    ('IMMEDIATE_HYBRID','CNSA_2_0_STRICT','STOPGAP_NO_256_ECC')),
  policy_bundle TEXT NOT NULL CHECK(json_valid(policy_bundle)),
  result_hash TEXT NOT NULL,
  PRIMARY KEY(snapshot_id,policy_hash,profile)
) STRICT;

CREATE TABLE finding (
  snapshot_id INTEGER NOT NULL,
  policy_hash TEXT NOT NULL,
  profile TEXT NOT NULL,
  target_id TEXT NOT NULL REFERENCES target(id),
  finding_key TEXT NOT NULL,
  context_id TEXT NOT NULL,
  rule TEXT NOT NULL,
  severity INTEGER CHECK(severity BETWEEN 0 AND 3),
  verdict TEXT NOT NULL CHECK(verdict IN
    ('PASS','FAIL','STOPGAP','LEGACY_EXCEPTION','TRANSITIONAL','UNKNOWN')),
  detail TEXT NOT NULL CHECK(json_valid(detail)),
  PRIMARY KEY(snapshot_id,policy_hash,profile,target_id,finding_key),
  FOREIGN KEY(snapshot_id,policy_hash,profile)
    REFERENCES assessment(snapshot_id,policy_hash,profile)
) STRICT;

CREATE TABLE decision (
  id TEXT PRIMARY KEY,
  snapshot_id INTEGER NOT NULL,
  policy_hash TEXT NOT NULL,
  profile TEXT NOT NULL,
  target_id TEXT NOT NULL,
  finding_key TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK(revision >= 1),
  action TEXT NOT NULL CHECK(action IN
    ('accept','mitigate','planned','applied','revoke')),
  actor TEXT NOT NULL,
  effective_at INTEGER NOT NULL,
  expires_at INTEGER,
  isolation_note TEXT NOT NULL,
  rationale TEXT NOT NULL CHECK(length(trim(rationale)) > 0),
  CHECK(expires_at IS NULL OR expires_at > effective_at),
  CHECK(action NOT IN ('accept','mitigate') OR
        (expires_at IS NOT NULL AND length(trim(isolation_note)) > 0)),
  UNIQUE(policy_hash,profile,target_id,finding_key,revision),
  FOREIGN KEY(snapshot_id,policy_hash,profile,target_id,finding_key)
    REFERENCES finding(snapshot_id,policy_hash,profile,target_id,finding_key)
) STRICT;

CREATE TABLE source_cooldown (
  origin TEXT PRIMARY KEY,
  resume_at INTEGER NOT NULL
) STRICT;

CREATE INDEX snapshot_chronology ON snapshot(captured_at,id);
CREATE INDEX observation_context
  ON observation(snapshot_id,target_id,context_id,role);
CREATE INDEX finding_history
  ON finding(target_id,finding_key,policy_hash,profile,snapshot_id);
