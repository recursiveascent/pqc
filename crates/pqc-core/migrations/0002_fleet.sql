CREATE TABLE fleet_host (
  id TEXT PRIMARY KEY,
  ssh_target TEXT,
  mode TEXT NOT NULL CHECK(mode IN ('ssh','import','probe_only','local')),
  probe_endpoints TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(probe_endpoints)),
  default_sudo INTEGER NOT NULL DEFAULT 0 CHECK(default_sudo IN (0,1)),
  remote_bin TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
  added_at INTEGER NOT NULL
) STRICT;

CREATE TABLE host_attempt (
  host_id TEXT NOT NULL REFERENCES fleet_host(id),
  vantage TEXT NOT NULL CHECK(vantage IN ('local','probe')),
  attempted_at INTEGER NOT NULL,
  error TEXT,
  PRIMARY KEY(host_id, vantage)
) STRICT;

CREATE TABLE host_snapshot (
  snapshot_id INTEGER PRIMARY KEY REFERENCES snapshot(id),
  host_id TEXT NOT NULL REFERENCES fleet_host(id),
  vantage TEXT NOT NULL CHECK(vantage IN ('local','probe')),
  bundle_digest TEXT,
  host_facts TEXT NOT NULL CHECK(json_valid(host_facts)),
  bundle_meta TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(bundle_meta)),
  captured_at INTEGER NOT NULL
) STRICT;

CREATE INDEX host_snapshot_latest
  ON host_snapshot(host_id, vantage, captured_at DESC, snapshot_id DESC);

CREATE UNIQUE INDEX host_snapshot_import_dedup
  ON host_snapshot(host_id, bundle_digest)
  WHERE bundle_digest IS NOT NULL;
