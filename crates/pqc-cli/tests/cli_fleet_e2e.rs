//! The fleet workflow from start to finish, through the `pqc` binary alone:
//! collect, import, report, prompt, packet, fix, verify and diff.
#![cfg(unix)]

use pqc_core::bundle::validate_and_materialize_bundle;
use pqc_core::policy::Policy;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const P: &str = "IMMEDIATE_HYBRID";
const WEAK_KEX: &str = "ssh-kex:curve25519-sha256";
const GOOD_KEX: &str = "ssh-kex:mlkem768x25519-sha256";
const ED25519: &str = "ssh-key:ssh-ed25519";
const P384: &str = "ssh-key:ecdsa-sha2-nistp384";

/// A controller with its own home directory, state and commands.
struct Lab {
    dir: PathBuf,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

#[track_caller]
fn body(o: &Output) -> Value {
    let v: Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    // Canonical, and agreeing with the process about how it went.
    assert_eq!([pqc_core::canonical(&v), b"\n".to_vec()].concat(), o.stdout);
    assert_eq!((v["v"].as_i64(), v["exit"].as_i64()), (Some(1), o.status.code().map(i64::from)), "{o:?}");
    v
}

impl Lab {
    fn new(tag: &str) -> Lab {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pqc-e2e-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let lab = Lab { dir };
        for d in ["bin", "home/.ssh", "state", "tmp", "cwd"] {
            fs::create_dir_all(lab.path(d)).unwrap();
        }
        // What this machine is like must not matter: it has one account, no
        // servers and no Tailscale. Nothing may be contacted.
        for (name, does) in [
            ("id", "echo 1000"),
            ("ss", "echo 'LISTEN 0 1 0.0.0.0:1 0.0.0.0:*'"),
            ("tailscale", "echo '{\"BackendState\":\"Stopped\"}'"),
            ("ssh", "exit 255"),
            ("curl", "exit 22"),
        ] {
            let path = lab.path("bin").join(name);
            fs::write(&path, format!("#!/bin/sh\n{does}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        lab
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn arg(&self, name: &str) -> String {
        self.path(name).display().to_string()
    }

    /// Run `pqc` with its default database.
    fn pqc(&self, args: &[&str], stdin: &[u8]) -> Output {
        let path = format!("{}:{}", self.path("bin").display(), std::env::var("PATH").unwrap_or_default());
        let mut child = Command::new(env!("CARGO_BIN_EXE_pqc"))
            .env("PATH", path)
            .env("HOME", self.path("home"))
            .env("USER", "ops")
            .env("XDG_STATE_HOME", self.path("state"))
            .env("TMPDIR", self.path("tmp"))
            .env_remove("SOPS_AGE_KEY_FILE")
            .env_remove("GNUPGHOME")
            .current_dir(self.path("cwd"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may exit without reading.
        let _ = child.stdin.take().unwrap().write_all(stdin);
        child.wait_with_output().unwrap()
    }

    /// Run `pqc --db`, as an agent told to use that database must.
    fn run(&self, args: &[&str]) -> Output {
        self.run_with(args, b"")
    }

    fn run_with(&self, args: &[&str], stdin: &[u8]) -> Output {
        self.pqc(&[&["--db", &self.arg("pqc.db")], args].concat(), stdin)
    }

    #[track_caller]
    fn json(&self, exit: i32, args: &[&str]) -> Value {
        let o = self.run(args);
        assert_eq!(o.status.code(), Some(exit), "{args:?}: {o:?}");
        let v = body(&o);
        assert!(v["error"].is_null(), "{v}");
        v
    }

    #[track_caller]
    fn text(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {o:?}");
        String::from_utf8(o.stdout).unwrap()
    }

    /// Error code of a command refused with exit 2.
    #[track_caller]
    fn refused(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {o:?}");
        body(&o)["error"]["code"].as_str().unwrap().to_string()
    }

    #[track_caller]
    fn import(&self, exit: i32, host: &str, bundle: &Value) -> Value {
        let o = self.run_with(&["fleet", "import", "--host", host, "--profile", P, "-"], bundle.to_string().as_bytes());
        assert_eq!(o.status.code(), Some(exit), "{o:?}");
        body(&o)
    }

    /// Give this machine's user an SSH key.
    fn ssh_key(&self) {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../pqc-core/tests/fixtures");
        for (from, to) in [("id_ed25519_encrypted", "id_ed25519"), ("id_ed25519_encrypted.pub", "id_ed25519.pub")] {
            fs::copy(fixtures.join(from), self.path("home/.ssh").join(to)).unwrap();
        }
    }

    /// Every file, and what is in it.
    fn files(&self) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                    out.insert(p, None);
                } else {
                    out.insert(p.clone(), Some(fs::read(&p).unwrap()));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.dir, &mut out);
        out
    }
}

struct Bundle {
    host: &'static str,
    at: i64,
    items: Vec<(Value, Value)>,
}

/// What a host reports about itself.
fn bundle(host: &'static str, at: i64) -> Bundle {
    Bundle { host, at, items: vec![] }
}

impl Bundle {
    fn sshd(mut self, kex: &str) -> Bundle {
        let at = json!({"listener_index": null, "context_kind": "sshd-t",
            "context_parts": ["sshd://effective-config"], "locator": "sshd://effective-config"});
        let seen = json!({"role": "SSH_KEX", "source": "OPENSSH_SERVER", "key_material": null, "facts":
            {"kind": "OFFER", "row": "sshd-t", "axis": "KEX", "offered": [kex], "selected": kex, "outcome": "CONFIGURED"}});
        self.items.push((at, seen));
        self
    }

    fn key(mut self, file: &str, role: &str, algorithm: &str, fingerprint: &str) -> Bundle {
        let at = json!({"listener_index": null, "context_kind": "file", "context_parts": [file], "locator": format!("{file}:1")});
        let held = role == "SSH_CLIENT_KEY";
        let seen = json!({"role": role, "source": if held { "OPENSSH_CLIENT" } else { "OPENSSH_SERVER" },
            "key_material": held.then_some("PRIVATE_KEY_CONTAINER"), "facts":
            {"kind": "KEY", "algorithm": algorithm, "bits": null, "fingerprint": fingerprint,
             "binding": if held { "UNBOUND" } else { "ACCEPTED" },
             "set": pqc_core::evidence::context("file", &[file])}});
        self.items.push((at, seen));
        self
    }

    fn authorized(self, algorithm: &str, fingerprint: &str) -> Bundle {
        self.key("/root/.ssh/authorized_keys", "SSH_USER_AUTH", algorithm, fingerprint)
    }

    fn json(&self) -> Value {
        let with = |base: &Value, extra: &Value| {
            let mut v = base.clone();
            v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            v
        };
        let read = json!({"check": "FILE_READ", "required": true, "complete": true, "reason": "OK"});
        json!({"bundle_v": 1, "collector_version": "0.2.1", "captured_at": self.at,
            "host_facts": {"hostname": self.host, "os": "linux", "arch": "x86_64", "is_root": true,
                           "init_system": "systemd", "crypto_policies": false},
            "listeners": [], "notes": [], "service_bindings": [],
            "observations": self.items.iter().map(|(at, seen)| with(at, seen)).collect::<Vec<_>>(),
            "coverage": self.items.iter().map(|(at, _)| with(at, &read)).collect::<Vec<_>>()})
    }
}

/// A fleet report's issue with `title`.
#[track_caller]
fn issue<'a>(report: &'a Value, title: &str) -> &'a Value {
    let mut found = report["issues"].as_array().unwrap().iter().filter(|i| i["title"].as_str().unwrap().contains(title));
    let i = found.next().unwrap_or_else(|| panic!("no {title:?} in {report:#}"));
    assert!(found.next().is_none(), "several {title:?}");
    i
}

fn statuses(report: &Value) -> Vec<(&str, &str)> {
    report["hosts"].as_array().unwrap().iter().map(|h| (h["host_id"].as_str().unwrap(), h["status"].as_str().unwrap())).collect()
}

/// A fingerprint as OpenSSH shows it, without its padding.
fn openssh(fingerprint: &str) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bits: String = fingerprint.chars().map(|c| format!("{:04b}", c.to_digit(16).unwrap())).collect();
    let digit = |six: &[u8]| DIGITS[usize::from_str_radix(&format!("{:0<6}", std::str::from_utf8(six).unwrap()), 2).unwrap()] as char;
    bits.as_bytes().chunks(6).map(digit).collect()
}

#[test]
fn collect_prints_a_bundle_and_writes_nothing() {
    let lab = Lab::new("collect");
    lab.ssh_key();
    let before = lab.files();
    let began = now();
    let o = lab.pqc(&["collect", "--host", "laptop"], b"");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert_eq!(lab.files(), before);

    let v = body(&o);
    assert_eq!((&v["op"], &v["error"], &v["data"]["bundle_v"]), (&json!("collect"), &Value::Null, &json!(1)));
    assert_eq!(v["meta"]["captured_at"], v["data"]["captured_at"]);
    assert!((began..=now()).contains(&v["data"]["captured_at"].as_i64().unwrap()));
    assert_eq!(v["data"]["host_facts"]["hostname"], "laptop");
    let m = validate_and_materialize_bundle(&o.stdout, "laptop", now(), Policy::embedded()).unwrap();
    assert_eq!(m.snapshot.targets[0].id, "laptop");

    // Asked to keep its database somewhere, it still has none.
    let o = lab.run(&["collect"]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert_eq!(body(&o)["data"]["host_facts"]["hostname"], json!(pqc_core::capture_hostname()));
    for bad in ["this-machine", "a--b", "Web1"] {
        let o = lab.pqc(&["collect", "--host", bad], b"");
        assert_eq!((o.status.code(), &body(&o)["error"]["code"]), (Some(2), &json!("INVALID_REQUEST")));
    }
    assert_eq!(lab.files(), before);
}

#[test]
fn what_one_host_collects_is_joined_with_what_another_accepts() {
    let lab = Lab::new("join");
    lab.ssh_key();
    let collected = lab.pqc(&["collect", "--host", "laptop"], b"");
    let held = body(&collected)["data"]["observations"].as_array().unwrap().iter().find(|o| o["role"] == "SSH_CLIENT_KEY").cloned().unwrap();
    assert_eq!(held["key_material"], "PRIVATE_KEY_CONTAINER");
    let fp = held["facts"]["fingerprint"].as_str().unwrap().to_string();

    // As printed, in a pipe.
    let o = lab.run_with(&["fleet", "import", "--host", "laptop", "-"], &collected.stdout);
    assert!(body(&o)["error"].is_null(), "{o:?}");
    lab.import(3, "web1", &bundle("web1", now()).sshd(GOOD_KEX).authorized(ED25519, &fp).json());

    // The rest of the laptop's results depend on the machine running this.
    let report = |args: &[&str]| {
        let o = lab.run(&[&["fleet", "report", "--json"], args].concat());
        let v = body(&o);
        assert_eq!(v["data"]["gate"]["exit"], json!(o.status.code()));
        v["data"].clone()
    };
    let full = report(&[]);
    let keys = full["shared_keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1, "{keys:?}");
    assert_eq!((&keys[0]["fingerprint"], &keys[0]["confirmed_holders"]), (&json!(fp), &json!(["laptop"])));
    assert_eq!(keys[0]["user_auth_acceptors"], json!([{"host_id": "web1", "mode": "import"}]));
    // An imported host is refreshed by importing.
    assert!(keys[0]["steps"].to_string().contains("pqc fleet import --host web1"), "{}", keys[0]["steps"]);
    assert!(full.to_string().contains(&openssh(&fp)));

    let cut = report(&["--redact-graph"]);
    assert_eq!((&cut["shared_keys"], &cut["known_hosts_links"], &cut["redacted"]), (&json!([]), &json!([]), &json!(true)));
    let text = cut.to_string();
    assert!(!text.contains(&fp) && !text.contains(&openssh(&fp)) && !text.contains("SHA256:"), "{text}");
    assert_eq!(statuses(&full), statuses(&cut));
}

#[test]
fn a_finding_is_reported_fixed_verified_and_diffed() {
    let lab = Lab::new("loop");
    let hour = 3600;
    let begun = now() - 3 * hour;
    let shared = pqc_core::sha256_hex(b"shared");
    let laptop = bundle("laptop", begun).sshd(GOOD_KEX).key("/home/ops/.ssh/id_ed25519", "SSH_CLIENT_KEY", ED25519, &shared);
    lab.import(0, "laptop", &laptop.json());
    let weak = |at| bundle("web1", at).sshd(WEAK_KEX).authorized(ED25519, &shared).json();
    let fixed = |at| bundle("web1", at).sshd(GOOD_KEX).authorized(ED25519, &shared).json();
    lab.import(3, "web1", &weak(begun));

    // ---- report ----
    let v = lab.json(3, &["fleet", "report", "--profile", P, "--json"]);
    let report = &v["data"];
    assert_eq!((&report["gate"]["status"], &report["gate"]["exit"], &report["profile"]), (&json!("fail"), &json!(3), &json!(P)));
    assert_eq!(statuses(report), [("laptop", "PASS"), ("web1", "FAIL")]);
    assert_eq!(report["shared_keys"][0]["confirmed_holders"], json!(["laptop"]));
    assert_eq!(v["meta"]["as_of"], report["as_of"]);
    // Agents read a pipe.
    assert_eq!(lab.json(3, &["fleet", "report"])["data"]["issues"], report["issues"]);
    let kex = issue(report, "weak key exchange");
    assert_eq!(kex["hosts"].as_array().unwrap().len(), 1);
    assert_eq!(kex["hosts"][0]["host_id"], "web1");
    let key = kex["hosts"][0]["issue"]["findings"][0].as_str().unwrap().to_string();
    let display = kex["display_id"].as_str().unwrap().to_string();
    let id = &display[1..];

    // Evidence is three hours old.
    let stale = lab.json(4, &["fleet", "report", "--max-age", "2h"]);
    assert_eq!(statuses(&stale["data"]), [("laptop", "STALE"), ("web1", "STALE")]);
    assert_eq!(lab.refused(&["fleet", "report", "--max-age", "soon"]), "INVALID_REQUEST");
    assert_eq!(lab.refused(&["fleet", "report", "--profile", "nope"]), "INVALID_REQUEST");
    assert_eq!(lab.refused(&["fleet", "report", "web1"]), "USAGE");

    // ---- html ----
    let (page, cut) = (lab.arg("fleet.html"), lab.arg("redacted.html"));
    assert_eq!(lab.json(3, &["fleet", "report", "--json", "--html", &page])["data"]["issues"], report["issues"]);
    let html = fs::read_to_string(&page).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    for want in ["laptop", "web1", &display, "sec-shared-keys", &openssh(&shared)] {
        assert!(html.contains(want), "{want}");
    }
    let v = lab.json(3, &["fleet", "report", "--redact-graph", "--html", &cut]);
    let html = fs::read_to_string(&cut).unwrap();
    for text in [&html, &v["data"].to_string()] {
        assert!(text.contains("web1"));
        for hidden in [shared.as_str(), &openssh(&shared), "SHA256:", "sec-shared-keys", "shared by"] {
            assert!(!text.contains(hidden), "{hidden}");
        }
    }
    // Its own database is no place for a report.
    for suffix in ["", "-wal", "-shm", "-journal"] {
        assert_eq!(lab.refused(&["fleet", "report", "--html", &lab.arg(&format!("pqc.db{suffix}"))]), "INVALID_OUTPUT_PATH");
    }
    std::os::unix::fs::symlink(lab.path("pqc.db"), lab.path("link.html")).unwrap();
    assert_eq!(lab.refused(&["fleet", "report", "--html", &lab.arg("link.html")]), "INVALID_OUTPUT_PATH");
    lab.json(3, &["fleet", "report"]);

    // ---- prompt ----
    let all = lab.text(&["fleet", "prompt", "--profile", P]);
    for want in [&display, "weak key exchange", "one host at a time", "pqc fleet import --host web1 --profile IMMEDIATE_HYBRID -"] {
        assert!(all.contains(want), "{want}: {all}");
    }
    let one = lab.text(&["fleet", "prompt", id]);
    assert!(one.contains("weak key exchange") && !one.contains("shared by"), "{one}");
    assert_eq!(lab.text(&["fleet", "prompt", &display, "--host", "web1"]), one);
    assert_eq!(lab.text(&["fleet", "prompt", kex["id"].as_str().unwrap()]), one);
    let auto = lab.text(&["fleet", "prompt", "--auto"]);
    assert!(auto.contains("weak key exchange") && !auto.contains("shared by"), "{auto}");
    assert!(lab.text(&["fleet", "prompt", "--host", "laptop"]).contains("shared by"));
    let unused = format!("{:04x}", (0..).find(|n| !report["issues"].to_string().contains(&format!("\"id\":\"{n:04x}"))).unwrap());
    for (args, code) in [
        (&["abc"][..], "INVALID_ISSUE"),
        (&["1; reboot"], "INVALID_ISSUE"),
        (&[&unused], "ISSUE_NOT_FOUND"),
        (&[id, "--host", "laptop"], "ISSUE_NOT_FOUND"),
        (&["--host", "nope"], "UNKNOWN_HOST"),
        (&["--host", "laptop", "--auto"], "NO_ACTIONABLE_ISSUES"),
        (&["--json"], "UNKNOWN_FLAG"),
    ] {
        assert_eq!(lab.refused(&[&["fleet", "prompt"], args].concat()), code, "{args:?}");
    }

    // ---- packet ----
    let v = lab.json(0, &["fleet", "packet", "--host", "web1", "--finding", &key, "--profile", P]);
    let packet = &v["data"];
    assert_eq!((&packet["v"], &packet["template"]), (&json!(2), &json!("ssh-kex-enforcement.v1")));
    assert_eq!(packet["target"], json!({"id": "web1", "fleet_host": "web1", "vantage": "local", "host": null, "port": null}));
    assert_eq!((&packet["basis"]["finding"], &packet["goal"]["profile"]), (&json!(key), &json!(P)));
    assert!(v["meta"]["snapshot_id"].is_i64() && v["meta"]["captured_at"] == json!(begun));
    assert!(!packet.to_string().contains("sshd://") && !packet.to_string().contains("/root"), "{packet}");
    let argv: Vec<String> = serde_json::from_value(packet["verify_argv"].clone()).unwrap();
    assert_eq!(argv, ["pqc", "fleet", "import", "--host", "web1", "--profile", P, "--expect-resolved", &key, "-"]);
    // The profile asked for is the one that is verified.
    let strict = lab.json(0, &["fleet", "packet", "--host", "web1", "--finding", &key, "--profile", "CNSA_2_0_STRICT"]);
    assert!(strict["data"]["verify_argv"].to_string().contains("\"--profile\",\"CNSA_2_0_STRICT\""), "{strict}");
    let packet_of = |host: &str, finding: &str| lab.refused(&["fleet", "packet", "--host", host, "--finding", finding]);
    assert_eq!(packet_of("laptop", &key), "FINDING_NOT_FOUND");
    assert_eq!(packet_of("web1", &"0".repeat(64)), "FINDING_NOT_FOUND");
    assert_eq!(packet_of("web1", "abc"), "INVALID_REQUEST");
    assert_eq!(packet_of("nope", &key), "UNKNOWN_HOST");
    assert_eq!(lab.refused(&["fleet", "packet", "--host", "web1"]), "INVALID_REQUEST");
    assert_eq!(lab.refused(&["fleet", "packet", "--finding", &key]), "INVALID_REQUEST");

    // ---- fix and verify, as the packet says to ----
    let verify = |bundle: Value| {
        let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        let o = lab.run_with(&args, bundle.to_string().as_bytes());
        let outcome = body(&o)["data"]["expect_resolved"]["outcome"].as_str().unwrap().to_string();
        (o.status.code().unwrap(), outcome)
    };
    assert_eq!(verify(weak(begun + hour)), (3, "STILL_PRESENT".into()));
    // From before it broke, or the same evidence again.
    assert_eq!(verify(fixed(begun - hour)), (4, "STALE_VERIFICATION_EVIDENCE".into()));
    assert_eq!(verify(weak(begun + hour)), (4, "STALE_VERIFICATION_EVIDENCE".into()));
    let resolved = || {
        let d = lab.json(0, &["diff", "--host", "web1", "--vantage", "local", "--profile", P]);
        let changes = d["data"]["changes"].as_array().unwrap().clone();
        changes.into_iter().find(|c| c["key"] == json!(key)).is_some_and(|c| c["change"] == "resolved" && c["vantage"] == "local")
    };
    // Old evidence is kept, but does not make it fixed.
    assert!(!resolved());
    issue(&lab.json(3, &["fleet", "report"])["data"], "weak key exchange");
    assert_eq!(verify(fixed(begun + 2 * hour)), (0, "RESOLVED".into()));
    assert!(resolved());
    let d = lab.json(0, &["diff", "--host", "web1", "--profile", P]);
    assert!(d["data"]["changes"].as_array().unwrap().iter().any(|c| c["key"] == json!(key) && c["change"] == "resolved"), "{d}");

    // ---- what is left ----
    let v = lab.json(3, &["fleet", "report"]);
    assert!(!v["data"].to_string().contains("weak key exchange"));
    let replaced = pqc_core::sha256_hex(b"replaced");
    let o = lab.import(0, "web1", &bundle("web1", now()).sshd(GOOD_KEX).authorized(P384, &replaced).json());
    assert_eq!(o["data"]["gate"]["status"], "pass");
    let v = lab.json(0, &["fleet", "report"]);
    assert_eq!(statuses(&v["data"]), [("laptop", "PASS"), ("web1", "PASS")]);
    assert_eq!(v["data"]["shared_keys"], json!([]));

    // A removed host is no longer work, or anyone's to fix.
    lab.json(0, &["fleet", "remove", "web1"]);
    assert_eq!(packet_of("web1", &key), "UNKNOWN_HOST");
    assert_eq!(statuses(&lab.json(0, &["fleet", "report"])["data"]), [("laptop", "PASS")]);
}

#[test]
fn an_empty_fleet_is_not_a_passing_one() {
    let lab = Lab::new("empty");
    let v = lab.json(4, &["fleet", "report"]);
    assert_eq!((&v["data"]["gate"]["status"], &v["data"]["hosts"]), (&json!("partial"), &json!([])));
    assert_eq!(lab.refused(&["fleet", "prompt"]), "NO_ACTIONABLE_ISSUES");
}

#[test]
fn a_check_of_this_machine_calls_it_by_name() {
    let lab = Lab::new("check");
    lab.ssh_key();
    fs::copy(lab.path("home/.ssh/id_ed25519.pub"), lab.path("home/.ssh/authorized_keys")).unwrap();
    let page = lab.arg("check.html");
    let o = lab.run(&["check", "--host", "laptop", "--html", &page]);
    let v = body(&o);
    assert!(v["error"].is_null(), "{o:?}");
    let prompt = v["data"]["agent_prompt"].as_str().expect("something to fix");
    assert!(prompt.contains(" on laptop ") && !prompt.contains("this machine"), "{prompt}");
    let findings = v["data"]["assessment"]["findings"].as_array().unwrap();
    assert!(findings.iter().all(|f| f["target"] == "laptop"), "{findings:?}");
    let html = fs::read_to_string(&page).unwrap();
    assert!(html.contains("<title>pqc report: laptop</title>"));
}
