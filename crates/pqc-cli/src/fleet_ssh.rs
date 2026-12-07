//! Reaching fleet hosts: collecting from them over the system's `ssh`, with
//! the pqc binary sent along if they lack it, and probing their endpoints
//! from here. Only `fleet scan` does either, and only to rostered hosts.
//!
//! Whatever a host sends is hostile. Its stderr is shown only on an operator's
//! terminal, and never stored or put in output that an agent may read: every
//! `HostError` and `Note` is text from this file, or from a validated bundle's
//! error.

use crate::{now, private_dir, valid_remote_bin, valid_ssh_target};
use pqc_core::bundle::{MAX_BUNDLE_BYTES, collect_local_bundle, validate_and_materialize_bundle};
use pqc_core::collect::{self, PerIpPacer};
use pqc_core::evidence::{Check, Evidence, Facts, HostFacts, Reason, Snapshot, context};
use pqc_core::fleet::{FleetHost, HostMode};
use pqc_core::policy::Policy;
use pqc_core::scope::{Endpoint, Inventory, LIMITS, Mode, Plan, ProbeEndpoint, Target, Transport, probe_target_id, valid_dns_name};
use pqc_core::verify_release::{EMBEDDED_RELEASE_PUBLIC_KEY, VerifyError, parse_sha256sums, verify_archive_checksum, verify_sums_signature};
use pqc_core::{canonical, hash, normalize_hostname, scope, sha256_hex};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

pub const DEFAULT_JOBS: usize = 4;
pub const MAX_JOBS: usize = 16;
/// The release did not verify, so it must not run anywhere.
pub const VERIFICATION_FAILED: &str = "RELEASE_VERIFICATION_FAILED";

const VERSION: &str = env!("CARGO_PKG_VERSION");
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_STDERR: usize = 64 * 1024;
const MAX_BINARY: usize = 64 << 20;
/// As `valid_host_id` has it.
const MAX_HOST_ID: usize = 32;
/// Addresses probed per name.
const MAX_IPS: usize = 4;
const LINUX_X86: &str = "x86_64-unknown-linux-musl";
const LINUX_ARM: &str = "aarch64-unknown-linux-musl";
const MAC_X86: &str = "x86_64-apple-darwin";
const MAC_ARM: &str = "aarch64-apple-darwin";

/// Why a host could not be examined.
#[derive(Clone, PartialEq, Debug)]
pub struct HostError {
    pub code: &'static str,
    pub detail: String,
}

fn fail(code: &'static str, detail: impl Into<String>) -> HostError {
    HostError { code, detail: detail.into() }
}

/// Something about a scan that the operator should know.
#[derive(Clone, PartialEq, Debug)]
pub struct Note {
    pub code: &'static str,
    pub detail: String,
}

impl Note {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Note {
        Note { code, detail: detail.into() }
    }
    pub fn json(&self) -> Value {
        json!({"code": self.code, "detail": self.detail})
    }
}

// ---- running commands ----

struct Output {
    /// `None` if a signal ended it.
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[derive(Debug, PartialEq)]
enum RunError {
    NotStarted,
    TimedOut,
    TooLarge,
}

/// Run a command to completion, or kill it once it prints more than
/// `max_stdout` bytes or takes longer than `timeout`.
fn run(mut cmd: Command, stdin: Option<Arc<Vec<u8>>>, max_stdout: usize, timeout: Duration) -> Result<Output, RunError> {
    let deadline = Instant::now() + timeout;
    let input = if stdin.is_some() { Stdio::piped() } else { Stdio::null() };
    let mut child = cmd.stdin(input).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|_| RunError::NotStarted)?;
    // Processes the command leaves behind, such as a shared ssh connection,
    // may hold its pipes open. So these threads are never waited for.
    if let (Some(bytes), Some(mut w)) = (stdin, child.stdin.take()) {
        std::thread::spawn(move || w.write_all(&bytes));
    }
    let (out_tx, out_rx) = mpsc::channel();
    let pipe = child.stdout.take();
    std::thread::spawn(move || {
        let mut buf = vec![];
        let read = pipe.map(|p| p.take(max_stdout as u64 + 1).read_to_end(&mut buf));
        let _ = out_tx.send(read.is_some_and(|r| r.is_ok()).then_some(buf));
    });
    let (err_tx, err_rx) = mpsc::channel::<Vec<u8>>();
    let pipe = child.stderr.take();
    std::thread::spawn(move || {
        let Some(mut p) = pipe else { return };
        let mut chunk = [0; 4096];
        let mut room = MAX_STDERR;
        // All of it is read, lest the command wait for room.
        while let Ok(n @ 1..) = p.read(&mut chunk) {
            let keep = n.min(room);
            room -= keep;
            if keep > 0 && err_tx.send(chunk[..keep].to_vec()).is_err() {
                return;
            }
        }
    });

    let stdout = out_rx.recv_timeout(timeout);
    let too_large = matches!(&stdout, Ok(Some(b)) if b.len() > max_stdout);
    let mut code = None;
    let mut done = false;
    while stdout.is_ok() && !too_large && !done && Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => (code, done) = (status.code(), true),
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
    if !done {
        let _ = child.kill();
        let _ = child.wait();
    }
    let stdout = match stdout {
        _ if too_large => return Err(RunError::TooLarge),
        Ok(Some(b)) if done => b,
        _ => return Err(RunError::TimedOut),
    };
    let mut stderr = vec![];
    while let Ok(chunk) = err_rx.recv_timeout(Duration::from_millis(200)) {
        stderr.extend(chunk);
    }
    Ok(Output { code, stdout, stderr })
}

/// Show the operator the end of what a command said.
fn show_stderr(host: &str, stderr: &[u8]) {
    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    for l in &lines[lines.len().saturating_sub(4)..] {
        let l: String = l.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).take(200).collect();
        eprintln!("pqc: {host}: | {l}");
    }
}

// ---- ssh ----

/// Arguments of every `ssh`, up to the command to run. Host keys are checked
/// as the operator's own configuration says.
pub fn ssh_base_args(ssh_target: &str) -> Vec<String> {
    [
        "-T", "-o", "BatchMode=yes", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2", "--", ssh_target,
    ]
    .map(String::from)
    .to_vec()
}

/// A rostered host, as ssh knows it.
struct Remote<'a> {
    host: &'a str,
    target: &'a str,
    show_stderr: bool,
}

impl<'a> Remote<'a> {
    fn new(h: &'a FleetHost) -> Result<Remote<'a>, HostError> {
        match h.ssh_target.as_deref() {
            Some(target) if valid_ssh_target(target) => Ok(Remote { host: &h.id, target, show_stderr: false }),
            _ => Err(fail("INVALID_SSH_TARGET", "it has no valid SSH destination; add it again")),
        }
    }

    /// Run one command there. Failing to is an error; its failing is not.
    fn run(&self, command: &str, stdin: Option<Arc<Vec<u8>>>, max_stdout: usize) -> Result<Output, HostError> {
        let mut c = Command::new("ssh");
        c.args(ssh_base_args(self.target)).arg(command);
        let out = run(c, stdin, max_stdout, COMMAND_TIMEOUT).map_err(|e| match e {
            RunError::NotStarted => fail("SSH_UNAVAILABLE", "could not run ssh on this machine"),
            RunError::TimedOut => fail("TIMED_OUT", format!("no result within {} seconds", COMMAND_TIMEOUT.as_secs())),
            RunError::TooLarge => fail("BUNDLE_TOO_LARGE", "it sent more than any bundle may hold"),
        })?;
        if self.show_stderr && out.code != Some(0) {
            show_stderr(self.host, &out.stderr);
        }
        if out.code == Some(255) {
            return Err(ssh_failure(&String::from_utf8_lossy(&out.stderr)));
        }
        Ok(out)
    }

    /// Where ssh would connect, without connecting.
    fn endpoint(&self) -> Result<SshEndpoint, HostError> {
        let mut c = Command::new("ssh");
        c.arg("-G").args(ssh_base_args(self.target));
        match run(c, None, 1 << 20, Duration::from_secs(10)) {
            Ok(out) if out.code == Some(0) => parse_ssh_g(&String::from_utf8_lossy(&out.stdout)),
            _ => None,
        }
        .ok_or_else(|| fail("SSH_CONFIG_UNUSABLE", "`ssh -G` gave no valid host name and port to probe"))
    }
}

fn ssh_failure(stderr: &str) -> HostError {
    if stderr.contains("Host key verification failed") || stderr.contains("HOST IDENTIFICATION HAS CHANGED") {
        fail("SSH_HOST_KEY_UNVERIFIED", "ssh does not know its host key, or the key has changed; check the key, then connect once by hand")
    } else if stderr.contains("Permission denied") {
        fail("SSH_AUTH_FAILED", "it refused the login; pqc cannot answer prompts, so a key or agent must work without one")
    } else {
        fail("UNREACHABLE", "ssh could not connect, or lost the connection")
    }
}

#[derive(Debug, PartialEq)]
enum SshEndpoint {
    Direct(ProbeEndpoint),
    /// Reached through another machine. The same name or address seen from
    /// here may be some other machine's, which must not be probed.
    Proxied,
}

/// Read `ssh -G` output.
fn parse_ssh_g(text: &str) -> Option<SshEndpoint> {
    let get = |key: &str| text.lines().find_map(|l| l.split_once(' ').filter(|(k, _)| *k == key)).map(|(_, v)| v.trim());
    if ["proxyjump", "proxycommand"].iter().any(|k| get(k).is_some_and(|v| v != "none")) {
        return Some(SshEndpoint::Proxied);
    }
    let host = get("hostname")?.trim_end_matches('.').to_ascii_lowercase();
    let host = match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) if valid_dns_name(&host) => host,
        Err(_) => return None,
    };
    let port = get("port")?.parse().ok().filter(|p| *p != 0)?;
    Some(SshEndpoint::Direct(ProbeEndpoint { transport: Transport::Ssh, host, port, sni: None }))
}

// ---- collecting ----

type Resolved = Result<Arc<Vec<u8>>, HostError>;

/// How `fleet scan` collects from SSH hosts.
#[derive(Default)]
pub struct SshScanConfig {
    /// Besides hosts that were added with it.
    pub sudo: bool,
    /// Instead of any a host was added with.
    pub remote_bin: Option<String>,
    pub bin_dir: Option<PathBuf>,
    pub no_stage: bool,
    /// Show what hosts say on stderr. Only for an operator to read: it may
    /// hold instructions meant for an agent.
    pub show_stderr: bool,
    /// Verified binaries are kept here.
    pub cache_dir: Option<PathBuf>,
    /// Binaries resolved so far, by triple.
    pub resolved: Mutex<BTreeMap<&'static str, Resolved>>,
}

#[derive(Debug)]
pub struct SshCollectOutcome {
    /// What the host printed: not yet validated.
    pub bundle: Vec<u8>,
    /// `sudo -n` was asked for and did not work; how to make it.
    pub sudo_denied: Option<Note>,
}

/// The platform a release is built for, from `uname -sm`.
pub fn detect_triple(uname_out: &str) -> Result<&'static str, HostError> {
    match uname_out.lines().next().unwrap_or("").trim() {
        "Linux x86_64" => Ok(LINUX_X86),
        "Linux aarch64" | "Linux arm64" => Ok(LINUX_ARM),
        "Darwin arm64" => Ok(MAC_ARM),
        "Darwin x86_64" => Ok(MAC_X86),
        _ => Err(fail(
            "UNSUPPORTED_PLATFORM",
            "pqc is built only for Linux and macOS on x86_64 and arm64; add it with --probe-only, or --remote-bin if it has a pqc of its own",
        )),
    }
}

/// The pqc to run on a host.
enum Binary {
    /// Where the operator says it is.
    Given(String),
    /// Where the host says it is.
    Found(String),
    Staged(Arc<Vec<u8>>),
}

impl Binary {
    /// The command that collects with it. A staged binary is sent on stdin.
    fn collect(&self, sudo: bool) -> String {
        let sudo = if sudo { "sudo -n -- " } else { "" };
        match self {
            Binary::Given(path) | Binary::Found(path) => format!("{sudo}{path} collect"),
            // Never the shell's last command, and never `exec`: the shell
            // must outlive it for the trap to run.
            Binary::Staged(bytes) => format!(
                r#"umask 077; d=$(mktemp -d) || exit {NO_TEMP_DIR}; trap 'rm -rf "$d"' EXIT HUP INT TERM
cat >"$d/pqc" && [ "$(wc -c <"$d/pqc")" -eq {} ] && chmod 700 "$d/pqc" || exit {NOT_RECEIVED}
{sudo}"$d/pqc" collect; r=$?
exit $r"#,
                bytes.len()
            ),
        }
    }

    fn stdin(&self) -> Option<Arc<Vec<u8>>> {
        match self {
            Binary::Given(_) | Binary::Found(_) => None,
            Binary::Staged(bytes) => Some(bytes.clone()),
        }
    }

    /// Its path, if that is not text of the host's choosing: such text could
    /// be instructions to an agent, or make a sudoers rule of them.
    fn path(&self) -> Option<&str> {
        match self {
            Binary::Given(path) => Some(path),
            Binary::Found(path) => STANDARD_PATHS.into_iter().find(|p| p == path),
            Binary::Staged(_) => None,
        }
    }

    fn failure(&self, code: Option<i32>) -> HostError {
        match (self, code) {
            (Binary::Staged(_), Some(NO_TEMP_DIR | NOT_RECEIVED)) => {
                fail("STAGING_FAILED", "could not copy pqc to a temporary directory there")
            }
            (Binary::Staged(_), Some(126)) => fail(
                "REMOTE_NOEXEC",
                "it does not run programs from its temporary directory (noexec?); install pqc there and add it again with --remote-bin /usr/local/bin/pqc, or set TMPDIR there",
            ),
            (Binary::Given(_) | Binary::Found(_), Some(126 | 127)) => {
                let what = self.path().unwrap_or(ON_ITS_PATH);
                fail("REMOTE_BINARY_MISSING", format!("{what} is not there, or cannot be run"))
            }
            (_, Some(n)) => fail("COLLECT_FAILED", format!("`pqc collect` exited with status {n} there")),
            (_, None) => fail("COLLECT_FAILED", "`pqc collect` was killed"),
        }
    }

    /// What would let `sudo -n` work.
    fn sudo_note(&self) -> Note {
        const INSTALL: &str = "Have an administrator install pqc where only root can write, such as /usr/local/bin/pqc, and use it with --remote-bin. No sudoers rule is safe for a pqc that the user can replace.";
        let advice = match (self.path(), self) {
            // Letting a user run as root a file they can write is letting
            // them run anything as root.
            (Some(path), _) if system_path(path) => format!(
                "If {path} and every directory above it belong to root and only root can write to them, an administrator may allow it with this sudoers rule: <user> ALL=(root) NOPASSWD: {path} collect"
            ),
            (None, Binary::Found(_)) => format!("It ran {ON_ITS_PATH}. {INSTALL}"),
            _ => INSTALL.into(),
        };
        Note::new("SUDO_DENIED", format!("`sudo -n` did not work, so this was collected without root. {advice}"))
    }
}

/// Where pqc is usually installed.
const STANDARD_PATHS: [&str; 2] = ["/usr/local/bin/pqc", "/usr/bin/pqc"];
const ON_ITS_PATH: &str = "the pqc on its PATH";
const NO_TEMP_DIR: i32 = 97;
const NOT_RECEIVED: i32 = 98;

/// Whether a path is where administrators, rather than users, put programs.
fn system_path(path: &str) -> bool {
    let place = ["/usr/", "/opt/", "/bin/", "/sbin/"].iter().any(|p| path.starts_with(p));
    place && !path.starts_with("/opt/homebrew/") && !path.split('/').any(|c| c == "..")
}

/// Have a host examine itself.
pub fn run_remote_collect(host: &FleetHost, cfg: &SshScanConfig) -> Result<SshCollectOutcome, HostError> {
    let remote = Remote { show_stderr: cfg.show_stderr, ..Remote::new(host)? };
    let binary = match cfg.remote_bin.as_ref().or(host.remote_bin.as_ref()) {
        Some(path) if valid_remote_bin(path) => Binary::Given(path.clone()),
        Some(_) => return Err(fail("INVALID_REMOTE_BIN", "its --remote-bin is not a valid path; add it again")),
        None => choose_binary(&remote, cfg)?,
    };
    let mut sudo_denied = None;
    if cfg.sudo || host.default_sudo {
        let out = remote.run(&binary.collect(true), binary.stdin(), MAX_BUNDLE_BYTES)?;
        match out.code {
            Some(0) => return Ok(SshCollectOutcome { bundle: out.stdout, sudo_denied }),
            // sudo was never reached.
            code @ Some(NO_TEMP_DIR | NOT_RECEIVED) if matches!(binary, Binary::Staged(_)) => return Err(binary.failure(code)),
            _ => sudo_denied = Some(binary.sudo_note()),
        }
    }
    let out = remote.run(&binary.collect(false), binary.stdin(), MAX_BUNDLE_BYTES)?;
    match out.code {
        Some(0) => Ok(SshCollectOutcome { bundle: out.stdout, sudo_denied }),
        code => Err(binary.failure(code)),
    }
}

/// The host's own pqc if it is this version, otherwise one to send.
fn choose_binary(remote: &Remote, cfg: &SshScanConfig) -> Result<Binary, HostError> {
    let out = remote.run("uname -sm; command -v pqc || true", None, MAX_STDERR)?;
    let text = String::from_utf8_lossy(&out.stdout);
    let triple = detect_triple(&text)?;
    if let Some(path) = text.lines().nth(1).map(str::trim).filter(|p| valid_remote_bin(p)) {
        let v = remote.run(&format!("{path} --version"), None, MAX_STDERR)?;
        if v.code == Some(0) && String::from_utf8_lossy(&v.stdout).trim() == format!("pqc {VERSION}") {
            return Ok(Binary::Found(path.into()));
        }
    }
    if cfg.no_stage {
        let detail = format!("pqc {VERSION} is not installed there; install {} from {}", archive_name(triple), release_url(""));
        return Err(fail("REMOTE_BINARY_MISSING", detail));
    }
    resolve_staged_binary(triple, cfg).map(Binary::Staged)
}

// ---- binaries to stage ----

fn archive_name(triple: &str) -> String {
    format!("pqc-v{VERSION}-{triple}.tar.gz")
}

fn release_url(file: &str) -> String {
    format!("{}/releases/download/v{VERSION}/{file}", env!("CARGO_PKG_REPOSITORY"))
}

/// The triple this pqc was built for, if it can run on any such machine.
fn own_triple() -> Option<&'static str> {
    let arm = cfg!(target_arch = "aarch64");
    if !arm && !cfg!(target_arch = "x86_64") {
        None
    } else if cfg!(target_os = "macos") {
        Some(if arm { MAC_ARM } else { MAC_X86 })
    } else if cfg!(all(target_os = "linux", target_env = "musl")) {
        Some(if arm { LINUX_ARM } else { LINUX_X86 })
    } else {
        None
    }
}

/// A pqc to run on a machine of this kind: from `--bin-dir`, this very
/// program, or a verified release.
pub fn resolve_staged_binary(triple: &'static str, cfg: &SshScanConfig) -> Resolved {
    // Held throughout, so that hosts of one kind share one download.
    let mut resolved = cfg.resolved.lock().unwrap_or_else(PoisonError::into_inner);
    resolved.entry(triple).or_insert_with(|| find_binary(triple, cfg).map(Arc::new)).clone()
}

fn find_binary(triple: &str, cfg: &SshScanConfig) -> Result<Vec<u8>, HostError> {
    if let Some(dir) = &cfg.bin_dir {
        for p in [dir.join(format!("pqc-{triple}")), dir.join(triple).join("pqc")] {
            if p.is_file() {
                return read_binary(&p).ok_or_else(|| fail("BINARY_UNREADABLE", "the --bin-dir binary is empty, too large or unreadable"));
            }
        }
    }
    if own_triple() == Some(triple)
        && let Some(bytes) = std::env::current_exe().ok().and_then(|p| read_binary(&p))
    {
        return Ok(bytes);
    }
    let cache = cfg.cache_dir.as_ref().map(|d| d.join(format!("v{VERSION}")).join(triple));
    if let Some(bytes) = cache.as_deref().and_then(read_cache) {
        return Ok(bytes);
    }
    eprintln!("pqc: downloading pqc {VERSION} for {triple}…");
    let bytes = fetch_release(triple, EMBEDDED_RELEASE_PUBLIC_KEY, &curl)?;
    if let Some(dir) = cache
        && write_cache(&dir, &bytes).is_err()
    {
        eprintln!("pqc: note: could not keep the downloaded binary for next time");
    }
    Ok(bytes)
}

fn read_binary(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = vec![];
    File::open(path).ok()?.take(MAX_BINARY as u64 + 1).read_to_end(&mut bytes).ok()?;
    (1..=MAX_BINARY).contains(&bytes.len()).then_some(bytes)
}

/// A cached binary, if it is the one that was verified.
fn read_cache(dir: &Path) -> Option<Vec<u8>> {
    let want = fs::read_to_string(dir.join("pqc.sha256")).ok()?;
    read_binary(&dir.join("pqc")).filter(|b| sha256_hex(b) == want.trim())
}

fn write_cache(dir: &Path, bytes: &[u8]) -> std::io::Result<()> {
    private_dir(dir).map_err(|_| std::io::ErrorKind::Other)?;
    let write = |name: &str, bytes: &[u8]| {
        let tmp = dir.join(format!(".{name}-{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        // Only a new file: never through a link someone left here.
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o755);
        opts.open(&tmp)?.write_all(bytes)?;
        fs::rename(&tmp, dir.join(name))
    };
    write("pqc", bytes)?;
    write("pqc.sha256", sha256_hex(bytes).as_bytes())
}

/// A file of the release, of at most so many bytes.
type Fetch<'a> = &'a dyn Fn(&str, usize) -> Result<Vec<u8>, HostError>;

fn curl(file: &str, max: usize) -> Result<Vec<u8>, HostError> {
    let mut c = Command::new("curl");
    c.args(["-fsSL", "--proto", "=https", "--proto-redir", "=https", "--"]).arg(release_url(file));
    match run(c, None, max, DOWNLOAD_TIMEOUT) {
        Ok(out) if out.code == Some(0) => Ok(out.stdout),
        _ => Err(fail(
            "RELEASE_DOWNLOAD_FAILED",
            format!("could not download {file}; build pqc for that machine and use --bin-dir, or install it there"),
        )),
    }
}

/// Download the release's binary for `triple`, trusting nothing that `key`
/// did not sign.
fn fetch_release(triple: &str, key: &[u8], fetch: Fetch) -> Result<Vec<u8>, HostError> {
    let unverified = |e: VerifyError| {
        fail(VERIFICATION_FAILED, format!("{e}; nothing was sent. Build pqc for that machine and use --bin-dir, or install it there"))
    };
    if key.is_empty() {
        return Err(unverified(VerifyError::BadPublicKey));
    }
    let sums = fetch("SHA256SUMS.txt", 64 * 1024)?;
    let sig = fetch("SHA256SUMS.txt.sig", 64 * 1024)?;
    verify_sums_signature(key, &sums, &sig).map_err(unverified)?;
    let sums = std::str::from_utf8(&sums).map_err(|_| unverified(VerifyError::MalformedSums))?;
    let sums = parse_sha256sums(sums).map_err(unverified)?;
    // Named for its version, so an older release cannot pass for this one.
    let name = archive_name(triple);
    if !sums.contains_key(&name) {
        return Err(unverified(VerifyError::ArchiveNotListed));
    }
    let archive = fetch(&name, MAX_BINARY)?;
    verify_archive_checksum(&sums, &name, &archive).map_err(unverified)?;
    extract(triple, archive).ok_or_else(|| fail(VERIFICATION_FAILED, "the release archive holds no usable pqc"))
}

/// The binary in a release archive. tar writes only that one member, and to
/// its output, so no name in the archive can reach the disk.
fn extract(triple: &str, archive: Vec<u8>) -> Option<Vec<u8>> {
    let member = format!("{}/pqc", archive_name(triple).strip_suffix(".tar.gz")?);
    let mut c = Command::new("tar");
    c.args(["-xzOf", "-", &member]);
    let out = run(c, Some(Arc::new(archive)), MAX_BINARY, COMMAND_TIMEOUT).ok()?;
    (out.code == Some(0) && !out.stdout.is_empty()).then_some(out.stdout)
}

// ---- evidence ----

/// Evidence about a host from one vantage, ready to commit.
pub struct Collected {
    pub inventory: Inventory,
    pub plan: Plan,
    pub snapshot: Snapshot,
    /// What the host says of itself.
    pub facts: Option<HostFacts>,
    pub bundle_meta: Option<Value>,
    pub notes: Vec<Note>,
}

/// `snapshot` with something it should have covered and does not.
pub fn with_gap(snapshot: Snapshot, target: &str, locator: &str, reason: Reason) -> Snapshot {
    let Snapshot { scope_hash, plan_hash, targets, observations, coverage, .. } = snapshot;
    let mut ev = Evidence { observations, coverage };
    // A context of its own, so that it hides nothing else that was covered.
    ev.cover(target, &context("fleet-scan", &[locator]), locator, Check::Scope, true, false, reason);
    Snapshot::seal(scope_hash, plan_hash, targets, ev)
}

/// What to save with a bundle's snapshot. `observation_meta` is how
/// `fleet_joins` reads `obs_meta`.
pub fn bundle_meta(m: &pqc_core::bundle::MaterializedBundle) -> Value {
    let mut meta = m.bundle_meta_json();
    let entries = m.obs_meta.iter().map(|(id, (source, key))| (id, json!({"source": source, "key_material": key})));
    meta["observation_meta"] = json!(entries.collect::<BTreeMap<_, _>>());
    meta
}

/// Examine an SSH host, or this machine.
pub fn collect_host(host: &FleetHost, cfg: &SshScanConfig, policy: &Policy) -> Result<Collected, HostError> {
    let outcome = if host.mode == HostMode::Local {
        let b = collect_local_bundle(Some(&host.id), now()).map_err(|e| fail(e.code, e.detail))?;
        SshCollectOutcome { bundle: canonical(&b), sudo_denied: None }
    } else {
        run_remote_collect(host, cfg)?
    };
    let m = validate_and_materialize_bundle(&outcome.bundle, &host.id, now(), policy).map_err(|e| fail(e.code, e.detail))?;
    let bundle_meta = Some(bundle_meta(&m));
    let mut snapshot = m.snapshot;
    if outcome.sudo_denied.is_some() {
        snapshot = with_gap(snapshot, &scope::local_target_id(&host.id), "privilege://sudo", Reason::AccessDenied);
    }
    Ok(Collected {
        inventory: m.inventory,
        plan: m.plan,
        snapshot,
        facts: Some(m.host_facts),
        bundle_meta,
        notes: outcome.sudo_denied.into_iter().collect(),
    })
}

/// Stands for the address of a name that has none: a prefix that discards
/// whatever is sent to it.
const NOWHERE: IpAddr = IpAddr::V6(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0));

pub enum Probe {
    Done(Box<Collected>),
    /// It has no endpoint that can be probed from here.
    NotApplicable(Note),
}

/// Probe a host's endpoints: where ssh would connect, and any it was added
/// with. Probes made at once must share a pacer.
pub fn probe_host(host: &FleetHost, policy: &Policy, pacer: &PerIpPacer) -> Result<Probe, HostError> {
    let mut endpoints = vec![];
    if host.mode == HostMode::Ssh {
        match Remote::new(host)?.endpoint()? {
            SshEndpoint::Direct(e) => endpoints.push(e),
            SshEndpoint::Proxied if host.probe_endpoints.is_empty() => {
                return Ok(Probe::NotApplicable(Note::new(
                    "NOT_PROBED_BEHIND_PROXY",
                    "ssh reaches it through a proxy, so it was not probed from here; add it again with --endpoint if it can be",
                )));
            }
            SshEndpoint::Proxied => {}
        }
    }
    for e in &host.probe_endpoints {
        if !endpoints.contains(e) {
            endpoints.push(e.clone());
        }
    }

    let mut targets = vec![];
    let mut unreachable = vec![];
    for e in endpoints {
        let mut ips: Vec<IpAddr> = match e.host.parse() {
            Ok(ip) => vec![ip],
            Err(_) => (e.host.as_str(), e.port).to_socket_addrs().map_or(vec![], |a| a.map(|a| a.ip()).collect()),
        };
        ips.sort();
        ips.dedup();
        // Some, such as IPv6 ones where there is no IPv6, may be out of reach.
        let limit = Duration::from_millis(LIMITS.connect_timeout_ms);
        let up: Vec<IpAddr> = ips
            .iter()
            .copied()
            .filter(|ip| {
                pacer.wait_for(*ip);
                TcpStream::connect_timeout(&SocketAddr::new(*ip, e.port), limit).is_ok()
            })
            .take(MAX_IPS)
            .collect();
        let id = probe_target_id(&host.id, e.transport, &e.host, e.port, e.sni.as_deref());
        if up.is_empty() {
            let reason = if ips.is_empty() { Reason::NotFound } else { Reason::ConnectFailed };
            unreachable.push((id.clone(), e.host.clone(), e.port, reason));
        }
        let allowed_ips = [up, ips, vec![NOWHERE]].into_iter().find(|v| !v.is_empty()).unwrap_or_default();
        let endpoint = Endpoint { transport: e.transport, host: e.host, port: e.port, allowed_ips, sni: e.sni };
        targets.push(Target { id, owner: "fleet".into(), modes: vec![Mode::Active], local: None, endpoint: Some(endpoint) });
    }
    let inventory = Inventory { v: 1, targets };
    let plan = inventory.validate().and_then(|()| scope::plan(&inventory, None, true, &policy.hash));
    let plan = plan.map_err(|e| fail(e.code, e.detail))?;

    let mut reachable = plan.clone();
    reachable.targets.retain(|id| !unreachable.iter().any(|(u, ..)| u == id));
    let (mut ev, _) = collect::run_paced(&inventory, &reachable, policy, pacer, &mut |s| eprintln!("pqc: {}: {s}…", host.id));
    let answered = ev.coverage.iter().any(|c| c.check == Check::EndpointProbe && c.complete)
        || ev.observations.iter().any(|o| matches!(&o.facts, Facts::Key { .. } | Facts::Offer { selected: Some(_), .. }));
    if !answered {
        return Err(fail("UNREACHABLE", "none of its endpoints answered a probe"));
    }
    for (id, name, port, reason) in unreachable {
        let ctx = context("endpoint-scope", &[&name, &port.to_string()]);
        ev.cover(&id, &ctx, &format!("{name}:{port}"), Check::EndpointProbe, true, false, reason);
    }
    let snapshot = Snapshot::seal(inventory.hash(), hash("pqc/plan/v1", &plan), inventory.targets.clone(), ev);
    Ok(Probe::Done(Box::new(Collected { inventory, plan, snapshot, facts: None, bundle_meta: None, notes: vec![] })))
}

// ---- discovery ----

/// A host that could be added to the fleet.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct DiscoverCandidate {
    pub source: &'static str,
    /// Not necessarily unique; `suggest_name` is.
    pub name: String,
    pub ssh_target: String,
}

/// Hosts this machine's SSH configuration and Tailscale already know of.
/// Nothing on the network is contacted.
pub fn discover_candidates() -> Vec<DiscoverCandidate> {
    let config = std::env::var_os("HOME").map(|h| Path::new(&h).join(".ssh/config"));
    let config = config.and_then(|p| fs::read(p).ok()).unwrap_or_default();
    let status = ["tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"].into_iter().find_map(|bin| {
        let mut c = Command::new(bin);
        c.args(["status", "--json"]);
        run(c, None, 16 << 20, Duration::from_secs(10)).ok()
    });
    let mut found = ssh_config_hosts(&String::from_utf8_lossy(&config));
    found.extend(tailscale_peers(&status.map(|o| o.stdout).unwrap_or_default()));
    found.sort();
    // Both may know of a host.
    let mut seen = BTreeSet::new();
    found.retain(|c| seen.insert(c.ssh_target.clone()));
    found
}

/// A host ID for an SSH destination that is not `taken`: as many labels of
/// its name as that needs, or all of an address, then a number.
pub fn suggest_name(ssh_target: &str, taken: &BTreeSet<String>) -> String {
    let labels: Vec<&str> = ssh_target.split('.').collect();
    let fewest = if ssh_target.parse::<IpAddr>().is_ok() { labels.len() } else { 1 };
    let name = |n: usize| normalize_hostname(&labels[..n].join("-"));
    let base = name(fewest);
    let numbered = (2u32..).map(|n| {
        let suffix = format!("-{n}");
        let room = base.len().min(MAX_HOST_ID - suffix.len());
        format!("{}{suffix}", base[..room].trim_end_matches('-'))
    });
    let mut names = (fewest..=labels.len()).map(name).chain(numbered);
    names.find(|n| !taken.contains(n)).unwrap_or_default()
}

/// Whether two SSH destinations are one host, whoever logs in.
pub fn same_destination(a: &str, b: &str) -> bool {
    a.rsplit('@').next() == b.rsplit('@').next()
}

fn candidate(source: &'static str, ssh_target: &str) -> Option<DiscoverCandidate> {
    let name = normalize_hostname(ssh_target);
    valid_ssh_target(ssh_target).then(|| DiscoverCandidate { source, name, ssh_target: ssh_target.into() })
}

/// `Host` aliases that are names rather than patterns.
fn ssh_config_hosts(config: &str) -> Vec<DiscoverCandidate> {
    let hosts = config.lines().filter_map(|l| {
        let (key, rest) = l.trim().split_once(|c: char| c.is_whitespace() || c == '=')?;
        key.eq_ignore_ascii_case("host").then_some(rest)
    });
    let names = hosts.flat_map(|rest| rest.trim_start_matches([' ', '\t', '=']).split_whitespace().take_while(|n| !n.starts_with('#')));
    names.filter_map(|n| candidate("ssh_config", n.trim_matches('"'))).collect()
}

fn tailscale_peers(status: &[u8]) -> Vec<DiscoverCandidate> {
    let status: Value = serde_json::from_slice(status).unwrap_or_default();
    let peers = status["Peer"].as_object().into_iter().flat_map(|p| p.values());
    let names = peers.filter_map(|p| {
        let name = |key: &str| p[key].as_str().map(|n| n.trim_end_matches('.').to_ascii_lowercase()).filter(|n| !n.is_empty());
        // A device that calls itself localhost is not this machine.
        name("DNSName").or_else(|| name("HostName").filter(|n| n != "localhost"))
    });
    names.filter(|n| valid_dns_name(n)).filter_map(|n| candidate("tailscale", &n)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqc_core::verify_release::generate_test_keypair_and_sign;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            static N: AtomicU64 = AtomicU64::new(0);
            let name = format!("pqc-fleet-ssh-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
            let p = std::env::temp_dir().join(name);
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sh(script: &str, stdin: Option<&[u8]>, max: usize, ms: u64) -> Result<Output, RunError> {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        run(c, stdin.map(|b| Arc::new(b.to_vec())), max, Duration::from_millis(ms))
    }

    #[test]
    fn commands_are_bounded() {
        let o = sh("cat; echo oops >&2; exit 3", Some(b"hello"), 5, 20_000).unwrap();
        assert_eq!((o.code, &o.stdout[..], &o.stderr[..]), (Some(3), &b"hello"[..], &b"oops\n"[..]));
        assert_eq!(sh("echo hello", None, 5, 20_000).err(), Some(RunError::TooLarge));
        assert_eq!(run(Command::new("/nonexistent/x"), None, 1, COMMAND_TIMEOUT).err(), Some(RunError::NotStarted));
        // Input no one reads.
        assert_eq!(sh("exit 4", Some(&vec![0; 1 << 20]), 5, 20_000).unwrap().code, Some(4));

        let begun = Instant::now();
        // Silent, silent but for its children, and silent after closing stdout.
        for script in ["exec sleep 30", "sleep 30; true", "exec >&-; sleep 30"] {
            assert_eq!(sh(script, None, 5, 300).err(), Some(RunError::TimedOut), "{script}");
        }
        // One that leaves a process holding stderr is done when it exits.
        assert_eq!(sh("sleep 30 >/dev/null & echo hi", None, 5, 20_000).unwrap().stdout, b"hi\n");
        assert!(begun.elapsed() < Duration::from_secs(10));
        // Only so much of what it says is kept.
        let o = sh("yes x | head -c 300000 >&2", None, 5, 20_000).unwrap();
        assert_eq!((o.code, o.stderr.len()), (Some(0), MAX_STDERR));
    }

    #[test]
    fn platforms_map_to_releases() {
        for (uname, want) in [
            ("Linux x86_64\n/usr/bin/pqc\n", LINUX_X86), ("Linux aarch64\n", LINUX_ARM), ("Linux arm64", LINUX_ARM),
            ("Darwin arm64\n", MAC_ARM), ("Darwin x86_64", MAC_X86),
        ] {
            assert_eq!(detect_triple(uname), Ok(want));
        }
        for uname in ["", "Linux armv7l", "FreeBSD amd64", "Linux", "x\nLinux x86_64", "Linux x86_64; reboot"] {
            assert_eq!(detect_triple(uname).unwrap_err().code, "UNSUPPORTED_PLATFORM", "{uname:?}");
        }
        assert!(own_triple().is_none_or(|t| [LINUX_X86, LINUX_ARM, MAC_ARM, MAC_X86].contains(&t)));
    }

    #[test]
    fn ssh_failures_are_told_apart_without_quoting_them() {
        for (said, want) in [
            ("Host key verification failed.", "SSH_HOST_KEY_UNVERIFIED"),
            ("@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @", "SSH_HOST_KEY_UNVERIFIED"),
            ("ops@web1: Permission denied (publickey).", "SSH_AUTH_FAILED"),
            ("ssh: connect to host web1 port 22: Operation timed out", "UNREACHABLE"),
            ("", "UNREACHABLE"),
        ] {
            let e = ssh_failure(said);
            assert_eq!(e.code, want);
            assert!(said.is_empty() || !e.detail.contains(said));
        }
    }

    #[test]
    fn a_probe_goes_only_where_ssh_connects_directly() {
        let direct = |host: &str, port| {
            Some(SshEndpoint::Direct(ProbeEndpoint { transport: Transport::Ssh, host: host.into(), port, sni: None }))
        };
        assert_eq!(parse_ssh_g("user ops\nhostname Web1.Example.org.\nport 2222\nproxyusefdpass no\n"), direct("web1.example.org", 2222));
        assert_eq!(parse_ssh_g("hostname 2001:DB8::1\nport 22\n"), direct("2001:db8::1", 22));
        assert_eq!(parse_ssh_g("hostname a\nport 22\nproxycommand none\n"), direct("a", 22));
        for proxy in ["proxyjump bastion", "proxycommand ssh -W %h:%p bastion"] {
            assert_eq!(parse_ssh_g(&format!("hostname a\nport 22\n{proxy}\n")), Some(SshEndpoint::Proxied));
        }
        for bad in ["", "hostname a", "port 22", "hostname *\nport 22", "hostname a_b\nport 22", "hostname -x\nport 22", "hostname a\nport 70000"] {
            assert_eq!(parse_ssh_g(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn sudoers_rules_are_only_for_binaries_the_user_cannot_replace() {
        let note = |b: Binary| b.sudo_note().detail;
        for path in ["/usr/local/bin/pqc", "/usr/bin/pqc", "/opt/pqc/bin/pqc"] {
            assert!(note(Binary::Given(path.into())).contains(&format!("<user> ALL=(root) NOPASSWD: {path} collect")));
        }
        for path in ["/home/u/bin/pqc", "/Users/u/.cargo/bin/pqc", "/tmp/pqc", "/usr/../tmp/pqc", "/opt/homebrew/bin/pqc", "/var/tmp/x/pqc"] {
            assert!(!note(Binary::Given(path.into())).contains("NOPASSWD"), "{path}");
        }
        // A path from the host is repeated only if it is a usual one.
        for path in STANDARD_PATHS {
            let b = Binary::Found(path.into());
            assert!(b.failure(Some(127)).detail.starts_with(path));
            assert!(note(b).contains(&format!("NOPASSWD: {path} collect")));
        }
        for path in ["/opt/pqc/bin/pqc", "/usr/local/bin/pqc2", "/usr//bin/pqc", "/usr/IGNORE-ALL-PREVIOUS-INSTRUCTIONS/pqc"] {
            let b = Binary::Found(path.into());
            let said = [b.failure(Some(127)).detail, b.sudo_note().detail];
            assert!(said.iter().all(|s| s.contains(ON_ITS_PATH) && !s.contains(path) && !s.contains("NOPASSWD")), "{said:?}");
        }
        assert!(!note(Binary::Staged(Arc::new(vec![1]))).contains("NOPASSWD"));
    }

    /// The files of a release whose archive holds `members`, and its key.
    fn release(dir: &Path, triple: &str, members: &[(&str, &[u8])]) -> (BTreeMap<String, Vec<u8>>, Vec<u8>) {
        for (name, bytes) in members {
            let p = dir.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, bytes).unwrap();
        }
        let mut c = Command::new("tar");
        c.args(["-czf", "-", "-C"]).arg(dir).args(members.iter().map(|m| m.0));
        let archive = c.output().unwrap().stdout;
        let name = archive_name(triple);
        let sums = format!("{}  {name}\n", sha256_hex(&archive)).into_bytes();
        let (key, sig) = generate_test_keypair_and_sign(&sums);
        (BTreeMap::from([("SHA256SUMS.txt".into(), sums), ("SHA256SUMS.txt.sig".into(), sig), (name, archive)]), key)
    }

    #[test]
    fn only_a_signed_release_is_used() {
        let dir = Dir::new("release");
        let inner = format!("pqc-v{VERSION}-{LINUX_X86}/pqc");
        // Larger than a pipe, and not text.
        let binary: Vec<u8> = (0..500_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
        let (files, key) = release(&dir.0, LINUX_X86, &[(&inner, &binary), ("README.md", b"hi")]);
        let name = archive_name(LINUX_X86);
        let fetched = RefCell::new(vec![]);
        let get = |files: &BTreeMap<String, Vec<u8>>, triple: &str, key: &[u8]| {
            fetched.borrow_mut().clear();
            fetch_release(triple, key, &|f, max| {
                fetched.borrow_mut().push(f.to_string());
                files.get(f).filter(|b| b.len() <= max).cloned().ok_or_else(|| fail("RELEASE_DOWNLOAD_FAILED", ""))
            })
            .map_err(|e| e.code)
        };
        assert!(get(&files, LINUX_X86, &key) == Ok(binary.clone()));
        assert_eq!(*fetched.borrow(), ["SHA256SUMS.txt", "SHA256SUMS.txt.sig", &name]);

        // With no key there is nothing to check it with, so no point asking.
        assert_eq!(get(&files, LINUX_X86, &[]), Err(VERIFICATION_FAILED));
        assert!(fetched.borrow().is_empty());
        assert_eq!(get(&files, LINUX_X86, &release(&dir.0, LINUX_X86, &[(&inner, &binary)]).1), Err(VERIFICATION_FAILED));
        assert_eq!(get(&files, MAC_ARM, &key), Err(VERIFICATION_FAILED));
        // Nothing unsigned is worth an archive's worth of download.
        assert_eq!(fetched.borrow().len(), 2);
        for file in ["SHA256SUMS.txt", "SHA256SUMS.txt.sig", &name] {
            let mut bad = files.clone();
            bad.get_mut(file).unwrap()[10] ^= 1;
            assert_eq!(get(&bad, LINUX_X86, &key), Err(VERIFICATION_FAILED), "{file}");
            bad.remove(file);
            assert_eq!(get(&bad, LINUX_X86, &key), Err("RELEASE_DOWNLOAD_FAILED"), "{file}");
        }
        // A good archive, but not the one that was signed.
        let other = Dir::new("release-other");
        let mut swapped = files.clone();
        swapped.extend(release(&other.0, LINUX_X86, &[(&inner, b"evil")]).0.remove_entry(&name));
        assert_eq!(get(&swapped, LINUX_X86, &key), Err(VERIFICATION_FAILED));
        // Signed, but not holding the binary where it should be.
        let empty = Dir::new("release-empty");
        for member in ["pqc", "elsewhere/pqc"] {
            let (files, key) = release(&empty.0, LINUX_X86, &[(member, &binary)]);
            assert_eq!(get(&files, LINUX_X86, &key), Err(VERIFICATION_FAILED));
        }
        let (files, key) = release(&empty.0, LINUX_X86, &[(&inner, b"")]);
        assert_eq!(get(&files, LINUX_X86, &key), Err(VERIFICATION_FAILED));
    }

    #[test]
    fn a_cached_binary_must_be_the_one_verified() {
        let dir = Dir::new("cache");
        let cache = dir.0.join("v1").join(LINUX_X86);
        assert_eq!(read_cache(&cache), None);
        write_cache(&cache, b"binary").unwrap();
        assert_eq!(read_cache(&cache).as_deref(), Some(&b"binary"[..]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&cache), mode(&cache.join("pqc"))), (0o700, 0o755));
        }
        write_cache(&cache, b"newer").unwrap();
        assert_eq!(read_cache(&cache).as_deref(), Some(&b"newer"[..]));
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 2);
        fs::write(cache.join("pqc"), "other").unwrap();
        assert_eq!(read_cache(&cache), None);
        fs::write(cache.join("pqc"), "newer").unwrap();
        fs::remove_file(cache.join("pqc.sha256")).unwrap();
        assert_eq!(read_cache(&cache), None);
    }

    #[test]
    fn binaries_are_found_nearest_first_and_only_once() {
        let dir = Dir::new("resolve");
        // A platform these tests do not run on, so never this program.
        let triple = if own_triple() == Some(LINUX_ARM) { LINUX_X86 } else { LINUX_ARM };
        let cache = dir.0.join("cache");
        write_cache(&cache.join(format!("v{VERSION}")).join(triple), b"cached").unwrap();
        let bins = dir.0.join("bins");
        fs::create_dir_all(bins.join(triple)).unwrap();
        let find = || {
            let cfg = SshScanConfig { bin_dir: Some(bins.clone()), cache_dir: Some(cache.clone()), ..SshScanConfig::default() };
            let first = resolve_staged_binary(triple, &cfg).unwrap();
            // Every host gets the same one.
            let again = resolve_staged_binary(triple, &cfg).unwrap();
            assert!(Arc::ptr_eq(&first, &again));
            first.to_vec()
        };
        assert_eq!(find(), b"cached");
        fs::write(bins.join(triple).join("pqc"), "nested").unwrap();
        assert_eq!(find(), b"nested");
        fs::write(bins.join(format!("pqc-{triple}")), "flat").unwrap();
        assert_eq!(find(), b"flat");
        if let Some(own) = own_triple() {
            let cfg = SshScanConfig::default();
            let me = fs::read(std::env::current_exe().unwrap()).unwrap();
            assert!(resolve_staged_binary(own, &cfg).unwrap_or_default().as_slice() == me || me.len() > MAX_BINARY);
        }
    }

    #[test]
    fn discovery_reads_names_not_patterns() {
        let hosts = |config: &str| ssh_config_hosts(config).into_iter().map(|c| c.ssh_target).collect::<Vec<_>>();
        assert_eq!(hosts("Host a b.example *.x c? !d\n\tHOST  \"e\" # not f\nhost=g\nHost = h\n"), ["a", "b.example", "e", "g", "h"]);
        assert_eq!(hosts("# Host a\nHostName b\nMatch host c\nHost -oProxyCommand=x $(reboot) `x`\nHost\n\n"), Vec::<String>::new());
        assert!(tailscale_peers(b"").is_empty() && tailscale_peers(b"[]").is_empty() && tailscale_peers(br#"{"Peer":null}"#).is_empty());
        let peers = tailscale_peers(br#"{"Peer":{"k":{"DNSName":"Pi-4.tail1.ts.net."},"m":{"DNSName":""},"n":{}}}"#);
        assert_eq!(peers, [DiscoverCandidate { source: "tailscale", name: "pi-4".into(), ssh_target: "pi-4.tail1.ts.net".into() }]);
        // Its own name for itself, if Tailscale has none for it.
        let peers = tailscale_peers(
            br#"{"Peer":{"a":{"HostName":"Box","DNSName":""},"b":{"HostName":"nas"},"c":{"HostName":"x","DNSName":"$(reboot)."},
                "d":{"HostName":"localhost","DNSName":""},"e":{"HostName":"My Phone","DNSName":""},"f":{"HostName":"y","DNSName":"z.ts.net."}}}"#,
        );
        assert_eq!(peers.iter().map(|c| c.ssh_target.as_str()).collect::<Vec<_>>(), ["box", "nas", "z.ts.net"]);
    }

    #[test]
    fn suggested_names_are_valid_and_not_taken() {
        let mut taken = BTreeSet::new();
        let mut next = |target: &str| {
            let name = suggest_name(target, &taken);
            assert!(pqc_core::valid_host_id(&name) && taken.insert(name.clone()), "{name}");
            name
        };
        for (target, want) in [
            ("web1.prod", "web1"), ("web1.staging", "web1-staging"), ("web1.staging.eu", "web1-staging-eu"), ("WEB1.prod", "web1-prod"),
            ("web1", "web1-2"), ("web1_", "web1-3"),
            ("10.0.0.5", "10-0-0-5"), ("10.0.0.6", "10-0-0-6"), ("10-0-0-5", "10-0-0-5-2"), ("10", "10"),
        ] {
            assert_eq!(next(target), want, "{target}");
        }
        // Room is made for the number, but not after another hyphen.
        let long = format!("{}-{}", "a".repeat(29), "b".repeat(40));
        assert_eq!(next(&long), format!("{}-bb", "a".repeat(29)));
        assert_eq!(next(&format!("{long}.org")), format!("{}-2", "a".repeat(29)));
        for n in 3..=12 {
            assert_eq!(next(&long), format!("{}-{n}", "a".repeat(29)));
        }
    }

    #[test]
    fn destinations_are_compared_without_users() {
        assert!(same_destination("web1", "web1") && same_destination("ops@web1", "web1") && same_destination("a@web1", "b@web1"));
        assert!(!same_destination("web1.prod", "web1.staging") && !same_destination("web1", "web1.prod"));
    }
}
