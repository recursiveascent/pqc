use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=PQC_GIT_SHA");
    if let Ok(sha) = std::env::var("PQC_GIT_SHA") {
        let sha = sha.trim();
        if !sha.is_empty() {
            println!("cargo:rustc-env=PQC_GIT_SHA={sha}");
            return;
        }
    }
    for path in ["HEAD", "packed-refs"] {
        if let Some(p) = git(&["rev-parse", "--git-path", path])
            && Path::new(&p).exists()
        {
            println!("cargo:rerun-if-changed={p}");
        }
    }
    if let Some(sym) = git(&["symbolic-ref", "-q", "HEAD"])
        && let Some(p) = git(&["rev-parse", "--git-path", &sym])
    {
        let path = Path::new(&p);
        if path.exists() {
            println!("cargo:rerun-if-changed={p}");
        } else if let Some(dir) = path.parent().filter(|d| d.exists()) {
            println!("cargo:rerun-if-changed={}", dir.display());
        }
    }
    if let Some(sha) = git(&["rev-parse", "HEAD"]) {
        println!("cargo:rustc-env=PQC_GIT_SHA={sha}");
    }
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}
