//! Maintainer tool: create the ML-DSA-87 release key and sign a release's
//! `SHA256SUMS.txt`. The format lives in `pqc_core::verify_release`.

use pqc_core::verify_release::{
    EMBEDDED_RELEASE_PUBLIC_KEY, generate_release_key, parse_sha256sums, sign_sums,
    verify_sums_signature,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "usage: pqc-release-sign COMMAND
  keygen --key FILE --pubkey FILE               create a signing key (PKCS#8 DER) and its raw public key
  sign   --key FILE --input SHA256SUMS.txt --output SHA256SUMS.txt.sig
  verify --input SHA256SUMS.txt --sig SHA256SUMS.txt.sig [--pubkey FILE]
                                                check a signature; without --pubkey, against the
                                                release key embedded in this build";

#[derive(Debug)]
enum Fail {
    Usage,
    Error(String),
}

impl From<String> for Fail {
    fn from(e: String) -> Fail {
        Fail::Error(e)
    }
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Usage) => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Error(e)) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(mut args: impl Iterator<Item = String>) -> Result<(), Fail> {
    let command = args.next().ok_or(Fail::Usage)?;
    let mut opts = BTreeMap::new();
    while let Some(name) = args.next() {
        let value = args.next().ok_or(Fail::Usage)?;
        if opts.insert(name, value).is_some() {
            return Err(Fail::Usage);
        }
    }
    let mut take = |name: &str| opts.remove(name).ok_or(Fail::Usage);
    match command.as_str() {
        "keygen" => {
            let (key, pubkey) = (take("--key")?, take("--pubkey")?);
            no_more(&opts)?;
            keygen(&key, &pubkey)
        }
        "sign" => {
            let (key, input, output) = (take("--key")?, take("--input")?, take("--output")?);
            no_more(&opts)?;
            sign(&key, &input, &output)
        }
        "verify" => {
            let (input, sig, pubkey) = (take("--input")?, take("--sig")?, take("--pubkey").ok());
            no_more(&opts)?;
            verify(&input, &sig, pubkey.as_deref())
        }
        _ => Err(Fail::Usage),
    }
}

fn no_more(opts: &BTreeMap<String, String>) -> Result<(), Fail> {
    if opts.is_empty() { Ok(()) } else { Err(Fail::Usage) }
}

fn keygen(key: &str, pubkey: &str) -> Result<(), Fail> {
    let (pkcs8, public) = generate_release_key()?;
    create_private(key, &pkcs8)?;
    if let Err(e) = create(fs::OpenOptions::new().write(true).create_new(true), pubkey, &public) {
        let _ = fs::remove_file(key);
        return Err(e);
    }
    Ok(())
}

fn sign(key: &str, input: &str, output: &str) -> Result<(), Fail> {
    let sums = read(input)?;
    check_manifest(input, &sums)?;
    let (public, sig) = sign_sums(&read(key)?, &sums).map_err(|e| format!("{key}: {e}"))?;
    verify_sums_signature(&public, &sums, &sig).map_err(|e| e.to_string())?;
    fs::write(output, sig).map_err(|e| format!("{output}: {e}"))?;
    Ok(())
}

fn verify(input: &str, sig: &str, pubkey: Option<&str>) -> Result<(), Fail> {
    let pubkey = pubkey.map(read).transpose()?.unwrap_or_else(|| EMBEDDED_RELEASE_PUBLIC_KEY.to_vec());
    let sums = read(input)?;
    verify_sums_signature(&pubkey, &sums, &read(sig)?).map_err(|e| e.to_string())?;
    check_manifest(input, &sums)
}

/// Clients reject a manifest they cannot parse, so never sign or pass one.
fn check_manifest(path: &str, sums: &[u8]) -> Result<(), Fail> {
    let text = std::str::from_utf8(sums).map_err(|e| format!("{path}: {e}"))?;
    parse_sha256sums(text).map_err(|e| format!("{path}: {e}"))?;
    Ok(())
}

fn read(path: &str) -> Result<Vec<u8>, Fail> {
    fs::read(path).map_err(|e| Fail::Error(format!("{path}: {e}")))
}

/// Create `path` readable only by its owner. Never replaces a file, so an
/// existing signing key cannot be lost.
fn create_private(path: &str, bytes: &[u8]) -> Result<(), Fail> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    create(&opts, path, bytes)
}

fn create(opts: &fs::OpenOptions, path: &str, bytes: &[u8]) -> Result<(), Fail> {
    opts.open(path)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
        .map_err(|e| Fail::Error(format!("{path}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqc_core::verify_release::ML_DSA_87_SIG_LEN;
    use std::path::PathBuf;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("pqc-release-sign-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            Dir(dir)
        }
        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_string()
        }
        /// Run with `@name` arguments resolved inside this directory.
        fn run(&self, line: &str) -> Result<(), Fail> {
            run(line.split_whitespace().map(|a| a.strip_prefix('@').map_or(a.to_string(), |n| self.path(n))))
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sums() -> String {
        format!("{}  pqc.tar.gz\n", "a".repeat(64))
    }

    #[test]
    fn keygen_sign_verify_round_trip() {
        let d = Dir::new("round-trip");
        d.run("keygen --key @key --pubkey @pub").unwrap();
        fs::write(d.path("sums"), sums()).unwrap();
        d.run("sign --key @key --input @sums --output @sig").unwrap();
        assert_eq!(fs::read(d.path("sig")).unwrap().len(), ML_DSA_87_SIG_LEN);
        d.run("verify --pubkey @pub --input @sums --sig @sig").unwrap();

        fs::write(d.path("sums"), sums().replace('a', "b")).unwrap();
        assert!(matches!(d.run("verify --pubkey @pub --input @sums --sig @sig"), Err(Fail::Error(_))));
    }

    #[test]
    fn verify_defaults_to_the_embedded_key() {
        let d = Dir::new("embedded");
        d.run("keygen --key @key --pubkey @pub").unwrap();
        fs::write(d.path("sums"), sums()).unwrap();
        d.run("sign --key @key --input @sums --output @sig").unwrap();
        assert!(matches!(d.run("verify --input @sums --sig @sig"), Err(Fail::Error(_))));
    }

    #[cfg(unix)]
    #[test]
    fn keygen_writes_a_private_key_once() {
        use std::os::unix::fs::PermissionsExt;
        let d = Dir::new("keygen");
        d.run("keygen --key @key --pubkey @pub").unwrap();
        assert_eq!(fs::metadata(d.path("key")).unwrap().permissions().mode() & 0o777, 0o600);

        let key = fs::read(d.path("key")).unwrap();
        assert!(matches!(d.run("keygen --key @key --pubkey @pub2"), Err(Fail::Error(_))));
        assert_eq!(fs::read(d.path("key")).unwrap(), key);
        assert!(!fs::exists(d.path("pub2")).unwrap());
    }

    #[test]
    fn sign_refuses_a_malformed_manifest_or_key() {
        let d = Dir::new("refuse");
        d.run("keygen --key @key --pubkey @pub").unwrap();
        fs::write(d.path("sums"), "not a manifest\n").unwrap();
        assert!(matches!(d.run("sign --key @key --input @sums --output @sig"), Err(Fail::Error(_))));
        fs::write(d.path("sums"), sums()).unwrap();
        assert!(matches!(d.run("sign --key @pub --input @sums --output @sig"), Err(Fail::Error(_))));
        assert!(!fs::exists(d.path("sig")).unwrap());
    }

    #[test]
    fn bad_usage_is_rejected() {
        let d = Dir::new("usage");
        for line in [
            "",
            "frobnicate",
            "keygen --key @key",
            "sign --key @key --input @sums",
            "sign --key @key --input @sums --output",
            "sign --key @key --key @key --input @sums --output @sig",
            "keygen --key @key --pubkey @pub --extra @x",
            "keygen --key @key --pubkey @pub stray",
        ] {
            assert!(matches!(d.run(line), Err(Fail::Usage)), "{line:?}");
        }
        assert!(!fs::exists(d.path("key")).unwrap());
    }
}
