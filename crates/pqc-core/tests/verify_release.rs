use pqc_core::sha256_hex;
use pqc_core::verify_release::{
    EMBEDDED_RELEASE_PUBLIC_KEY, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIG_LEN, VerifyError,
    frame_release_sums, generate_release_key, generate_test_keypair_and_sign, parse_sha256sums,
    sign_sums, verify_archive_checksum, verify_sums_signature,
};

#[test]
fn mldsa87_framed_signature_verifies_and_rejects_tampering() {
    let archive = b"fake-tar-gz-bytes";
    let archive_name = "pqc-v0.3.0-x86_64-unknown-linux-musl.tar.gz";
    let sums = format!("{}  {}\n", sha256_hex(archive), archive_name);

    let (pubkey, sig) = generate_test_keypair_and_sign(sums.as_bytes());
    assert_eq!(sig.len(), ML_DSA_87_SIG_LEN);
    assert_eq!(&frame_release_sums(sums.as_bytes())[..15], b"pqc-release-v1\n");

    // Valid signature & checksum pass
    verify_sums_signature(&pubkey, sums.as_bytes(), &sig).unwrap();
    let parsed = parse_sha256sums(&sums).unwrap();
    verify_archive_checksum(&parsed, archive_name, archive).unwrap();

    // Tampered SHA256SUMS fails
    let tampered = format!("{}  {}\n", "0".repeat(64), archive_name);
    assert!(matches!(
        verify_sums_signature(&pubkey, tampered.as_bytes(), &sig),
        Err(VerifyError::InvalidSignature)
    ));

    // Truncated signature fails before crypto verify
    assert!(matches!(
        verify_sums_signature(&pubkey, sums.as_bytes(), &sig[..100]),
        Err(VerifyError::BadSignatureLength)
    ));

    // Wrong archive bytes fail checksum
    assert!(matches!(
        verify_archive_checksum(&parsed, archive_name, b"corrupted"),
        Err(VerifyError::ChecksumMismatch)
    ));
}

/// Pins the wire format against aws-lc-rs directly, independent of our signer.
#[test]
fn signature_covers_exactly_the_domain_then_the_raw_sums() {
    use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    let pubkey = key.public_key().as_ref();
    let sums = b"any bytes\r\n\xff";
    let sign = |msg: &[u8]| {
        let mut sig = vec![0; ML_DSA_87_SIG_LEN];
        assert_eq!(key.sign(msg, &mut sig).unwrap(), ML_DSA_87_SIG_LEN);
        sig
    };

    let framed = sign(b"pqc-release-v1\nany bytes\r\n\xff");
    assert_eq!(verify_sums_signature(pubkey, sums, &framed), Ok(()));
    let unframed = sign(sums);
    assert_eq!(verify_sums_signature(pubkey, sums, &unframed), Err(VerifyError::InvalidSignature));
}

#[test]
fn wrong_key_and_altered_signature_are_rejected() {
    let sums = b"manifest";
    let (pubkey, sig) = generate_test_keypair_and_sign(sums);
    let (other, _) = generate_test_keypair_and_sign(sums);
    assert_eq!(verify_sums_signature(&other, sums, &sig), Err(VerifyError::InvalidSignature));

    let mut flipped = sig.clone();
    flipped[0] ^= 1;
    assert_eq!(verify_sums_signature(&pubkey, sums, &flipped), Err(VerifyError::InvalidSignature));

    let mut long = sig.clone();
    long.push(0);
    assert_eq!(verify_sums_signature(&pubkey, sums, &long), Err(VerifyError::BadSignatureLength));

    for bad in [&[][..], &pubkey[1..]] {
        assert_eq!(verify_sums_signature(bad, sums, &sig), Err(VerifyError::BadPublicKey));
    }
}

#[test]
fn generated_key_round_trips_through_pkcs8() {
    let (pkcs8, pubkey) = generate_release_key().unwrap();
    assert_eq!(pubkey.len(), ML_DSA_87_PUBLIC_KEY_LEN);
    let (signer, sig) = sign_sums(&pkcs8, b"manifest").unwrap();
    assert_eq!(signer, pubkey);
    assert_eq!(verify_sums_signature(&pubkey, b"manifest", &sig), Ok(()));
    assert!(sign_sums(b"not a key", b"manifest").is_err());
}

/// Until a release key is embedded, nothing may verify against the placeholder.
#[test]
fn embedded_key_is_a_real_key_or_a_placeholder_that_rejects_everything() {
    let (_, sig) = generate_test_keypair_and_sign(b"manifest");
    let expected = match EMBEDDED_RELEASE_PUBLIC_KEY.len() {
        0 => VerifyError::BadPublicKey,
        ML_DSA_87_PUBLIC_KEY_LEN => VerifyError::InvalidSignature,
        n => panic!("embedded release key has {n} bytes"),
    };
    assert_eq!(verify_sums_signature(EMBEDDED_RELEASE_PUBLIC_KEY, b"manifest", &sig), Err(expected));
}

#[test]
fn sums_parser_accepts_shasum_output_only() {
    let h = "a".repeat(64);
    let two = parse_sha256sums(&format!("{h}  a.tar.gz\n{h}  b.tar.gz\n")).unwrap();
    assert_eq!(two.keys().collect::<Vec<_>>(), ["a.tar.gz", "b.tar.gz"]);

    let upper = "A".repeat(64);
    let short = "a".repeat(63);
    for bad in [
        String::new(),
        "\n".into(),
        format!("{h} a.tar.gz\n"),
        format!("{h} *a.tar.gz\n"),
        format!("{h}   a.tar.gz\n"),
        format!("{h}\ta.tar.gz\n"),
        format!("{upper}  a.tar.gz\n"),
        format!("{short}  a.tar.gz\n"),
        format!("{h}  \n"),
        format!("{h}  a.tar.gz\r\n"),
        format!("{h}  a b.tar.gz\n"),
        format!("{h}  dir/a.tar.gz\n"),
        format!("{h}  ../a.tar.gz\n"),
        format!("{h}  /a.tar.gz\n"),
        format!("{h}  dir\\a.tar.gz\n"),
        format!("{h}  ..\n"),
        format!("{h}  -a.tar.gz\n"),
        format!("{h}  a.tar.gz\n\n{h}  b.tar.gz\n"),
        format!("{h}  a.tar.gz\n{h}  a.tar.gz\n"),
    ] {
        assert_eq!(parse_sha256sums(&bad), Err(VerifyError::MalformedSums), "{bad:?}");
    }
}

#[test]
fn archive_absent_from_sums_is_rejected() {
    let sums = parse_sha256sums(&format!("{}  a.tar.gz\n", sha256_hex(b"a"))).unwrap();
    assert_eq!(verify_archive_checksum(&sums, "b.tar.gz", b"a"), Err(VerifyError::ArchiveNotListed));
}
