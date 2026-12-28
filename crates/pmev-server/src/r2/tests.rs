use super::*;
use crate::config::Env;

const ORIGIN: &str = "https://11111111111111111111111111111111.r2.cloudflarestorage.com";
const ID: &str = "0123456789abcdef0123456789abcdef";
const KEY: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const PACK: &str = "lean-4.36/a_0.lcas";
const CERT: &str = "lease-a/proof.kpz2";

fn secret(value: &str) -> Secret {
    Secret::new(value).unwrap()
}

fn signer(origin: &str) -> R2Signer {
    R2Signer::new(
        origin,
        "pm-test",
        "packs",
        "certificates",
        secret(ID),
        secret(KEY),
        900,
    )
    .unwrap()
}

fn load(settings: &[(&str, &str)]) -> Result<Option<R2Signer>, ConfigError> {
    R2Signer::load(&Env {
        lookup: &|name| {
            Ok(settings.iter().find_map(|(k, v)| {
                (name.strip_prefix("PM_VERIFY_R2_") == Some(*k)).then(|| (*v).to_owned())
            }))
        },
    })
}

#[test]
fn matches_botocore_presigned_urls_including_host_port_and_payload_headers() {
    // Generated independently with botocore 1.45.8 S3SigV4QueryAuth,
    // service=s3, region=auto, expires=900, clock frozen at this instant.
    // AWSRequest had no GET headers and exactly Content-Length and
    // x-amz-meta-sha256 for PUT. All IDs and keys here are synthetic.
    let now = "2025-01-02T03:04:05Z".parse::<Timestamp>().unwrap();
    let put = Request::CertPut {
        length: 3,
        digest: SHA256_ABC,
    };
    let vectors = [
        (
            ORIGIN,
            Request::PackGet,
            PACK,
            "aa332da205111fb6448e96204679178ab4a1f2e80c6d75e248070b3b4379baa5",
        ),
        (
            ORIGIN,
            Request::CertGet,
            CERT,
            "d631a84bc733b06b0f36b1a5ad59ee096e264708e6f666696b41a52477a3f332",
        ),
        (
            ORIGIN,
            put,
            CERT,
            "22e1f9a104c66884fe20f1b70e72e57b1b4dd6e615b58cc1788fd71282fe60b0",
        ),
        (
            "http://127.0.0.1:9911",
            Request::CertGet,
            CERT,
            "a64cfb36afa987aeb8e22f7c45ff029f9d7e304f6f1125e0155281692cc11504",
        ),
        (
            "http://127.0.0.1:9911",
            put,
            CERT,
            "ddc6d478ca1d995024a8735d85e9476b449678bd1169805335521ce86c0fa371",
        ),
        (
            "http://[::1]:9911",
            Request::CertGet,
            CERT,
            "6b725301c353bb6f1ad6b760b31be8b7aeec1f14351135f2af72e6155d6f87ee",
        ),
        (
            "http://[::1]:9911",
            put,
            CERT,
            "817ba4bb761ec520fddc060dd4f941249c82caf260b7905b613bc54a106684a0",
        ),
    ];
    for (origin, request, path, signature) in vectors {
        let (prefix, headers) = match request {
            Request::PackGet => ("packs", "host"),
            Request::CertGet => ("certificates", "host"),
            Request::CertPut { .. } => {
                ("certificates", "content-length%3Bhost%3Bx-amz-meta-sha256")
            }
        };
        let expected = format!(
            "{origin}/pm-test/{prefix}/{path}?X-Amz-Algorithm=AWS4-HMAC-SHA256\
            &X-Amz-Credential={ID}%2F20250102%2Fauto%2Fs3%2Faws4_request\
            &X-Amz-Date=20250102T030405Z&X-Amz-Expires=900&X-Amz-SignedHeaders={headers}\
            &X-Amz-Signature={signature}"
        );
        assert_eq!(
            signer(origin).sign_at(request, path, now).unwrap().expose(),
            expected
        );
    }
}

#[test]
fn rejects_foreign_or_noncanonical_origins() {
    assert!(!signer(ORIGIN).is_loopback());
    assert!(signer("http://127.0.0.1:9911").is_loopback());
    assert!(signer("http://[::1]:9911").is_loopback());
    for jurisdiction in ["", ".eu", ".us", ".fedramp"] {
        let origin = ORIGIN.replace(".r2.", &format!("{jurisdiction}.r2."));
        assert!(validate_endpoint(&origin).is_some());
        assert!(validate_endpoint(&format!("{origin}/")).is_some());
    }
    for bad in [
        "https://r2.cloudflarestorage.com",
        "https://example.com",
        "https://not-an-account.r2.cloudflarestorage.com",
        "http://localhost:9000",
        "http://127.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1.evil.test",
        "http://127.0.0.2",
        "http://[::ffff:127.0.0.1]",
        "http://2130706433",
        "http://127.0.0.1@evil.test",
        "http://@127.0.0.1",
        "http://127.0.0.1:80/../",
    ] {
        assert!(validate_endpoint(bad).is_none(), "{bad}");
    }
    for suffix in [
        ".evil.test",
        ":8443",
        "/foo/..",
        "//",
        "/.",
        "?",
        "#",
        "/?secret",
        "\n",
    ] {
        assert!(validate_endpoint(&format!("{ORIGIN}{suffix}")).is_none());
    }
    for bad in [
        ORIGIN.replace("https:", "http:"),
        ORIGIN.replace("https://", "https://token@"),
        ORIGIN.replace(".r2.", ".other.r2."),
        ORIGIN.replace(".r2.", ".eu.us.r2."),
    ] {
        assert!(validate_endpoint(&bad).is_none());
    }
}

#[test]
fn pack_urls_must_match_the_exact_configured_origin_bucket_and_prefix() {
    let signer = signer(ORIGIN);
    for ext in ["lcas", "ltoc", "obao", "dict"] {
        let path = format!("nested/part-1_a.{ext}");
        let stable = format!("{ORIGIN}/pm-test/packs/{path}");
        assert_eq!(signer.pack_relative_path(&stable).unwrap(), path);
        let signed = signer.pack_get(&path).unwrap();
        assert!(signed.expose().starts_with(&format!("{stable}?")));
        assert!(signer.pack_relative_path(signed.expose()).is_err());
    }
    for bad in [
        format!("{ORIGIN}.evil.test/pm-test/packs/{PACK}"),
        format!("{ORIGIN}:443/pm-test/packs/{PACK}"),
        format!("{ORIGIN}/other/../pm-test/packs/{PACK}"),
        format!("{ORIGIN}/other/packs/{PACK}"),
        format!("{ORIGIN}/pm-test/packs-other/{PACK}"),
        format!("{ORIGIN}/pm-test/certificates/{CERT}"),
        format!("{ORIGIN}/pm-test//packs/{PACK}"),
        format!("{ORIGIN}/pm-test/packs/%2e%2e/packs/{PACK}"),
    ] {
        assert!(signer.pack_relative_path(&bad).is_err());
    }
}

#[test]
fn object_keys_have_no_traversal_or_ambiguous_encoding() {
    let s = signer(ORIGIN);
    for bad in [
        "",
        ".",
        "..",
        "./a",
        "a/.",
        "a/..",
        "../a",
        "a/../b",
        "a//b",
        "a/",
        "/outside",
        "//outside.com",
        "https://outside.com",
        r"a\b",
        "a:b",
        "a?b",
        "a#b",
        "a%2fb",
        "a/%2E./b",
        "a/%252e%252e/b",
        "a b",
        "a\tb",
        "a\0b",
        "测试",
    ] {
        assert!(s.pack_get(bad).is_err(), "{bad}");
        assert!(s.cert_get(bad).is_err(), "{bad}");
        assert!(s.cert_put(bad, 3, SHA256_ABC).is_err(), "{bad}");
        assert!(s
            .pack_relative_path(&format!("{ORIGIN}/pm-test/packs/{bad}"))
            .is_err());
    }
    let max = "p".repeat(MAX_KEY_BYTES - "packs/".len());
    assert!(s.pack_get(&max).is_ok());
    assert!(s.pack_get(&(max + "x")).is_err());
}

#[test]
fn certificate_expiry_matches_the_signed_utc_second_and_ttl() {
    let signer = signer(ORIGIN);
    let (url, expires_ms) = signer.cert_put_with_expiry(CERT, 3, SHA256_ABC).unwrap();
    let url = Url::parse(url.expose()).unwrap();
    let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
    let signed_at =
        jiff::civil::DateTime::strptime("%Y%m%dT%H%M%SZ", query["X-Amz-Date"].as_bytes())
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp();
    let ttl = query["X-Amz-Expires"].parse::<u64>().unwrap();
    assert_eq!(ttl, signer.ttl_secs());
    assert_eq!(expires_ms, signed_at.as_millisecond() as u64 + ttl * 1000);
}

#[test]
fn upload_bounds_and_digest_are_checked_before_signing() {
    let s = signer(ORIGIN);
    for length in [0, MAX_KPROOF_BYTES + 1, u64::MAX] {
        assert_eq!(
            s.cert_put(CERT, length, SHA256_ABC).unwrap_err(),
            R2Error::InvalidUpload
        );
    }
    for digest in [
        "".to_owned(),
        "0".repeat(65),
        "0".repeat(63),
        "h".repeat(64),
        SHA256_ABC.to_uppercase(),
        format!("{SHA256_ABC}\n"),
    ] {
        assert_eq!(
            s.cert_put(CERT, 3, &digest).unwrap_err(),
            R2Error::InvalidUpload
        );
    }
    for length in [1, MAX_KPROOF_BYTES] {
        let put = s.cert_put(CERT, length, SHA256_ABC).unwrap();
        assert!(put
            .expose()
            .contains("content-length%3Bhost%3Bx-amz-meta-sha256"));
        assert!(!put.expose().contains(SHA256_ABC));
    }
}

#[test]
fn clone_is_shareable_and_diagnostics_hide_all_credentials() {
    fn require_traits<T: Send + Sync + Clone>() {}
    require_traits::<R2Signer>();
    let s = signer(ORIGIN);
    assert!(s.uses_credential(&secret(ID)));
    assert!(s.uses_credential(&secret(KEY)));
    assert!(!s.uses_credential(&secret(&"c".repeat(32))));
    let put = s.clone().cert_put(CERT, 3, SHA256_ABC).unwrap();
    let get = s.cert_get(CERT).unwrap();
    let err = s.pack_relative_path(put.expose()).unwrap_err();
    let diagnostic = format!("{s:?} {put:?} {get:?} {err:?} {err}");
    for value in [ORIGIN, ID, KEY, CERT, "X-Amz-", SHA256_ABC] {
        assert!(!diagnostic.contains(value));
    }
    assert!(!put.into_string().contains(KEY));
    assert!(!get.into_string().contains(KEY));
}

const INLINE: [(&str, &str); 4] = [
    ("ENDPOINT", ORIGIN),
    ("BUCKET", "pm-test"),
    ("ACCESS_KEY_ID", ID),
    ("SECRET_ACCESS_KEY", KEY),
];

#[test]
fn configuration_is_explicit_and_fails_closed() {
    assert!(load(&[]).unwrap().is_none());
    let s = load(&INLINE).unwrap().unwrap();
    assert_eq!(s.ttl_secs(), 900);
    assert!(s
        .pack_get(PACK)
        .unwrap()
        .expose()
        .starts_with(&format!("{ORIGIN}/pm-test/packs/")));
    assert!(s
        .cert_get(CERT)
        .unwrap()
        .expose()
        .starts_with(&format!("{ORIGIN}/pm-test/certificates/")));
    for idx in 0..INLINE.len() {
        let mut settings = INLINE.to_vec();
        settings.remove(idx);
        assert!(load(&settings).is_err());
    }
    for bad in [
        ("ENDPOINT", ""),
        ("BUCKET", "ab"),
        ("BUCKET", "-bad"),
        ("BUCKET", "bad-"),
        ("BUCKET", "Bad"),
        ("BUCKET", "bad.bucket"),
        ("BUCKET", "a/b"),
        ("ACCESS_KEY_ID", "not-a-key"),
        ("SECRET_ACCESS_KEY", "pmt_0123456789abcdef0123456789abcdef"),
        ("ACCESS_KEY_ID", "0123456789abcdef0123456789abcde/"),
        ("SECRET_ACCESS_KEY", ID),
        ("ACCESS_KEY_ID_FILE", "/tmp/ignored"),
        ("SECRET_ACCESS_KEY_FILE", "/tmp/ignored"),
        ("TTL_SECS", ""),
        ("TTL_SECS", "0"),
        ("TTL_SECS", "-1"),
        ("TTL_SECS", "+5"),
        ("TTL_SECS", "3601"),
        ("PACK_PREFIX", "certificates"),
        ("PACK_PREFIX", "certificates/v2"),
        ("CERT_PREFIX", "packs/nested"),
        ("CERT_PREFIX", ""),
        ("CERT_PREFIX", "/root"),
        ("PACK_PREFIX", "v1/../data"),
        ("PACK_PREFIX", "packs/"),
        ("PACK_PREFIX", "v1//data"),
    ] {
        let mut settings = vec![bad];
        settings.extend(INLINE);
        let e = load(&settings).unwrap_err();
        let diagnostic = format!("{e:?} {e}");
        for sensitive in [ID, KEY, ORIGIN, "pmt_", "/tmp/ignored"] {
            assert!(!diagnostic.contains(sensitive));
        }
    }
    for ttl in ["1", "3600"] {
        let mut settings = INLINE.to_vec();
        settings.extend([
            ("TTL_SECS", ttl),
            ("PACK_PREFIX", "v1/p"),
            ("CERT_PREFIX", "v1/p-extra"),
        ]);
        let signer = load(&settings).unwrap().unwrap();
        assert_eq!(signer.ttl_secs().to_string(), ttl);
        assert!(signer
            .pack_get(PACK)
            .unwrap()
            .expose()
            .contains(&format!("&X-Amz-Expires={ttl}&")));
    }
}

#[cfg(unix)]
#[test]
fn unix_credential_files_reject_links_fifos_and_open_permissions() {
    use rustix::fs::{mkfifoat, Mode, CWD};
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let id = root.join("access-key");
    let key = root.join("secret-key");
    fs::write(&id, format!("{ID}\n")).unwrap();
    fs::write(&key, format!("{KEY}\r\n")).unwrap();
    fs::set_permissions(&id, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let from_file = |path: &Path| {
        load(&[
            INLINE[0],
            INLINE[1],
            ("ACCESS_KEY_ID_FILE", id.to_str().unwrap()),
            ("SECRET_ACCESS_KEY_FILE", path.to_str().unwrap()),
        ])
    };
    let s = from_file(&key).unwrap().unwrap();
    assert!(s.uses_credential(&secret(ID)) && s.uses_credential(&secret(KEY)));
    assert!(from_file(Path::new("relative.key")).is_err());
    assert!(from_file(&root).is_err());
    let symlink_path = root.join("link");
    symlink(&key, &symlink_path).unwrap();
    assert!(from_file(&symlink_path).is_err());
    let parent_link = root.join("parent-link");
    symlink(&root, &parent_link).unwrap();
    assert!(from_file(&parent_link.join("secret-key")).is_err());
    let fifo = root.join("pipe");
    mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
    assert!(from_file(&fifo).is_err());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    let error = from_file(&key).unwrap_err();
    assert!(!error.to_string().contains(key.to_str().unwrap()));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    for bad in [
        format!("{KEY}\n{ID}"),
        format!(" {KEY}"),
        "x".repeat(MAX_CREDENTIAL_BYTES + 1),
    ] {
        fs::write(&key, bad).unwrap();
        assert!(from_file(&key).is_err());
    }
    fs::write(&key, KEY).unwrap();
    fs::hard_link(&key, root.join("hard-link")).unwrap();
    assert!(from_file(&key).is_err());
}
