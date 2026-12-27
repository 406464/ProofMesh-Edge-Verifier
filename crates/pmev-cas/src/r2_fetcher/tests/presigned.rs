//! Loopback origin. Query values are synthetic and must survive each GET verbatim.

use super::*;

const OLD: &str =
    "?X-Amz-Credential=sample%2Fauto%2Fs3&X-Amz-SignedHeaders=host&X-Amz-Signature=old-secret";
const NEW: &str = "?X-Amz-Signature=new-secret&X-Amz-Credential=sample%2Fauto%2Fs3";

fn assert_redacted(error: &FetchError) {
    let message = format!("{error} {error:?}");
    for token in [
        "old-secret",
        "new-secret",
        "X-Amz",
        "sample",
        "private-path",
    ] {
        assert!(!message.contains(token));
    }
}

#[test]
fn only_presigned_auth_failures_allow_refresh_and_never_follow_redirects() {
    let server = Server::start(|request| {
        let status = request.path.split('/').nth(1).unwrap().parse().unwrap();
        let headers = [
            (
                "Location",
                "/200/private-path?X-Amz-Signature=new-secret".into(),
            ),
            ("Content-Encoding", "gzip".into()),
        ];
        reply(status, &headers, b"old-secret")
    });
    let http = fetcher();
    for (status, query, refresh) in [
        (401, OLD, true),
        (403, NEW, true),
        (403, "?x-amz-%73ignature=old-secret", true),
        (401, "", false),
        (403, "?other=X-Amz-Signature", false),
        (404, OLD, false),
        (410, OLD, false),
        (416, OLD, false),
    ] {
        let before = server.count();
        let url = server.url(&format!("/{status}/private-path{query}"));
        let error = http.document(&url, 100).unwrap_err();
        assert_eq!(error.is_presigned_access_denied(), refresh);
        assert_eq!(server.count(), before + 1);
        assert_redacted(&error);
    }
    let (_, outboard) = sample(GROUP_LEN * 2);
    for status in [301, 302, 303, 307, 308] {
        let before = server.count();
        let url = server.url(&format!("/{status}/private-path{OLD}"));
        for error in [
            http.document(&url, 100).unwrap_err(),
            http.fetch_ranges(&url, &outboard, &[G..2 * G]).unwrap_err(),
        ] {
            assert_eq!(error.kind(), FetchErrorKind::Refused);
            assert!(!error.is_presigned_access_denied());
            assert_redacted(&error);
        }
        assert_eq!(server.count(), before + 2);
    }
    for path in [
        format!("/200/p{OLD}#fragment"),
        format!("/200/../p{OLD}"),
        format!("/200/%2e%2e/p{OLD}"),
        format!("/200/\\p{OLD}"),
    ] {
        let error = http.parse_url(&server.url(&path)).unwrap_err();
        assert_eq!(error.kind(), FetchErrorKind::Refused);
        assert_redacted(&error);
    }
}

#[test]
fn presigned_ranges_require_a_single_exact_206_even_at_zero() {
    let (data, outboard) = sample(GROUP_LEN * 2);
    let server = Server::start(move |request| {
        if request.path.starts_with("/ignored") {
            return sized(200, &data);
        }
        let headers = [
            ("Content-Range", format!("bytes 0-16383/{}", data.len())),
            ("Content-Range", format!("bytes 16384-32767/{}", data.len())),
        ];
        reply(206, &headers, &data[..GROUP_LEN])
    });
    for (path, range) in [
        ("ignored", 0..2 * G),
        ("ignored", G..2 * G),
        ("duplicate", 0..G),
    ] {
        let url = server.url(&format!("/{path}{OLD}"));
        let error = fetcher()
            .fetch_ranges(&url, &outboard, &[range])
            .unwrap_err();
        assert!(matches!(error, FetchError::BadResponse { .. }));
        assert!(!error.is_presigned_access_denied());
        assert_redacted(&error);
    }
    assert_eq!(server.count(), 3);
}

#[test]
fn refreshed_get_resumes_only_the_reverified_bao_prefix_after_a_denial() {
    let (data, outboard) = sample(GROUP_LEN * 4 + 5);
    let len = data.len() as u64;
    let body = data.clone();
    let server = Server::start(move |request| {
        if request.path == format!("/p.lcas{OLD}") {
            return if request.index == 0 {
                serve_cut(&body, request, GROUP_LEN * 2 + 50)
            } else {
                sized(403, b"old-secret")
            };
        }
        if request.path == format!("/p.lcas{NEW}") {
            return serve(&body, request);
        }
        sized(404, b"")
    });
    let (dir, store) = store();
    let root = store.root().to_owned();
    let http = fetcher();
    let error = http
        .fetch_object(&server.url(&format!("/p.lcas{OLD}")), &outboard, &store)
        .unwrap_err();
    assert!(error.is_presigned_access_denied());
    assert_redacted(&error);
    assert_eq!(store.usage().used, 2 * G);
    assert!(!store.contains(&outboard.root()));
    drop(store);

    let partial = root
        .join(".partial")
        .join(format!("{}.part", outboard.root()));
    let mut bytes = std::fs::read(&partial).unwrap();
    assert_eq!(bytes, &data[..GROUP_LEN * 2]);
    bytes[GROUP_LEN] ^= 1;
    std::fs::write(&partial, bytes).unwrap();
    let store = LocalStore::open(dir.path().join("cas"), 1 << 30).unwrap();
    let pinned = http
        .fetch_object(&server.url(&format!("/p.lcas{NEW}")), &outboard, &store)
        .unwrap();
    assert_eq!(std::fs::read(pinned.path()).unwrap(), data);
    assert!(!partial.exists());
    assert_eq!(server.ranges(), [0..len, 2 * G..len, G..len]);
}

struct NoPeers;

impl RangeSource for NoPeers {
    fn stream(
        &self,
        _: &Outboard,
        _: Range<u64>,
        _: &AtomicBool,
        _: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        panic!("private pack exposed to peers")
    }
}

fn private_origin(fixture: &Fixture) -> (Server, PackRef, PackRef) {
    let toc = fixture.signed_toc();
    let manifest_size = toc.len() as u32;
    let tree = fixture.pack.outboard.encode();
    let dictionary = fixture.dictionary.bytes().to_owned();
    let data = fixture.pack.lcas.clone();
    let server = Server::start(move |request| {
        let old = request.path.ends_with(OLD);
        let path = request.path.trim_end_matches(OLD).trim_end_matches(NEW);
        match path {
            "/p.ltoc" => sized(200, &toc),
            "/p.obao" => sized(200, &tree),
            "/dict" => sized(200, &dictionary),
            "/p.lcas" if old => {
                if request.range.as_ref().is_some_and(|range| range.start == 0) {
                    serve_cut(&data, request, 4 * GROUP_LEN + 50)
                } else {
                    sized(403, b"old-secret")
                }
            }
            "/p.lcas" => serve(&data, request),
            _ => sized(404, b""),
        }
    });
    let pack = |query| PackRef {
        pack_id: fixture.pack.manifest.pack_id.clone(),
        bao_root: fixture.pack.manifest.lcas_root.to_hex().to_string(),
        size: fixture.pack.manifest.lcas_len,
        r2_url: server.url(&format!("/p.lcas{query}")),
        manifest_url: server.url(&format!("/p.ltoc{query}")),
        manifest_size,
        outboard_url: server.url(&format!("/p.obao{query}")),
        dictionary_url: Some(server.url(&format!("/dict{query}"))),
        p2p_peers: Vec::new(),
    };
    let (old, new) = (pack(OLD), pack(NEW));
    (server, old, new)
}

fn private_fetcher() -> HttpFetcher {
    HttpFetcher::new(FetchConfig {
        keep_packs: true,
        ..config()
    })
    .with_source(Arc::new(NoPeers))
}

#[test]
fn center_and_worker_require_the_exact_private_manifest_length() {
    let fixture = Fixture::new();
    let (server, _, mut pack) = private_origin(&fixture);
    let trust = fixture.trust();
    let expected = fixture.expected(&[]);
    let (_dir, store) = store();
    let http = private_fetcher();
    let read = |size| http.fetch_manifest_bounded(&pack.manifest_url, &trust, &expected, size);
    let actual = pack.manifest_size;
    assert!(read(actual).is_ok());
    for size in [actual - 1, actual + 1] {
        let error = read(size).unwrap_err();
        assert_eq!(error.kind(), FetchErrorKind::Untrusted);
        assert!(!error.is_presigned_access_denied());
        assert_redacted(&error);
        pack.manifest_size = size;
        let error = http
            .install_whole_pack(&pack, expected.toolchain, &trust, &store)
            .unwrap_err();
        assert_eq!(error.kind(), FetchErrorKind::Untrusted);
        assert!(store.cached_manifest(&expected.bao_root).is_none());
    }
    assert!(server.ranges().is_empty());
}

#[test]
fn rotated_grant_reuses_verified_files_and_metadata_without_retaining_a_seed() {
    let fixture = Fixture::new();
    let (server, old, new) = private_origin(&fixture);
    let trust = fixture.trust();
    let toolchain = &fixture.pack.manifest.toolchain;
    let root = fixture.pack.manifest.lcas_root;
    let (dir, store) = store();
    let http = private_fetcher();
    let error = http
        .install_whole_pack(&old, toolchain, &trust, &store)
        .unwrap_err();
    assert!(error.is_presigned_access_denied());
    assert_redacted(&error);
    assert_eq!(server.ranges(), [0..old.size, 4 * G..old.size]);
    assert_eq!(store.cached_manifest(&root).unwrap(), fixture.signed_toc());
    assert!(store.contains(&fixture.pack.manifest.modules[0].files[0].hash));
    assert!(!store.contains(&root));
    drop(store);

    let store = LocalStore::open(dir.path().join("cas"), 1 << 30).unwrap();
    assert!(store.is_private_pack(&root));
    let before = server.count();
    let modules = http
        .install_whole_pack(&new, toolchain, &trust, &store)
        .unwrap();
    assert_eq!(modules.len(), fixture.modules.len());
    assert_eq!(server.count(), before + 1);
    let resumed = server.ranges().last().unwrap().clone();
    assert!(resumed.start > 0 && resumed.start <= 4 * G);
    assert!(resumed.start.is_multiple_of(G));
    assert_eq!(resumed.end, new.size);
    assert!(!store.contains(&root));
    assert!(HttpFetcher::is_whole_pack_cached(
        &new, toolchain, &trust, &store
    ));
    let mut wrong = new.clone();
    wrong.manifest_size -= 1;
    assert!(!HttpFetcher::is_whole_pack_cached(
        &wrong, toolchain, &trust, &store
    ));
    let error = http
        .install_whole_pack(&wrong, toolchain, &trust, &store)
        .unwrap_err();
    assert_eq!(error.kind(), FetchErrorKind::Untrusted);
    wrong = new;
    wrong.pack_id.push_str("-other");
    let error = http
        .install_whole_pack(&wrong, toolchain, &trust, &store)
        .unwrap_err();
    assert_eq!(error.kind(), FetchErrorKind::Untrusted);
    assert_eq!(server.ranges().len(), 3);
}

#[test]
fn private_dictionary_alone_disables_peers_and_readonly_corruption_triggers_refetch() {
    let fixture = Fixture::new();
    let (server, _, mut pack) = private_origin(&fixture);
    let toolchain = &fixture.pack.manifest.toolchain;
    let root = fixture.pack.manifest.lcas_root;
    pack.manifest_url = server.url("/p.ltoc");
    pack.outboard_url = server.url("/p.obao");
    pack.r2_url = server.url("/p.lcas");
    assert!(is_presigned_pack(&pack));
    let (_dir, store) = store();
    let http = private_fetcher();
    let trust = fixture.trust();
    let names: Vec<_> = fixture.modules.iter().map(|m| m.name.as_str()).collect();
    let install = || {
        http.install_pack(&pack, toolchain, &names, &trust, &store)
            .unwrap()
    };
    let file = install()[0].files[0].file.path();
    assert!(!store.contains(&root));
    let dict = store.get(&fixture.dictionary.hash()).unwrap().path();
    for path in [&file, &dict] {
        let mut damaged = std::fs::read(path).unwrap();
        damaged[0] ^= 1;
        std::fs::rename(path, path.with_extension("old")).unwrap();
        std::fs::write(path, damaged).unwrap();
        let mut mode = std::fs::metadata(path).unwrap().permissions();
        mode.set_readonly(true);
        std::fs::set_permissions(path, mode).unwrap();
    }
    let mut tree = fixture.pack.outboard.encode();
    tree[0] ^= 1;
    store.cache_outboard(&root, &tree).unwrap();
    store.cache_manifest(&root, b"bad").unwrap();
    let before = server.count();
    drop(install());
    assert_eq!(server.count(), before + 4);
    assert_eq!(std::fs::read(file).unwrap(), fixture.modules[0].files[0].1);
    assert_eq!(std::fs::read(dict).unwrap(), fixture.dictionary.bytes());
    assert_eq!(store.cached_manifest(&root).unwrap(), fixture.signed_toc());
    assert!(!store.contains(&root));
    assert!(store.is_private_pack(&root));
}
