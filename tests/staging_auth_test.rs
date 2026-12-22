use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use sekiwake::governance::{
    AuthProfile, CredentialVault, ProbeRequest, RoleCredential, admit_url, delete_auth_profile,
    is_denied_ip, is_forbidden_header, list_auth_profiles, load_auth_profile,
    load_auth_profile_with_passphrase, load_profile_into_vault, save_auth_profile,
    save_auth_profile_with_passphrase, send_probe, send_probe_with_roots,
};

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("sekiwake-{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Builds a fresh ephemeral self-signed X.509 v3 Ed25519 certificate DER and PKCS#8
/// private key DER at test runtime so zero static keys live in the repository.
fn generate_test_cert(dns_san: &str, ip_san: Option<[u8; 4]>) -> (Vec<u8>, Vec<u8>) {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(body);
        out
    }
    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let joined: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        tlv(0x30, &joined)
    }
    fn bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0);
        body.extend_from_slice(bytes);
        tlv(0x03, &body)
    }

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate ed25519 pkcs8");
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse ed25519 pkcs8");

    // OID 1.3.101.112 (id-Ed25519)
    let ed25519_alg = seq(&[tlv(0x06, &[0x2b, 0x65, 0x70])]);
    // Subject/Issuer: CN=sekiwake-test
    let cn_atv = seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"sekiwake-test")]);
    let name = seq(&[tlv(0x31, &cn_atv)]);
    // Validity: 2020-01-01 to 2039-12-31 UTC
    let validity = seq(&[tlv(0x17, b"200101000000Z"), tlv(0x17, b"391231235959Z")]);
    let spki = seq(&[ed25519_alg.clone(), bit_string(kp.public_key().as_ref())]);

    // Extensions: SubjectAltName (2.5.29.17) + EKU serverAuth (1.3.6.1.5.5.7.3.1)
    let mut san_entries = vec![tlv(0x82, dns_san.as_bytes())];
    if let Some(ip) = ip_san {
        san_entries.push(tlv(0x87, &ip));
    }
    let san_val = seq(&san_entries);
    let san_ext = seq(&[tlv(0x06, &[0x55, 0x1d, 0x11]), tlv(0x04, &san_val)]);
    let eku_val = seq(&[tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
    let eku_ext = seq(&[tlv(0x06, &[0x55, 0x1d, 0x25]), tlv(0x04, &eku_val)]);
    let extensions = tlv(0xa3, &seq(&[san_ext, eku_ext]));

    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[0x02])), // version v3
        tlv(0x02, &[0x01]),             // serial 1
        ed25519_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
        extensions,
    ]);
    let sig = kp.sign(&tbs);
    let cert = seq(&[tbs, ed25519_alg, bit_string(sig.as_ref())]);
    (cert, pkcs8.as_ref().to_vec())
}

#[tokio::test]
async fn vault_and_send_probe_reject_forbidden_framing_headers() {
    for forbidden in [
        "Host",
        "host",
        "  HOST ",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Proxy-Connection",
        "TE",
        "te",
    ] {
        assert!(is_forbidden_header(forbidden), "must forbid {forbidden}");
    }
    for allowed in ["Authorization", "Cookie", "X-API-Key", "X-CSRF-Token"] {
        assert!(!is_forbidden_header(allowed), "must allow {allowed}");
    }

    let mut vault = CredentialVault::default();
    vault.replace(
        "user_a",
        vec![(
            "Authorization".to_owned(),
            "Bearer tok_secret_123456".to_owned(),
        )],
        vec![("csrf".to_owned(), "csrf_val_987654".to_owned())],
    );
    vault.insert("smuggled_host", "Host", "evil.example");
    vault.insert("smuggled_te", "Transfer-Encoding", "chunked");

    // Vault header:<name>:<handle> must reject every framing/host header.
    for cref in [
        "header:Host:user_a",
        "header:host:user_a",
        "header:Transfer-Encoding:user_a",
        "header:Content-Length=csrf:user_a",
        "header:Connection:user_a",
        "header:Proxy-Connection:user_a",
        "header:TE:user_a",
    ] {
        assert!(
            vault.resolve_headers(cref).is_none(),
            "vault must reject {cref}"
        );
    }
    assert!(vault.resolve_headers("header:X-API-Key:user_a").is_some());

    // send_probe must also reject forbidden headers from both header: refs and direct vault entries.
    let target = admit_url("http://127.0.0.1:9", &[]).unwrap();
    for cref in [
        "header:Host:user_a",
        "header:Transfer-Encoding:user_a",
        "smuggled_host",
        "smuggled_te",
    ] {
        let err = send_probe(
            &target,
            &ProbeRequest {
                method: "GET".to_owned(),
                path: "/".to_owned(),
                headers: vec![],
                body: String::new(),
                cred_ref: Some(cref.to_owned()),
            },
            &vault,
        )
        .await
        .expect_err(&format!("send_probe must reject {cref}"));
        assert!(
            err.contains("unknown credential") || err.contains("framing/host"),
            "unexpected error for {cref}: {err}"
        );
    }
}

#[test]
fn is_denied_ip_and_admit_url_reject_blocked_ranges_and_wildcards() {
    for raw in [
        "0.0.0.0",
        "0.12.34.56",
        "169.254.169.254",
        "100.64.0.1",
        "100.100.100.200",
        "100.127.255.254",
        "168.63.129.16",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12::1",
        "fd00:ec2::254",
        "64:ff9b::169.254.169.254",
        "64:ff9b::127.0.0.1",
        "ff02::1",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
        "::ffff:168.63.129.16",
        "::ffff:0.0.0.0",
    ] {
        let ip = IpAddr::from_str(raw).unwrap();
        assert!(is_denied_ip(ip), "must deny {raw}");
    }
    for raw in [
        "127.0.0.1",
        "::1",
        "10.0.0.5",
        "192.168.1.10",
        "2001:db8::1",
    ] {
        let ip = IpAddr::from_str(raw).unwrap();
        assert!(!is_denied_ip(ip), "must not deny {raw}");
    }

    // Even with explicit allowlist entries, permanently denied IPs stay blocked.
    for (url, allow) in [
        ("http://[fc00::1]:8080", "fc00::1"),
        ("https://[fd12::1]:8443", "fd12::1"),
        ("http://[::ffff:169.254.169.254]", "::ffff:169.254.169.254"),
        ("http://100.64.0.1:8080", "100.64.0.1"),
        ("http://[64:ff9b::a9fe:a9fe]", "64:ff9b::a9fe:a9fe"),
        ("http://168.63.129.16", "168.63.129.16"),
        ("http://0.0.0.0:8080", "0.0.0.0"),
        ("http://127.1:3000", "127.1"),
        ("http://0x7f000001:3000", "0x7f000001"),
    ] {
        assert!(
            admit_url(url, &[allow.to_owned()]).is_err(),
            "must reject {url} even with allowlist {allow}"
        );
    }

    // Wildcard allowlists are always rejected.
    for wildcard in ["*", "*.example.com", "https://*.example.com"] {
        assert!(
            admit_url("http://127.0.0.1:3000", &[wildcard.to_owned()]).is_err(),
            "must reject wildcard {wildcard}"
        );
        assert!(
            admit_url("https://staging.example.com", &[wildcard.to_owned()]).is_err(),
            "must reject wildcard {wildcard}"
        );
    }

    // Non-allowlisted remote hosts and un-allowlisted HTTPS fail cleanly.
    for url in [
        "https://staging.example.com",
        "http://10.0.0.5:8080",
        "https://127.0.0.1:8443",
        "https://localhost:8443",
    ] {
        let err = admit_url(url, &[]).expect_err(&format!("must reject {url}"));
        assert!(
            err.contains("--allow-host"),
            "error should hint --allow-host: {err}"
        );
    }
}

#[test]
fn admit_url_supports_allow_host_https_and_preserves_zero_dns_loopback() {
    let lo = admit_url("http://localhost:3000", &[]).unwrap();
    assert!(!lo.is_tls());
    assert_eq!(
        lo.addr(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000)
    );
    assert_eq!(lo.server_name(), "localhost");
    assert_eq!(lo.origin(), "http://localhost:3000");

    let lo6 = admit_url("http://[::1]:3000", &[]).unwrap();
    assert!(!lo6.is_tls());
    assert_eq!(
        lo6.addr(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3000)
    );
    assert_eq!(lo6.server_name(), "::1");

    // Exact origin allowlist (scheme + host + port).
    let exact = admit_url(
        "https://10.0.0.5:8443",
        &["https://10.0.0.5:8443".to_owned()],
    )
    .unwrap();
    assert!(exact.is_tls());
    assert_eq!(exact.addr(), SocketAddr::from(([10, 0, 0, 5], 8443)));
    assert_eq!(exact.server_name(), "10.0.0.5");
    assert_eq!(exact.origin(), "https://10.0.0.5:8443");
    assert!(
        admit_url(
            "http://10.0.0.5:8443",
            &["https://10.0.0.5:8443".to_owned()]
        )
        .is_err()
    );
    assert!(
        admit_url(
            "https://10.0.0.5:9443",
            &["https://10.0.0.5:8443".to_owned()]
        )
        .is_err()
    );

    // host:port allowlist matches either scheme on that port only.
    let hp = admit_url("http://10.0.0.5:8080", &["10.0.0.5:8080".to_owned()]).unwrap();
    assert!(!hp.is_tls());
    assert_eq!(hp.addr(), SocketAddr::from(([10, 0, 0, 5], 8080)));
    assert!(admit_url("http://10.0.0.5:9090", &["10.0.0.5:8080".to_owned()]).is_err());

    // Bare IP allowlist matches default HTTPS port 443 and custom HTTP port.
    let bare = admit_url("https://10.0.0.5", &["10.0.0.5".to_owned()]).unwrap();
    assert!(bare.is_tls());
    assert_eq!(bare.addr(), SocketAddr::from(([10, 0, 0, 5], 443)));
    assert_eq!(bare.host_header(), "10.0.0.5");
    assert_eq!(bare.origin(), "https://10.0.0.5");

    // Allowlisted IPv6 and loopback HTTPS (zero DNS).
    let v6 = admit_url("https://[2001:db8::1]:8443", &["2001:db8::1".to_owned()]).unwrap();
    assert!(v6.is_tls());
    assert_eq!(v6.server_name(), "2001:db8::1");
    assert_eq!(v6.host_header(), "[2001:db8::1]:8443");

    let lo_https = admit_url("https://LOCALHOST:8443", &["localhost".to_owned()]).unwrap();
    assert!(lo_https.is_tls());
    assert_eq!(lo_https.addr(), SocketAddr::from(([127, 0, 0, 1], 8443)));
    assert_eq!(lo_https.server_name(), "localhost");
}

#[tokio::test]
async fn send_probe_local_https_verifies_certificate_and_sni() {
    async fn spawn_tls_server(
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 2048];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let has_auth = req.contains("Authorization: Bearer tls_secret_token_999");
                    let body = if has_auth { "tls-ok" } else { "no-auth" };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            }
        });
        (port, task)
    }

    let (cert_der, key_der) = generate_test_cert("localhost", Some([127, 0, 0, 1]));
    let (port, task) = spawn_tls_server(cert_der.clone(), key_der).await;
    let target = admit_url(
        &format!("https://localhost:{port}"),
        &["localhost".to_owned()],
    )
    .unwrap();
    let mut vault = CredentialVault::default();
    vault.insert("user_a", "Authorization", "Bearer tls_secret_token_999");
    let req = ProbeRequest {
        method: "GET".to_owned(),
        path: "/secure".to_owned(),
        headers: vec![("Accept".to_owned(), "text/plain".to_owned())],
        body: String::new(),
        cred_ref: Some("user_a".to_owned()),
    };

    // Default WebPKI roots must reject the untrusted self-signed cert.
    assert!(
        send_probe(&target, &req, &vault).await.is_err(),
        "default roots must reject self-signed cert"
    );

    // Trusting the test root succeeds, verifies SNI, sends credentials, and redacts them.
    let ex = send_probe_with_roots(&target, &req, &vault, &[cert_der])
        .await
        .expect("trusted custom root should succeed");
    assert_eq!(ex.status, 200);
    assert_eq!(ex.resp_body, "tls-ok");
    assert_eq!(ex.peer_addr, format!("127.0.0.1:{port}"));
    assert!(ex.url.starts_with("https://localhost:"));
    assert!(ex.req_head_redacted.contains("Authorization: [REDACTED]"));
    assert!(!ex.req_head_redacted.contains("tls_secret_token_999"));
    task.abort();

    // Even when trusted as a root, a cert with mismatched SAN/SNI must be rejected.
    let (wrong_cert, wrong_key) = generate_test_cert("other.example", None);
    let (bad_port, bad_task) = spawn_tls_server(wrong_cert.clone(), wrong_key).await;
    let bad_target = admit_url(
        &format!("https://localhost:{bad_port}"),
        &["localhost".to_owned()],
    )
    .unwrap();
    assert!(
        send_probe_with_roots(&bad_target, &req, &vault, &[wrong_cert])
            .await
            .is_err(),
        "mismatched SAN/SNI must fail TLS verification"
    );
    bad_task.abort();
}

#[test]
fn auth_profile_encrypted_roundtrip_tamper_and_vault_enforcement() {
    let data = temp_dir("auth-profiles");
    assert_eq!(list_auth_profiles(&data).unwrap(), Vec::<String>::new());
    assert!(!delete_auth_profile(&data, "missing").unwrap());

    // Strict profile name validation rejects traversal and special characters.
    for bad_name in [
        "",
        "../escape",
        "a/b",
        "bad.enc",
        "bad name",
        &"a".repeat(65),
    ] {
        let bad = AuthProfile {
            name: bad_name.to_owned(),
            roles: BTreeMap::new(),
        };
        assert!(save_auth_profile_with_passphrase(&data, &bad, None).is_err());
        assert!(load_auth_profile_with_passphrase(&data, bad_name, None).is_err());
        assert!(delete_auth_profile(&data, bad_name).is_err());
    }

    let mut roles = BTreeMap::new();
    roles.insert(
        "user_a".to_owned(),
        RoleCredential {
            headers: vec![(
                "Authorization".to_owned(),
                "Bearer secret_alpha_token_123".to_owned(),
            )],
            cookies: vec![
                ("sid".to_owned(), "cookie_secret_val_456".to_owned()),
                ("prefs".to_owned(), "compact".to_owned()),
            ],
        },
    );
    roles.insert(
        "user_b".to_owned(),
        RoleCredential {
            headers: vec![("X-API-Key".to_owned(), "api_secret_beta_789".to_owned())],
            cookies: vec![],
        },
    );
    let staging = AuthProfile {
        name: "staging".to_owned(),
        roles,
    };

    // 1. Keyfile mode save/load round-trip (including env-aware wrappers when env is unset),
    //    permissions, fresh nonce, and ciphertext secrecy.
    let enc_path = if std::env::var_os("SEKIWAKE_AUTH_PASSPHRASE").is_none() {
        save_auth_profile(&data, &staging).unwrap()
    } else {
        save_auth_profile_with_passphrase(&data, &staging, None).unwrap()
    };
    let first_disk = fs::read_to_string(&enc_path).unwrap();
    assert!(first_disk.contains("\"v\":1"));
    assert!(first_disk.contains("\"kdf\":\"keyfile\""));
    for secret in [
        "secret_alpha_token_123",
        "cookie_secret_val_456",
        "api_secret_beta_789",
    ] {
        assert!(
            !first_disk.contains(secret),
            "plaintext secret leaked on disk"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(data.join("auth_profiles"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let enc_mode = fs::metadata(&enc_path).unwrap().permissions().mode() & 0o777;
        let key_mode = fs::metadata(data.join("auth_profiles/.master.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(enc_mode, 0o600);
        assert_eq!(key_mode, 0o600);
    }
    save_auth_profile_with_passphrase(&data, &staging, None).unwrap();
    let second_disk = fs::read_to_string(&enc_path).unwrap();
    assert_ne!(
        first_disk, second_disk,
        "each write must use a fresh random nonce"
    );
    let loaded = if std::env::var_os("SEKIWAKE_AUTH_PASSPHRASE").is_none() {
        load_auth_profile(&data, "staging").unwrap()
    } else {
        load_auth_profile_with_passphrase(&data, "staging", None).unwrap()
    };
    assert_eq!(loaded, staging);

    // 2. AAD tamper/rename detection: copying staging.enc to swapped.enc must fail decryption.
    let swapped = data.join("auth_profiles/swapped.enc");
    fs::copy(&enc_path, &swapped).unwrap();
    assert!(load_auth_profile_with_passphrase(&data, "swapped", None).is_err());
    let _ = fs::remove_file(&swapped);

    // Ciphertext bit-flip under the SAME profile name (matching AAD) must fail authentication.
    let mut env_json: serde_json::Value = serde_json::from_str(&second_disk).unwrap();
    let mut ct = env_json["ciphertext_hex"].as_str().unwrap().to_owned();
    let flipped = if ct.starts_with('0') { '1' } else { '0' };
    ct.replace_range(0..1, &flipped.to_string());
    env_json["ciphertext_hex"] = serde_json::Value::String(ct);
    fs::write(&enc_path, serde_json::to_vec(&env_json).unwrap()).unwrap();
    assert!(load_auth_profile_with_passphrase(&data, "staging", None).is_err());
    // Restore clean staging profile for list/delete checks.
    save_auth_profile_with_passphrase(&data, &staging, None).unwrap();

    // 3. Passphrase PBKDF2 mode save/load, missing passphrase, and wrong passphrase rejection.
    let mut prod = staging.clone();
    prod.name = "prod_ro".to_owned();
    let prod_path =
        save_auth_profile_with_passphrase(&data, &prod, Some("strong-pass-42")).unwrap();
    let prod_disk = fs::read_to_string(&prod_path).unwrap();
    assert!(prod_disk.contains("\"kdf\":\"pbkdf2\""));
    assert!(!prod_disk.contains("secret_alpha_token_123"));
    assert_eq!(
        load_auth_profile_with_passphrase(&data, "prod_ro", Some("strong-pass-42")).unwrap(),
        prod
    );
    assert!(load_auth_profile_with_passphrase(&data, "prod_ro", Some("wrong-pass")).is_err());
    let missing_err = load_auth_profile_with_passphrase(&data, "prod_ro", None).unwrap_err();
    assert!(missing_err.contains("SEKIWAKE_AUTH_PASSPHRASE"));

    // 4. List & delete lifecycle.
    assert_eq!(
        list_auth_profiles(&data).unwrap(),
        vec!["prod_ro", "staging"]
    );
    assert!(delete_auth_profile(&data, "staging").unwrap());
    assert!(!delete_auth_profile(&data, "staging").unwrap());
    assert_eq!(list_auth_profiles(&data).unwrap(), vec!["prod_ro"]);

    // 5. load_profile_into_vault populates headers + rendered cookies and rejects forbidden headers.
    let mut vault = CredentialVault::default();
    assert_eq!(load_profile_into_vault(&loaded, &mut vault).unwrap(), 2);
    let ua = vault.resolve_headers("user_a").unwrap();
    assert!(ua.contains(&(
        "Authorization".to_owned(),
        "Bearer secret_alpha_token_123".to_owned()
    )));
    assert!(ua.contains(&(
        "Cookie".to_owned(),
        "sid=cookie_secret_val_456; prefs=compact".to_owned()
    )));
    let ub = vault.resolve_headers("user_b").unwrap();
    assert_eq!(
        ub,
        vec![("X-API-Key".to_owned(), "api_secret_beta_789".to_owned())]
    );

    let mut evil_roles = BTreeMap::new();
    evil_roles.insert(
        "attacker".to_owned(),
        RoleCredential {
            headers: vec![("Host".to_owned(), "evil.example".to_owned())],
            cookies: vec![],
        },
    );
    let evil = AuthProfile {
        name: "evil_prof".to_owned(),
        roles: evil_roles,
    };
    let mut clean_vault = CredentialVault::default();
    assert!(load_profile_into_vault(&evil, &mut clean_vault).is_err());
    assert!(clean_vault.get("attacker").is_none());

    let _ = fs::remove_dir_all(&data);
}
