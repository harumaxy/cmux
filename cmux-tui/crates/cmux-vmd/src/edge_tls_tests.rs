//! TLS edge rules, on loopback: 127.0.0.1 and 127.0.0.2 stand in for two slots' host-side
//! addresses, and an upstream with its own CA echoes the headers it got.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use cmux_vault_egress::Authority;
use http_body_util::{BodyExt as _, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::*;

const SECRET: &str = "sk-live-0123456789abcdef-NEVER-LOGGED";
const UPSTREAM: &str = "api.upstream.test";

fn rule(hostname: &str, headers: &[(&str, &str)]) -> HttpsProxy {
    HttpsProxy {
        hostname: hostname.into(),
        destination: format!("https://{UPSTREAM}"),
        headers: headers.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect(),
    }
}

fn tempdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cmux-vmd-edge-{tag}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn roots(pem: &str) -> rustls::RootCertStore {
    let mut r = rustls::RootCertStore::empty();
    r.add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()).unwrap();
    r
}

#[test]
fn validation_refuses_bad_rules_without_quoting_values() {
    assert!(rule("api.example.com", &[("authorization", SECRET)]).validate().is_ok());
    for bad in [
        rule("API.example.com", &[]),
        rule("localhost", &[]),
        rule("a..b", &[]),
        rule("api.example.com", &[("host", SECRET)]),
        rule("api.example.com", &[("transfer-encoding", SECRET)]),
        rule("api.example.com", &[("bad name", SECRET)]),
        rule("api.example.com", &[("x-key", &format!("{SECRET}\n"))]),
        HttpsProxy { destination: "http://api.example.com".into(), ..rule("api.example.com", &[]) },
        HttpsProxy {
            destination: "https://h.example.com/path".into(),
            ..rule("a.example.com", &[])
        },
    ] {
        let err = bad.validate().expect_err(&format!("{bad:?}"));
        assert!(!err.contains(SECRET), "a refusal quoted a value: {err}");
    }
    let many: Vec<(String, String)> =
        (0..=MAX_HEADERS).map(|i| (format!("x-{i}"), "v".into())).collect();
    let r = HttpsProxy { headers: many.into_iter().collect(), ..rule("a.example.com", &[]) };
    assert!(r.validate().is_err());
}

#[test]
fn debug_and_listing_never_show_a_value() {
    let r = rule("api.example.com", &[("authorization", SECRET)]);
    let shown = format!("{r:?} {r:#?}");
    assert!(shown.contains("authorization") && !shown.contains(SECRET), "{shown}");
}

#[test]
fn public_addr_refuses_inner_networks() {
    for ip in [
        "127.0.0.1",
        "10.201.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "224.0.0.1",
    ] {
        assert!(!public_addr(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["1.1.1.1", "8.8.8.8", "2606:4700::1111"] {
        assert!(public_addr(ip.parse().unwrap()), "{ip}");
    }
}

#[test]
fn slot_of_needs_the_slot_pair() {
    let a = |s: &str| -> SocketAddr { s.parse().unwrap() };
    for n in [0u16, 1, 63, 64, 1000, net::MAX_SLOT] {
        let s = Slot { n };
        let local = a(&format!("{}:9443", s.host_ip()));
        let peer = a(&format!("{}:40000", s.ns_ip()));
        assert_eq!(slot_of(local, peer), Some(n));
        // Another slot's namespace address is not this slot.
        let other = Slot { n: if n == 0 { 1 } else { n - 1 } };
        assert_eq!(slot_of(local, a(&format!("{}:40000", other.ns_ip()))), None);
    }
    assert_eq!(slot_of(a("10.201.0.2:9443"), a("10.201.0.1:1")), None);
    assert_eq!(slot_of(a("127.0.0.1:9443"), a("127.0.0.1:1")), None);
}

#[test]
fn rules_table_put_replace_remove_forget_and_keep() {
    let dir = tempdir("table");
    let upstream = upstream_tls_with_roots_stub();
    let e = EdgeTls::open(dir.clone(), 9443, Arc::clone(&upstream), Dial::Public).unwrap();
    e.put("vm-a", rule("b.example.com", &[("x-key", "1")])).unwrap();
    e.put("vm-a", rule("a.example.com", &[("x-key", "2")])).unwrap();
    e.put("vm-a", rule("a.example.com", &[("x-key", "3")])).unwrap();
    e.put("vm-b", rule("a.example.com", &[])).unwrap();
    assert_eq!(e.hostnames("vm-a"), ["a.example.com", "b.example.com"]);
    assert_eq!(e.rule("vm-a", "a.example.com").unwrap().headers["x-key"], "3");
    assert!(e.rule("vm-c", "a.example.com").is_none());
    assert!(e.remove("vm-a", "b.example.com").unwrap());
    assert!(!e.remove("vm-a", "b.example.com").unwrap());
    for i in 1..MAX_PROXIES {
        e.put("vm-a", rule(&format!("h{i}.example.com"), &[])).unwrap();
    }
    assert!(e.put("vm-a", rule("one-more.example.com", &[])).is_err());
    e.forget("vm-b").unwrap();
    let ca = e.ca_pem().to_owned();
    drop(e);

    // The state file and the CA key are 0600, and a reopen keeps both.
    use std::os::unix::fs::PermissionsExt as _;
    for f in ["rules.json", "ca.key"] {
        let mode = std::fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{f}");
    }
    let e = EdgeTls::open(dir.clone(), 9443, upstream, Dial::Public).unwrap();
    assert_eq!(e.ca_pem(), ca);
    assert_eq!(e.hostnames("vm-a").len(), MAX_PROXIES);
    assert!(e.hostnames("vm-b").is_empty());
    assert_eq!(e.vms(), ["vm-a"]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn guest_script_names_only_valid_hosts() {
    let s = guest_script(&["api.example.com".into(), "x'; rm -rf /; '".into()]);
    assert!(s.contains("172.16.0.1 api.example.com"));
    assert!(!s.contains("rm -rf"));
    assert!(s.contains(GUEST_CA_PATH));
}

fn upstream_tls_with_roots_stub() -> Arc<rustls::ClientConfig> {
    cmux_vault_egress::upstream_tls_with_roots(rustls::RootCertStore::empty()).unwrap()
}

/// An HTTPS server for `UPSTREAM` that answers each request with its headers, one per line.
async fn echo_upstream() -> (SocketAddr, String) {
    let ca = Authority::generate().unwrap();
    let config = ca.server_config(UPSTREAM).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&config));
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let mut out = format!("{} {}\n", req.method(), req.uri());
                    for (k, v) in req.headers() {
                        out.push_str(&format!("{k}: {}\n", v.to_str().unwrap_or("?")));
                    }
                    let body =
                        req.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
                    out.push_str(&format!("body: {}\n", String::from_utf8_lossy(&body)));
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(out))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, ca.pem().to_owned())
}

struct Rig {
    edge: Arc<EdgeTls>,
    /// "Slot" addresses: vm-a's and vm-b's.
    a: SocketAddr,
    b: SocketAddr,
    client: Arc<rustls::ClientConfig>,
    dir: PathBuf,
}

async fn rig() -> Rig {
    let (up_addr, up_ca) = echo_upstream().await;
    let dir = tempdir("rig");
    let upstream = cmux_vault_egress::upstream_tls_with_roots(roots(&up_ca)).unwrap();
    let dial = Dial::Fixed(HashMap::from([(UPSTREAM.to_owned(), up_addr)]));
    let edge = EdgeTls::open(dir.clone(), 1, upstream, dial).unwrap();
    let owner: Owner = Arc::new(|local: SocketAddr, _peer| match local.ip().to_string().as_str() {
        "127.0.0.1" => Some("vm-a".to_owned()),
        "127.0.0.2" => Some("vm-b".to_owned()),
        _ => None,
    });
    let mut addrs = Vec::new();
    for ip in ["127.0.0.1", "127.0.0.2"] {
        let l = TcpListener::bind((ip, 0)).await.unwrap();
        addrs.push(l.local_addr().unwrap());
        tokio::spawn(Arc::clone(&edge).serve(l, Arc::clone(&owner)));
    }
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots(edge.ca_pem()))
    .with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    Rig { edge, a: addrs[0], b: addrs[1], client: Arc::new(client), dir }
}

/// One HTTP/1.1 request through the proxy at `at` for `sni`; the response text, or the error.
async fn get(rig: &Rig, at: SocketAddr, sni: &str, extra: &str) -> Result<String, String> {
    let tcp = TcpStream::connect(at).await.map_err(|e| e.to_string())?;
    let name = ServerName::try_from(sni.to_owned()).unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::clone(&rig.client))
        .connect(name, tcp)
        .await
        .map_err(|e| format!("tls: {e}"))?;
    let req = format!(
        "POST /v1/thing?x=1 HTTP/1.1\r\nHost: {sni}\r\n{extra}content-length: 5\r\nconnection: close\r\n\r\nhello"
    );
    tls.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut out = String::new();
    tls.read_to_string(&mut out).await.map_err(|e| e.to_string())?;
    Ok(out)
}

#[tokio::test(flavor = "multi_thread")]
async fn injects_strips_and_serves_only_the_slots_own_names() {
    let rig = rig().await;
    rig.edge
        .put("vm-a", rule("api.example.com", &[("authorization", SECRET), ("x-team", "t1")]))
        .unwrap();

    // Injection, with the client's copy (any case) of a rule header stripped.
    let out = get(
        &rig,
        rig.a,
        "api.example.com",
        "Authorization: Bearer guest-spoof\r\nX-TEAM: spoof\r\nx-other: kept\r\n",
    )
    .await
    .unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.contains(&format!("authorization: {SECRET}")), "{out}");
    assert!(out.contains("x-team: t1"), "{out}");
    assert!(!out.contains("guest-spoof") && !out.contains("x-team: spoof"), "{out}");
    assert!(out.contains("x-other: kept"), "{out}");
    assert!(out.contains(&format!("host: {UPSTREAM}")), "{out}");
    assert!(out.contains("POST /v1/thing?x=1"), "{out}");
    assert!(out.contains("body: hello"), "{out}");

    // A name the VM was not given: closed before any certificate.
    assert!(get(&rig, rig.a, "other.example.com", "").await.is_err());
    // Another slot asking for vm-a's name gets nothing.
    assert!(get(&rig, rig.b, "api.example.com", "").await.is_err());

    // A Host other than the connection's name is refused, not forwarded with the header.
    let tcp = TcpStream::connect(rig.a).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::clone(&rig.client))
        .connect(ServerName::try_from("api.example.com").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: evil.example.com\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    tls.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 421"), "{out}");
    assert!(!out.contains(SECRET));

    // A replaced rule applies to the next request; a removed one closes.
    rig.edge.put("vm-a", rule("api.example.com", &[("authorization", "rotated")])).unwrap();
    let out = get(&rig, rig.a, "api.example.com", "").await.unwrap();
    assert!(out.contains("authorization: rotated") && !out.contains(SECRET), "{out}");
    assert!(rig.edge.remove("vm-a", "api.example.com").unwrap());
    assert!(get(&rig, rig.a, "api.example.com", "").await.is_err());

    // vm-b with its own rule gets its own header, never vm-a's.
    rig.edge.put("vm-b", rule("api.example.com", &[("authorization", "b-only")])).unwrap();
    let out = get(&rig, rig.b, "api.example.com", "").await.unwrap();
    assert!(out.contains("authorization: b-only"), "{out}");
    let _ = std::fs::remove_dir_all(&rig.dir);
}

/// The API answers and the daemon's stderr never carry a value: every eprintln in edge_tls.rs
/// and ownhost.rs's edge paths names the VM, the SNI and the step only.
#[test]
fn no_log_line_formats_a_rule_or_its_headers() {
    for (name, src) in
        [("edge_tls.rs", include_str!("edge_tls.rs")), ("ownhost.rs", include_str!("ownhost.rs"))]
    {
        for line in src.lines().filter(|l| l.contains("eprintln!") || l.contains("tracing::")) {
            for leak in ["headers", "rule", "value", "{p:", "{r:", "HttpsProxy"] {
                assert!(!line.contains(leak), "{name}: a log line may show a header: {line}");
            }
        }
    }
    let _ = BTreeMap::<String, String>::new();
}
