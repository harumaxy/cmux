//! TLS edge rules: credentials a guest's HTTPS requests carry without the guest ever holding them.
//!
//! The own-host version of the provider contract's `EdgeTlsRule` (cmux-platform
//! `src/server/cloud/Contract.ts`): a rule `{hostname, destination, headers}` on a VM makes that
//! VM's HTTPS requests to `hostname` arrive at `destination` with `headers` set. The header
//! values live only in this daemon's memory and its 0600 state file, never in the guest.
//!
//! ```text
//! guest: https://HOSTNAME/...   (/etc/hosts: HOSTNAME -> 172.16.0.1, the slot's gateway)
//!   -> slot netns: 172.16.0.1:443 DNAT to the slot's host-side veth address, port --edge-tls-port
//!   -> host input: accepted only as (vmdhN, host_ip(N), port), so a slot reaches its own address
//!   -> this listener: the accepted socket's local address names the slot, the slot names the VM,
//!      the ClientHello's SNI names the rule; no rule for (VM, SNI) closes the connection before
//!      any certificate is shown
//!   -> TLS terminated with a leaf for SNI signed by the host's edge CA (the guest trusts its root)
//!   -> each request: Host must be SNI, the rule's header names are stripped then set, Host and
//!      the URI become the destination's, and it goes out over TLS verified against the OS roots
//! ```
//!
//! Steering a name to the gateway only ever reaches this proxy, which serves only the names the
//! VM's own rules give it, so a guest that edits its /etc/hosts gains nothing. Off unless the
//! daemon runs with `--edge-tls-port`; the own-host contract's `GET /v1/features` then lists
//! `https_proxies`.
//!
//! Never log or answer a header value: [`HttpsProxy`]'s `Debug` shows header names only, and the
//! API lists hostnames only.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use cmux_vault_egress::Authority;
use http::header::{HOST, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{Either, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::net::{self, GATEWAY_IP, Slot};

/// What `GET /v1/features` lists while this is on.
pub const FEATURE: &str = "https_proxies";
/// Rules on one VM.
pub const MAX_PROXIES: usize = 32;
/// Headers on one rule.
pub const MAX_HEADERS: usize = 16;
const MAX_VALUE_BYTES: usize = 8 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections served at once, over every VM.
const MAX_CONNECTIONS: usize = 4096;
const STATE_FILE: &str = "rules.json";
/// Where the guest keeps the edge CA's root.
pub const GUEST_CA_PATH: &str = "/usr/local/share/ca-certificates/cmux-vmd-edge.crt";

/// Headers a rule may not set: the proxy owns how the request is framed and where it goes.
const RESERVED: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// One TLS edge rule on a VM.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsProxy {
    pub hostname: String,
    /// `https://HOST`: where the request really goes (port 443).
    pub destination: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

impl std::fmt::Debug for HttpsProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsProxy")
            .field("hostname", &self.hostname)
            .field("destination", &self.destination)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// A lowercase DNS name of at least two labels.
pub fn valid_hostname(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|l| {
            let b = l.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
        })
}

impl HttpsProxy {
    /// Refusals never quote a header value.
    pub fn validate(&self) -> Result<(), String> {
        if !valid_hostname(&self.hostname) {
            return Err("hostname is not a lowercase DNS name".into());
        }
        let Some(host) = self.destination.strip_prefix("https://") else {
            return Err(format!("{}: destination must be https://HOST", self.hostname));
        };
        if !valid_hostname(host) {
            return Err(format!("{}: destination host is not a DNS name", self.hostname));
        }
        if self.headers.len() > MAX_HEADERS {
            return Err(format!("{}: at most {MAX_HEADERS} headers", self.hostname));
        }
        for (name, value) in &self.headers {
            let parsed = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| format!("{}: bad header name {name:?}", self.hostname))?;
            if RESERVED.contains(&parsed.as_str()) {
                return Err(format!("{}: header {name:?} is the proxy's", self.hostname));
            }
            if value.len() > MAX_VALUE_BYTES || HeaderValue::from_str(value).is_err() {
                return Err(format!("{}: header {name:?} has a bad value", self.hostname));
            }
        }
        Ok(())
    }

    pub fn destination_host(&self) -> &str {
        self.destination.strip_prefix("https://").unwrap_or(&self.destination)
    }
}

/// Where upstream connections go: the destination's public addresses, or fixed ones in tests.
#[derive(Clone)]
pub enum Dial {
    Public,
    Fixed(HashMap<String, SocketAddr>),
}

/// An address a credential may be sent to: not loopback, private, link-local, CGNAT,
/// unspecified, multicast or documentation space, so a rebound name cannot aim a header at a
/// service on this host or its network.
pub fn public_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return public_addr(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x64 && s[1] == 0xff9b)
                || s[0] == 0x2002
                || (s[0] == 0x2001 && s[1] == 0)
                || (s[0] == 0x2001 && s[1] == 0xdb8))
        }
    }
}

/// The slot whose host-side veth address is `local`, when `peer` is that slot's namespace
/// address: 10.201.0.0/16 holds one /30 per slot (net.rs).
pub fn slot_of(local: SocketAddr, peer: SocketAddr) -> Option<u16> {
    let (IpAddr::V4(l), IpAddr::V4(p)) = (local.ip(), peer.ip()) else { return None };
    let (lo, po) = (l.octets(), p.octets());
    if lo[0] != 10 || lo[1] != 201 || po[0] != 10 || po[1] != 201 {
        return None;
    }
    let base = u32::from(lo[2]) << 8 | u32::from(lo[3]);
    let peer_base = u32::from(po[2]) << 8 | u32::from(po[3]);
    if base % 4 != 1 || peer_base != base + 1 {
        return None;
    }
    u16::try_from(base / 4).ok().filter(|n| *n <= net::MAX_SLOT)
}

/// Which VM an accepted connection comes from: its local and peer addresses.
pub type Owner = Arc<dyn Fn(SocketAddr, SocketAddr) -> Option<String> + Send + Sync>;

pub struct EdgeTls {
    port: u16,
    dir: PathBuf,
    authority: Arc<Authority>,
    upstream_tls: Arc<rustls::ClientConfig>,
    dial: Dial,
    rules: Mutex<HashMap<String, BTreeMap<String, HttpsProxy>>>,
    slots: Arc<tokio::sync::Semaphore>,
}

impl std::fmt::Debug for EdgeTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeTls").field("port", &self.port).field("dir", &self.dir).finish()
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("open {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl EdgeTls {
    /// Load (or make) the host's edge CA and the kept rules from `dir` (0700).
    pub fn open(
        dir: PathBuf,
        port: u16,
        upstream_tls: Arc<rustls::ClientConfig>,
        dial: Dial,
    ) -> Result<Arc<Self>> {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        let (key_path, cert_path) = (dir.join("ca.key"), dir.join("ca.pem"));
        let kept = match (std::fs::read_to_string(&key_path), std::fs::read_to_string(&cert_path)) {
            (Ok(k), Ok(c)) => Authority::from_kept(&k, &c).ok(),
            _ => None,
        };
        let authority = match kept {
            Some(a) => a,
            None => {
                let a = Authority::generate().context("make the edge CA")?;
                write_private(&key_path, a.key_pem().as_bytes())?;
                write_private(&cert_path, a.pem().as_bytes())?;
                a
            }
        };
        let rules = match std::fs::read(dir.join(STATE_FILE)) {
            Ok(b) => serde_json::from_slice(&b).context("read the kept edge rules")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Arc::new(Self {
            port,
            dir,
            authority: Arc::new(authority),
            upstream_tls,
            dial,
            rules: Mutex::new(rules),
            slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS)),
        }))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The edge CA's root certificate (PEM, not a secret): what guests trust.
    pub fn ca_pem(&self) -> &str {
        self.authority.pem()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, BTreeMap<String, HttpsProxy>>> {
        self.rules.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn persist(&self, rules: &HashMap<String, BTreeMap<String, HttpsProxy>>) -> Result<()> {
        write_private(&self.dir.join(STATE_FILE), &serde_json::to_vec(rules)?)
    }

    /// `vm`'s rule for `hostname` now.
    pub fn rule(&self, vm: &str, hostname: &str) -> Option<HttpsProxy> {
        self.lock().get(vm).and_then(|r| r.get(hostname)).cloned()
    }

    /// `vm`'s rule hostnames, sorted (never a header value).
    pub fn hostnames(&self, vm: &str) -> Vec<String> {
        self.lock().get(vm).map(|r| r.keys().cloned().collect()).unwrap_or_default()
    }

    /// The VMs with rules (for re-steering after a daemon restart).
    pub fn vms(&self) -> Vec<String> {
        self.lock().iter().filter(|(_, r)| !r.is_empty()).map(|(v, _)| v.clone()).collect()
    }

    /// Set (or replace) one rule; on disk before it returns.
    pub fn put(&self, vm: &str, rule: HttpsProxy) -> Result<(), String> {
        rule.validate()?;
        let mut rules = self.lock();
        let mut next = rules.clone();
        let entry = next.entry(vm.to_owned()).or_default();
        if !entry.contains_key(&rule.hostname) && entry.len() >= MAX_PROXIES {
            return Err(format!("at most {MAX_PROXIES} https proxies on a VM"));
        }
        entry.insert(rule.hostname.clone(), rule);
        self.persist(&next).map_err(|e| format!("keep the rule: {e:#}"))?;
        *rules = next;
        Ok(())
    }

    /// Remove one rule; false when there was none.
    pub fn remove(&self, vm: &str, hostname: &str) -> Result<bool, String> {
        let mut rules = self.lock();
        let mut next = rules.clone();
        let removed = next.get_mut(vm).and_then(|r| r.remove(hostname)).is_some();
        if !removed {
            return Ok(false);
        }
        if next.get(vm).is_some_and(BTreeMap::is_empty) {
            next.remove(vm);
        }
        self.persist(&next).map_err(|e| format!("keep the rules: {e:#}"))?;
        *rules = next;
        Ok(true)
    }

    /// Drop every rule of a deleted VM.
    pub fn forget(&self, vm: &str) -> Result<()> {
        let mut rules = self.lock();
        if rules.contains_key(vm) {
            let mut next = rules.clone();
            next.remove(vm);
            self.persist(&next)?;
            *rules = next;
        }
        Ok(())
    }

    /// Serve until the listener fails.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        owner: Owner,
    ) -> std::io::Result<()> {
        loop {
            let (tcp, peer) = listener.accept().await?;
            let Ok(permit) = Arc::clone(&self.slots).try_acquire_owned() else { continue };
            let (me, owner) = (Arc::clone(&self), Arc::clone(&owner));
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = me.connection(tcp, peer, owner).await {
                    // The step only: never a header.
                    eprintln!("cmux-vmd edge-tls: {e:#}");
                }
            });
        }
    }

    async fn connection(
        self: Arc<Self>,
        tcp: TcpStream,
        peer: SocketAddr,
        owner: Owner,
    ) -> Result<()> {
        let local = tcp.local_addr()?;
        let Some(vm) = owner(local, peer) else { return Ok(()) };
        let start = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp),
        )
        .await
        .context("client hello timed out")??;
        let Some(sni) = start.client_hello().server_name().map(str::to_ascii_lowercase) else {
            return Ok(());
        };
        if self.rule(&vm, &sni).is_none() {
            // No certificate for a name this VM was not given.
            return Ok(());
        }
        let config = self.authority.server_config(&sni)?;
        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, start.into_stream(config))
            .await
            .context("handshake timed out")??;
        let upstream: Arc<tokio::sync::Mutex<Option<SendRequest<Incoming>>>> = Arc::default();
        let (vm, sni) = (Arc::<str>::from(vm), Arc::<str>::from(sni));
        let me = Arc::clone(&self);
        let service = service_fn(move |req| {
            let (me, vm, sni, upstream) =
                (Arc::clone(&me), Arc::clone(&vm), Arc::clone(&sni), Arc::clone(&upstream));
            async move { Ok::<_, std::convert::Infallible>(me.forward(req, &vm, &sni, upstream).await) }
        });
        hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .serve_connection(TokioIo::new(tls), service)
            .await
            .map_err(|e| anyhow::anyhow!("serve: {e}"))
    }

    async fn forward(
        &self,
        mut req: Request<Incoming>,
        vm: &str,
        sni: &str,
        upstream: Arc<tokio::sync::Mutex<Option<SendRequest<Incoming>>>>,
    ) -> Response<Either<Incoming, Full<Bytes>>> {
        let refuse = |status: StatusCode, why: &'static str| {
            let mut r = Response::new(Either::Right(Full::new(Bytes::from_static(why.as_bytes()))));
            *r.status_mut() = status;
            r
        };
        // Read the rule for every request, so a replace or a delete applies at once.
        let Some(rule) = self.rule(vm, sni) else {
            return refuse(StatusCode::MISDIRECTED_REQUEST, "no edge rule\n");
        };
        let named = req
            .headers()
            .get(HOST)
            .and_then(|h| h.to_str().ok())
            .map(|h| h.rsplit_once(':').map_or(h, |(n, _)| n).to_ascii_lowercase());
        if named.as_deref().is_some_and(|h| h != sni) {
            return refuse(StatusCode::MISDIRECTED_REQUEST, "Host is not this connection's name\n");
        }
        let dest = rule.destination_host().to_owned();
        let path = req.uri().path_and_query().map_or("/", |p| p.as_str()).to_owned();
        let Ok(uri) = path.parse::<Uri>() else {
            return refuse(StatusCode::BAD_REQUEST, "bad path\n");
        };
        *req.uri_mut() = uri;
        let headers = req.headers_mut();
        for name in
            ["connection", "keep-alive", "proxy-connection", "proxy-authorization", "upgrade"]
        {
            headers.remove(name);
        }
        for (name, value) in &rule.headers {
            let (Ok(n), Ok(v)) =
                (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value))
            else {
                return refuse(StatusCode::BAD_GATEWAY, "bad edge rule\n");
            };
            // A client-sent copy (any case) never survives next to the rule's.
            headers.remove(&n);
            headers.insert(n, v);
        }
        match HeaderValue::from_str(&dest) {
            Ok(h) => {
                headers.insert(HOST, h);
            }
            Err(_) => return refuse(StatusCode::BAD_GATEWAY, "bad destination\n"),
        }
        let mut link = upstream.lock().await;
        if let Some(s) = link.as_mut()
            && s.ready().await.is_err()
        {
            *link = None;
        }
        if link.is_none() {
            match self.dial(&dest).await {
                Ok(s) => *link = Some(s),
                Err(e) => {
                    eprintln!("cmux-vmd edge-tls: vm {vm} {sni}: upstream: {e:#}");
                    return refuse(StatusCode::BAD_GATEWAY, "upstream unreachable\n");
                }
            }
        }
        let Some(sender) = link.as_mut() else {
            return refuse(StatusCode::BAD_GATEWAY, "upstream unreachable\n");
        };
        match sender.send_request(req).await {
            Ok(r) => r.map(Either::Left),
            Err(_) => {
                *link = None;
                refuse(StatusCode::BAD_GATEWAY, "upstream failed\n")
            }
        }
    }

    async fn dial(&self, host: &str) -> Result<SendRequest<Incoming>> {
        let addr = match &self.dial {
            Dial::Fixed(m) => *m.get(host).context("no fixed address")?,
            Dial::Public => {
                let addrs =
                    tokio::time::timeout(DIAL_TIMEOUT, tokio::net::lookup_host((host, 443)))
                        .await
                        .context("resolve timed out")??;
                addrs.into_iter().find(|a| public_addr(a.ip())).context("no public address")?
            }
        };
        let tcp = tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(addr))
            .await
            .context("connect timed out")??;
        let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
        let tls = tokio::time::timeout(
            DIAL_TIMEOUT,
            TlsConnector::from(Arc::clone(&self.upstream_tls)).connect(name, tcp),
        )
        .await
        .context("upstream TLS timed out")??;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    /// Point `slot`'s gateway :443 at this listener (`on`), or stop.
    pub async fn steer(&self, slot: &Slot, on: bool) -> Result<()> {
        net::steer_edge(slot, self.port, on).await
    }

    /// The guest side: trust the edge CA and resolve `vm`'s rule names to the gateway. Run
    /// through the guest agent; `stdin` carries the CA. Names are validated DNS names.
    pub fn guest_script(&self, vm: &str) -> String {
        guest_script(&self.hostnames(vm))
    }
}

/// The shell script that installs the CA (stdin) and the managed /etc/hosts block.
pub fn guest_script(hostnames: &[String]) -> String {
    let names: Vec<&str> =
        hostnames.iter().map(String::as_str).filter(|h| valid_hostname(h)).collect();
    let block = if names.is_empty() {
        String::new()
    } else {
        format!("echo '{GATEWAY_IP} {}'; ", names.join(" "))
    };
    format!(
        "set -e; umask 022; mkdir -p /usr/local/share/ca-certificates; cat > {GUEST_CA_PATH}; \
         if command -v update-ca-certificates >/dev/null 2>&1; then update-ca-certificates >/dev/null 2>&1 || true; \
         elif [ -f /etc/ssl/certs/ca-certificates.crt ] && ! grep -q 'cmux-vmd edge' /etc/ssl/certs/ca-certificates.crt; then \
         {{ echo '# cmux-vmd edge'; cat {GUEST_CA_PATH}; }} >> /etc/ssl/certs/ca-certificates.crt; fi; \
         touch /etc/environment; e=$(mktemp /etc/environment.cmux.XXXXXX); \
         grep -v '^NODE_EXTRA_CA_CERTS=' /etc/environment > \"$e\" || true; \
         echo 'NODE_EXTRA_CA_CERTS={GUEST_CA_PATH}' >> \"$e\"; chmod 644 \"$e\"; mv \"$e\" /etc/environment; \
         t=$(mktemp /etc/hosts.cmux.XXXXXX); \
         sed '/# cmux-vmd edge begin/,/# cmux-vmd edge end/d' /etc/hosts > \"$t\" || true; \
         {{ echo '# cmux-vmd edge begin'; {block}echo '# cmux-vmd edge end'; }} >> \"$t\"; \
         chmod 644 \"$t\"; mv \"$t\" /etc/hosts"
    )
}

/// The production [`Owner`]: the slot an accepted socket's addresses name, and the machine that
/// holds it (a machine keeps its slot for life).
pub fn host_owner(host: Arc<crate::host::Host>) -> Owner {
    Arc::new(move |local, peer| {
        let n = slot_of(local, peer)?;
        host.list().into_iter().find(|m| m.slot == n).map(|m| m.id)
    })
}

/// Bind the listener on every address (the host input chain admits each slot only to its own).
pub async fn bind(port: u16) -> Result<TcpListener> {
    if port == 0 {
        bail!("--edge-tls-port must be a port");
    }
    TcpListener::bind((IpAddr::from([0, 0, 0, 0]), port))
        .await
        .with_context(|| format!("bind edge-tls :{port}"))
}

#[cfg(test)]
#[path = "edge_tls_tests.rs"]
mod tests;
