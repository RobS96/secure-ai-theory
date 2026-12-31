//! Read-only audit of a public web property: the overlay (AI-crawler and
//! content-use preferences, vulnerability disclosure, browser security
//! headers, edge capability) and the underlay (TLS version, post-quantum key
//! exchange).
//!
//! Three `GET` requests (`/`, `/robots.txt`, `/.well-known/security.txt`),
//! each followed through at most four HTTPS redirects, to another host too;
//! no cookies, no credentials, no request bodies. TLS is rustls on AWS-LC,
//! verified against the operating system's trust store.
//!
//! Behind a TLS-inspecting proxy (a corporate secure web gateway, for
//! example) the TLS findings describe the proxy, not the origin.

use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use rustls_platform_verifier::BuilderVerifierExt;

use crate::model::{Finding, Layer, Outcome, Status};

const USER_AGENT: &str = concat!(
    "sait/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/RobS96/secure-ai-theory)"
);
const MAX_BODY: usize = 512 * 1024;
const MAX_REDIRECTS: usize = 4;

/// Metadata for a site check.
pub struct SiteCheck {
    /// Identifier.
    pub id: &'static str,
    /// Layer.
    pub layer: Layer,
    /// Title.
    pub title: &'static str,
    /// Catalogue controls.
    pub controls: &'static [&'static str],
    /// What to do when it does not pass.
    pub remediation: &'static str,
}

/// Every site check, in report order.
pub static SITE_CHECKS: &[SiteCheck] = &[
    SiteCheck {
        id: "SAIT-SITE-OVL-01",
        layer: Layer::Overlay,
        title: "AI crawler and content-use preferences published",
        controls: &["SAI-O-07"],
        remediation: "Publish robots.txt groups for AI crawlers and a Content-Usage line (IETF AI Preferences); enforce what matters at the edge (configs/edge).",
    },
    SiteCheck {
        id: "SAIT-SITE-OVL-02",
        layer: Layer::Overlay,
        title: "Vulnerability disclosure contact (security.txt)",
        controls: &["SAI-O-08"],
        remediation: "Serve /.well-known/security.txt (RFC 9116) with Contact and an Expires date under a year away (configs/edge/security.txt).",
    },
    SiteCheck {
        id: "SAIT-SITE-OVL-03",
        layer: Layer::Overlay,
        title: "Browser security headers",
        controls: &["SAI-O-08"],
        remediation: "Send HSTS (max-age >= 31536000), a Content-Security-Policy with frame-ancestors, X-Content-Type-Options: nosniff, Referrer-Policy and Permissions-Policy.",
    },
    SiteCheck {
        id: "SAIT-SITE-OVL-04",
        layer: Layer::Overlay,
        title: "Edge bot-management capability",
        controls: &["SAI-O-06"],
        remediation: "Front the site with a WAF / CDN that offers bot management and verified-bot (Web Bot Auth) checks, or apply the origin rate limits in configs/edge.",
    },
    SiteCheck {
        id: "SAIT-SITE-UND-01",
        layer: Layer::Underlay,
        title: "TLS 1.3",
        controls: &["SAI-U-10"],
        remediation: "Enable TLS 1.3 and prefer it; keep TLS 1.2 only for a documented dependency.",
    },
    SiteCheck {
        id: "SAIT-SITE-UND-02",
        layer: Layer::Underlay,
        title: "Hybrid post-quantum key exchange",
        controls: &["SAI-U-02"],
        remediation: "Use a TLS stack with ML-KEM (OpenSSL 3.5+, BoringSSL, rustls, Go 1.24+, recent CDNs) and offer X25519MLKEM768; add an ML-KEM-1024 group where CNSA 2.0 applies.",
    },
];

fn finding(id: &str, outcome: Outcome) -> Finding {
    let c = SITE_CHECKS
        .iter()
        .find(|c| c.id == id)
        .unwrap_or(&SITE_CHECKS[0]);
    Finding {
        id: c.id,
        layer: c.layer,
        title: c.title,
        controls: c.controls,
        remediation: c.remediation,
        outcome,
    }
}

/// Which key-exchange groups to offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Groups {
    /// The provider default: X25519MLKEM768 first, then classical groups.
    Default,
    /// CNSA 2.0 probe: MLKEM1024 first, then secp384r1 only.
    Cnsa,
}

/// A parsed `https://` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// Host name.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Path and query.
    pub path: String,
}

/// What follows `https://`, if that is the scheme of `url`. Schemes are
/// case-insensitive (RFC 3986 section 3.1).
fn after_https(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_at_checked("https://".len())?;
    scheme.eq_ignore_ascii_case("https://").then_some(rest)
}

/// Parse an `https://host[:port][/path]` URL. Plain HTTP is refused: the
/// point of the audit includes the TLS layer.
///
/// # Errors
/// A message for anything that is not a usable HTTPS URL.
pub fn parse_url(url: &str) -> Result<Target, String> {
    let rest = after_https(url).ok_or_else(|| "only https:// URLs are audited".to_owned())?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("URL needs a host and must not carry credentials".into());
    }
    // An IPv6 address stands in brackets, so its colons are not a port's.
    let (host, after) = match authority.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((h, after)) if h.parse::<Ipv6Addr>().is_ok() => (h, after),
            _ => return Err(format!("{authority:?} is not an IPv6 address in brackets")),
        },
        None => authority.split_at(authority.find(':').unwrap_or(authority.len())),
    };
    let port = match after.strip_prefix(':') {
        Some(p) => p.parse::<u16>().map_err(|_| format!("bad port {p}"))?,
        None if after.is_empty() => 443,
        None => return Err(format!("{after:?} after the address is not a port")),
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c))
    {
        return Err(format!(
            "unsupported host {host:?} (use the ASCII / punycode form)"
        ));
    }
    Ok(Target {
        host: host.to_ascii_lowercase(),
        port,
        path: request_target(path),
    })
}

/// The request target for a path from a URL or a `Location` header: the
/// fragment is dropped (it is never sent), and every byte outside visible
/// ASCII is percent-encoded, so neither the operator's URL nor a server's
/// redirect can put a space, CR or LF into the request line.
#[must_use]
pub fn request_target(path: &str) -> String {
    let path = path.split('#').next().unwrap_or_default();
    let mut out = String::with_capacity(path.len() + 1);
    if !path.starts_with('/') {
        out.push('/');
    }
    for b in path.bytes() {
        if (0x21..=0x7e).contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `Host` header value: IPv6 literals go back in brackets, and the port
/// is named when it is not 443.
fn host_header(t: &Target) -> String {
    let host = if t.host.contains(':') {
        format!("[{}]", t.host)
    } else {
        t.host.clone()
    };
    if t.port == 443 {
        host
    } else {
        format!("{host}:{}", t.port)
    }
}

/// What the TLS handshake negotiated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsInfo {
    /// Protocol version, such as `TLSv1_3`.
    pub version: String,
    /// Key-exchange group, such as `X25519MLKEM768`.
    pub group: String,
    /// Cipher suite.
    pub cipher: String,
}

/// An HTTP response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Headers, names lower-cased, in order.
    pub headers: Vec<(String, String)>,
    /// Body (de-chunked, capped).
    pub body: Vec<u8>,
    /// TLS details.
    pub tls: TlsInfo,
}

impl Response {
    /// First value of a header.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Build the TLS client configuration.
///
/// # Errors
/// If the platform verifier or protocol versions cannot be set up.
pub fn client_config(groups: Groups) -> Result<Arc<ClientConfig>, String> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if groups == Groups::Cnsa {
        use rustls::crypto::aws_lc_rs::kx_group;
        provider.kx_groups = vec![kx_group::MLKEM1024, kx_group::SECP384R1];
    }
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("TLS configuration: {e}"))?
        .with_platform_verifier()
        .map_err(|e| format!("platform certificate verifier: {e}"))?
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Decode an HTTP/1.1 chunked body; tolerant of truncation.
#[must_use]
pub fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = body.windows(2).position(|w| w == b"\r\n") {
        let size_line = String::from_utf8_lossy(&body[..eol]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        body = &body[eol + 2..];
        if size == 0 {
            break;
        }
        let take = size.min(body.len());
        out.extend_from_slice(&body[..take]);
        body = &body[take..];
        if body.starts_with(b"\r\n") {
            body = &body[2..];
        }
    }
    out
}

/// Response header fields, names lower-cased, in arrival order.
pub type Headers = Vec<(String, String)>;

/// Split raw HTTP/1.x response bytes into status, headers and body. Interim
/// responses (100 Continue, 103 Early Hints) come before the answer and are
/// skipped (RFC 9110 section 15.2); 101 ends the HTTP conversation instead.
///
/// # Errors
/// When the bytes are not an HTTP response.
pub fn parse_response(raw: &[u8]) -> Result<(u16, Headers, Vec<u8>), String> {
    let (mut status, mut headers, mut rest) = parse_head(raw)?;
    while (100..200).contains(&status) && status != 101 {
        (status, headers, rest) = parse_head(rest)?;
    }
    let body = if header(&headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        dechunk(rest)
    } else {
        rest.to_vec()
    };
    Ok((status, headers, body))
}

/// One status line with its header fields, and the bytes after them.
fn parse_head(raw: &[u8]) -> Result<(u16, Headers, &[u8]), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "no HTTP header terminator".to_owned())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or_default();
    if !proto.starts_with("HTTP/") {
        return Err(format!("not an HTTP response: {status_line:?}"));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("bad status line {status_line:?}"))?;
    let headers = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    Ok((status, headers, &raw[split + 4..]))
}

/// A socket whose every read and write ends by `deadline`: before each
/// call the socket's own timeout is cut to the time left. No stage of a
/// request (TLS handshake, writing, reading) can then outlast the deadline,
/// however slowly the server sends, and nothing depends on how a platform
/// treats a `shutdown` from another thread (on Windows it did not reliably
/// end reads already under way).
struct DeadlineStream {
    sock: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn arm(&self) -> io::Result<()> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline passed"));
        }
        self.sock.set_read_timeout(Some(left))?;
        self.sock.set_write_timeout(Some(left))
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        self.sock.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.arm()?;
        self.sock.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// Read a whole response: until the server closes, `cap` bytes arrive, or
/// `deadline` passes.
fn read_response<R: Read>(r: &mut R, cap: usize, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    while Instant::now() < deadline {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > cap {
                    break;
                }
            }
            // Many servers close without close_notify after `Connection: close`.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) if raw.is_empty() => return Err(e.to_string()),
            Err(_) => break,
        }
    }
    Ok(raw)
}

/// The least time one connection attempt gets when several addresses share
/// what is left. A lost first packet is sent again after one second (RFC
/// 6298), so a shorter attempt could give up on a working address.
const MIN_ATTEMPT: Duration = Duration::from_secs(2);

/// The resolver's order, but with IPv6 and IPv4 addresses taking turns (RFC
/// 8305, section 4): where one of the two leads nowhere, the second attempt
/// already uses the other.
fn alternate_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_is_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (preferred, other): (Vec<_>, Vec<_>) =
        addrs.into_iter().partition(|a| a.is_ipv6() == first_is_v6);
    let mut other = other.into_iter();
    let mut out = Vec::new();
    for a in preferred {
        out.push(a);
        out.extend(other.next());
    }
    out.extend(other);
    out
}

/// Connect to the first address that accepts, before `deadline`. Each attempt
/// gets an equal share of the time left, so an address that never answers
/// (IPv6 on a network where it is broken, for example) cannot use up the
/// whole limit while a working one is never tried.
fn connect_first<S>(
    addrs: &[SocketAddr],
    timeout: Duration,
    deadline: Instant,
    mut connect: impl FnMut(&SocketAddr, Duration) -> io::Result<S>,
) -> Result<S, String> {
    let mut last = String::from("no addresses");
    for (i, a) in addrs.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("no connection within {} s", timeout.as_secs()));
        }
        let to_try = u32::try_from(addrs.len() - i).unwrap_or(u32::MAX);
        let limit = (left / to_try).max(MIN_ATTEMPT).min(left);
        match connect(a, limit) {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("connect {a}: {e}"),
        }
    }
    Err(last)
}

fn fetch_once(cfg: &Arc<ClientConfig>, t: &Target, timeout: Duration) -> Result<Response, String> {
    let deadline = Instant::now() + timeout;
    let name = ServerName::try_from(t.host.clone()).map_err(|e| format!("server name: {e}"))?;
    let addrs: Vec<_> = (t.host.as_str(), t.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {}: {e}", t.host))?
        .collect();
    let addrs = alternate_families(addrs);
    let sock = connect_first(&addrs, timeout, deadline, TcpStream::connect_timeout)?;
    // A fixed per-read timeout alone would let a server that sends a byte at
    // a time hold the request open indefinitely.
    let sock = DeadlineStream { sock, deadline };
    let late = |e: String| {
        if Instant::now() >= deadline {
            format!("no complete response within {} s", timeout.as_secs())
        } else {
            e
        }
    };
    let conn = ClientConnection::new(cfg.clone(), name).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, sock);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        t.path,
        host_header(t)
    );
    tls.write_all(req.as_bytes())
        .map_err(|e| late(e.to_string()))?;
    let raw = read_response(&mut tls, MAX_BODY, deadline).map_err(late)?;
    let tls_info = TlsInfo {
        version: tls
            .conn
            .protocol_version()
            .map(|v| format!("{v:?}"))
            .unwrap_or_default(),
        group: tls
            .conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .unwrap_or_default(),
        cipher: tls
            .conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_default(),
    };
    let (status, headers, body) = parse_response(&raw).map_err(late)?;
    Ok(Response {
        status,
        headers,
        body,
        tls: tls_info,
    })
}

/// Where a `Location` header sends the next request, or `None` when the
/// redirect leaves HTTPS (or is a form this client does not follow).
pub(crate) fn redirect_target(current: &Target, location: &str) -> Option<Result<Target, String>> {
    if after_https(location).is_some() {
        Some(parse_url(location))
    } else if location.starts_with("//") {
        // Protocol-relative: another host, same scheme.
        Some(parse_url(&format!("https:{location}")))
    } else if location.starts_with('/') {
        Some(Ok(Target {
            path: request_target(location),
            ..current.clone()
        }))
    } else {
        None
    }
}

/// GET with up to `MAX_REDIRECTS` HTTPS redirects. Returns the final
/// response and the redirect chain.
///
/// # Errors
/// Network, TLS or HTTP errors, as text.
pub fn get(
    cfg: &Arc<ClientConfig>,
    start: &Target,
    timeout: Duration,
) -> Result<(Response, Vec<String>), String> {
    let mut t = start.clone();
    let mut chain = Vec::new();
    for _ in 0..=MAX_REDIRECTS {
        let r = fetch_once(cfg, &t, timeout)?;
        if !matches!(r.status, 301 | 302 | 303 | 307 | 308) {
            return Ok((r, chain));
        }
        let Some(loc) = r.header("location").map(str::to_owned) else {
            return Ok((r, chain));
        };
        chain.push(format!("{} -> {loc}", r.status));
        t = match redirect_target(&t, &loc) {
            Some(next) => next?,
            // A downgrade to http:// or an odd relative form: stop here.
            None => return Ok((r, chain)),
        };
    }
    Err("too many redirects".into())
}

/// Known AI crawler and agent user-agent tokens.
pub const AI_CRAWLERS: &[&str] = &[
    "GPTBot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "Claude-User",
    "Claude-SearchBot",
    "anthropic-ai",
    "Google-Extended",
    "Applebot-Extended",
    "PerplexityBot",
    "Perplexity-User",
    "CCBot",
    "Bytespider",
    "meta-externalagent",
    "Amazonbot",
    "cohere-ai",
    "Diffbot",
    "DuckAssistBot",
    "MistralAI-User",
];

/// Judge a robots.txt response.
#[must_use]
pub fn analyze_robots(status: u16, body: &str) -> Outcome {
    match status {
        200 => {}
        404 | 410 => {
            return Outcome::warn("no robots.txt: no AI-use preference is published")
                .detail("RFC 9309 treats a missing file as 'allow everything'");
        }
        s if s >= 500 => {
            return Outcome::warn(format!(
                "robots.txt returned {s}: crawlers must treat the site as disallowed, then retry"
            ));
        }
        s => return Outcome::warn(format!("robots.txt returned HTTP {s}")),
    }
    let mut usage = Vec::new();
    let mut signals = Vec::new();
    let mut agents = Vec::new();
    for line in body.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "content-usage" => usage.push(v.to_owned()),
            "content-signal" => signals.push(v.to_owned()),
            "user-agent" => {
                if let Some(a) = AI_CRAWLERS.iter().find(|a| a.eq_ignore_ascii_case(v)) {
                    agents.push((*a).to_owned());
                }
            }
            _ => {}
        }
    }
    agents.sort();
    agents.dedup();
    let mut o = if usage.is_empty() && signals.is_empty() && agents.is_empty() {
        Outcome::warn("robots.txt states no AI-use preference")
    } else {
        Outcome::pass("robots.txt publishes AI-use preferences")
    };
    for u in &usage {
        o = o.detail(format!("Content-Usage: {u}"));
    }
    for s in &signals {
        o = o.detail(format!("Content-Signal: {s}"));
    }
    if !agents.is_empty() {
        o = o.detail(format!(
            "groups for {} AI agent(s): {}",
            agents.len(),
            agents.join(", ")
        ));
    }
    o.detail("robots.txt is a request, not enforcement: enforce at the edge")
}

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
#[must_use]
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_ymd(s: &str) -> Option<(i64, u32, u32)> {
    let date = s.trim().get(..10)?;
    let mut p = date.split('-');
    let y = p.next()?.parse().ok()?;
    let m = p.next()?.parse().ok()?;
    let d = p.next()?.parse().ok()?;
    ((1..=12).contains(&m) && (1..=31).contains(&d)).then_some((y, m, d))
}

/// Today as days since the epoch (UTC).
#[must_use]
pub fn today() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    i64::try_from(secs / 86_400).unwrap_or(0)
}

/// Judge a security.txt response against RFC 9116.
#[must_use]
pub fn analyze_security_txt(status: u16, body: &str, today_days: i64) -> Outcome {
    if status != 200 {
        return Outcome::warn(format!(
            "no security.txt (HTTP {status}): researchers have no published route to report a flaw"
        ));
    }
    if body.trim_start().starts_with('<') {
        return Outcome::warn("security.txt URL serves HTML (a soft 404), not an RFC 9116 file");
    }
    let field = |name: &str| {
        body.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
    };
    let contact = field("contact");
    let expires = field("expires");
    let mut o = match (&contact, &expires) {
        (None, _) => Outcome::warn("security.txt has no Contact field"),
        (_, None) => Outcome::warn("security.txt has no Expires field (required by RFC 9116)"),
        (Some(_), Some(e)) => match parse_ymd(e) {
            None => Outcome::warn(format!("unparsable Expires: {e}")),
            Some((y, m, d)) => {
                let left = days_from_civil(y, m, d) - today_days;
                if left < 0 {
                    Outcome::fail(format!("security.txt expired {} day(s) ago", -left))
                } else if left > 366 {
                    Outcome::warn(format!(
                        "Expires is {left} days away; RFC 9116 recommends under a year"
                    ))
                } else {
                    Outcome::pass(format!("security.txt is current ({left} days to expiry)"))
                }
            }
        },
    };
    if let Some(c) = contact {
        o = o.detail(format!("Contact: {c}"));
    }
    o
}

fn hsts_max_age(v: &str) -> Option<u64> {
    v.split(';').find_map(|p| {
        let (k, val) = p.trim().split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| val.trim().trim_matches('"').parse().ok())?
    })
}

/// Judge browser security headers.
#[must_use]
pub fn analyze_headers(headers: &[(String, String)]) -> Outcome {
    let mut worst = Status::Pass;
    let mut lines = Vec::new();
    let mut note = |s: Status, line: String| {
        worst = worst.max(s);
        lines.push(format!("{} {line}", s.as_str()));
    };
    match header(headers, "strict-transport-security") {
        None => note(Status::Fail, "Strict-Transport-Security missing".into()),
        Some(v) => match hsts_max_age(v) {
            Some(age) if age >= 31_536_000 => note(Status::Pass, format!("HSTS max-age={age}")),
            Some(age) => note(Status::Warn, format!("HSTS max-age={age} (under one year)")),
            None => note(Status::Warn, "HSTS without a max-age".into()),
        },
    }
    // Every policy that was sent applies, not only the first.
    let limits_framing = |(k, v): &(String, String)| {
        k.eq_ignore_ascii_case("content-security-policy")
            .then(|| v.to_ascii_lowercase().contains("frame-ancestors"))
    };
    match headers.iter().filter_map(limits_framing).max() {
        Some(true) => {
            note(
                Status::Pass,
                "Content-Security-Policy with frame-ancestors".into(),
            );
        }
        Some(false) => {
            if header(headers, "x-frame-options").is_some() {
                note(
                    Status::Pass,
                    "Content-Security-Policy, framing limited by X-Frame-Options".into(),
                );
            } else {
                note(
                    Status::Warn,
                    "Content-Security-Policy without frame-ancestors (clickjacking)".into(),
                );
            }
        }
        None => note(Status::Warn, "Content-Security-Policy missing".into()),
    }
    match header(headers, "x-content-type-options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => {
            note(Status::Pass, "X-Content-Type-Options: nosniff".into())
        }
        _ => note(
            Status::Warn,
            "X-Content-Type-Options: nosniff missing".into(),
        ),
    }
    for (h, label) in [
        ("referrer-policy", "Referrer-Policy"),
        ("permissions-policy", "Permissions-Policy"),
    ] {
        if header(headers, h).is_some() {
            note(Status::Pass, format!("{label} present"));
        } else {
            note(Status::Warn, format!("{label} missing"));
        }
    }
    let summary = match worst {
        Status::Pass => "all recommended security headers are present",
        Status::Warn => "some recommended security headers are missing or weak",
        _ => "HSTS is missing: the first visit can be downgraded",
    };
    Outcome::new(worst, summary).details(lines)
}

/// Identify a CDN / edge platform from response headers.
#[must_use]
pub fn detect_edge(headers: &[(String, String)]) -> Option<&'static str> {
    let has = |n: &str| header(headers, n).is_some();
    let server = header(headers, "server").unwrap_or("").to_ascii_lowercase();
    let via = header(headers, "via").unwrap_or("").to_ascii_lowercase();
    if has("cf-ray") || server == "cloudflare" {
        Some("Cloudflare")
    } else if has("x-amz-cf-id") {
        Some("Amazon CloudFront")
    } else if has("x-azure-ref") {
        Some("Azure Front Door")
    } else if server.contains("akamai") || has("x-akamai-transformed") {
        Some("Akamai")
    } else if has("x-fastly-request-id")
        || header(headers, "x-served-by").is_some_and(|v| v.contains("cache-"))
    {
        Some("Fastly")
    } else if has("x-vercel-id") {
        Some("Vercel")
    } else if via.contains("google") || server.contains("google frontend") {
        Some("Google Cloud")
    } else {
        None
    }
}

/// Judge the negotiated TLS version.
#[must_use]
pub fn analyze_tls_version(v: &str) -> Outcome {
    match v {
        "TLSv1_3" => Outcome::pass("TLS 1.3 negotiated"),
        "TLSv1_2" => Outcome::warn("TLS 1.2 negotiated: the server does not offer TLS 1.3"),
        "" => Outcome::skip("TLS version unknown"),
        other => Outcome::fail(format!("{other} negotiated")),
    }
}

/// Judge the negotiated key-exchange group.
#[must_use]
pub fn analyze_group(group: &str, offered: Groups) -> Outcome {
    let g = group.to_ascii_uppercase();
    let mut o = if g.contains("MLKEM1024") {
        Outcome::pass(format!(
            "{group} negotiated: ML-KEM-1024, the CNSA 2.0 parameter set"
        ))
    } else if g.contains("MLKEM") {
        Outcome::pass(format!(
            "{group} negotiated: hybrid post-quantum key exchange"
        ))
    } else if group.is_empty() {
        Outcome::skip("key-exchange group unknown")
    } else {
        Outcome::warn(format!(
            "{group} negotiated: classical key exchange, exposed to harvest-now-decrypt-later"
        ))
    };
    if offered == Groups::Cnsa {
        o = o.detail("offered only MLKEM1024 and secp384r1 (--cnsa)");
    }
    o.detail("behind a TLS-inspecting proxy this describes the proxy, not the origin")
}

/// Audit a site. `Err` means the site could not be reached at all.
///
/// # Errors
/// When the URL is invalid or the first request fails for a network reason.
pub fn audit(url: &str, groups: Groups, timeout: Duration) -> Result<Vec<Finding>, String> {
    let target = parse_url(url)?;
    let cfg = client_config(groups)?;
    let root = match get(&cfg, &target, timeout) {
        Ok((r, _)) => r,
        Err(e) if e.to_lowercase().contains("certificate") => {
            return Ok(vec![finding(
                "SAIT-SITE-UND-01",
                Outcome::fail("TLS handshake failed certificate verification").detail(e),
            )]);
        }
        Err(e) if groups == Groups::Cnsa && e.to_lowercase().contains("handshake") => {
            return Ok(vec![finding(
                "SAIT-SITE-UND-02",
                Outcome::warn("the server accepts neither MLKEM1024 nor secp384r1").detail(e),
            )]);
        }
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();

    let base = Target {
        path: String::new(),
        ..target.clone()
    };
    let at = |path: &str| Target {
        path: path.to_owned(),
        ..base.clone()
    };
    match get(&cfg, &at("/robots.txt"), timeout) {
        Ok((r, _)) => out.push(finding(
            "SAIT-SITE-OVL-01",
            analyze_robots(r.status, &String::from_utf8_lossy(&r.body)),
        )),
        Err(e) => out.push(finding(
            "SAIT-SITE-OVL-01",
            Outcome::skip(format!("robots.txt: {e}")),
        )),
    }
    match get(&cfg, &at("/.well-known/security.txt"), timeout) {
        Ok((r, _)) => out.push(finding(
            "SAIT-SITE-OVL-02",
            analyze_security_txt(r.status, &String::from_utf8_lossy(&r.body), today()),
        )),
        Err(e) => out.push(finding(
            "SAIT-SITE-OVL-02",
            Outcome::skip(format!("security.txt: {e}")),
        )),
    }
    out.push(finding("SAIT-SITE-OVL-03", analyze_headers(&root.headers)));
    out.push(finding(
        "SAIT-SITE-OVL-04",
        match detect_edge(&root.headers) {
            Some(edge) => Outcome::info(format!(
                "served through {edge}: bot management can be enforced at that edge"
            )),
            None => Outcome::info(
                "no CDN fingerprint: bot management and rate limits must run at the origin",
            ),
        },
    ));
    out.push(finding(
        "SAIT-SITE-UND-01",
        analyze_tls_version(&root.tls.version).detail(format!("cipher suite: {}", root.tls.cipher)),
    ));
    out.push(finding(
        "SAIT-SITE-UND-02",
        analyze_group(&root.tls.group, groups),
    ));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn url_parsing() {
        let t = parse_url("https://Example.com").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("example.com", 443, "/")
        );
        let t = parse_url("https://example.com:8443/a?b=c").unwrap();
        assert_eq!((t.port, t.path.as_str()), (8443, "/a?b=c"));
        assert!(parse_url("http://example.com").is_err());
        assert!(parse_url("https://user:pw@example.com").is_err());
        assert!(parse_url("https://").is_err());
        assert!(parse_url("https://bad host/").is_err());
    }

    #[test]
    fn ipv6_addresses_and_scheme_case() {
        let at = |url: &str| parse_url(url).map(|t| (t.host, t.port, t.path));
        let ok = |host: &str, port, path: &str| Ok((host.to_owned(), port, path.to_owned()));
        assert_eq!(at("https://[2001:DB8::1]/x"), ok("2001:db8::1", 443, "/x"));
        assert_eq!(at("https://[::1]:8443"), ok("::1", 8443, "/"));
        // Without brackets, the end of the address would pass for a port.
        for bad in [
            "https://2001:db8::1/",
            "https://[2001:db8::1",
            "https://[2001:db8::1]8443/",
            "https://[example.com]/",
            "https://[]/",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
        // Scheme names are case-insensitive (RFC 3986 section 3.1).
        assert_eq!(at("HTTPS://example.com/"), ok("example.com", 443, "/"));
    }

    #[test]
    fn request_targets_cannot_break_the_request_line() {
        // Spaces, CR/LF and other bytes outside visible ASCII are
        // percent-encoded; a fragment is never sent.
        let t = parse_url("https://example.com/a b\r\nX-Injected: 1#frag").unwrap();
        assert_eq!(t.path, "/a%20b%0D%0AX-Injected:%201");
        assert_eq!(
            parse_url("https://example.com/r\u{e9}sum\u{e9}")
                .unwrap()
                .path,
            "/r%C3%A9sum%C3%A9"
        );
        assert_eq!(parse_url("https://example.com#top").unwrap().path, "/");
        // Already-encoded and reserved characters pass through untouched.
        let t = parse_url("https://example.com/a%20b?q=1&r=%2F").unwrap();
        assert_eq!(t.path, "/a%20b?q=1&r=%2F");
    }

    #[test]
    fn redirects_resolve_like_a_browser() {
        let here = parse_url("https://example.com:8443/start").unwrap();
        let go = |loc: &str| redirect_target(&here, loc).map(Result::unwrap);
        // Same host, new path; a path with a space is encoded.
        let t = go("/next page").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("example.com", 8443, "/next%20page")
        );
        // Protocol-relative: a new host over HTTPS, not a path on this one.
        let t = go("//other.example/x").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("other.example", 443, "/x")
        );
        // Absolute HTTPS is followed; a downgrade or a bare relative form is not.
        assert_eq!(go("https://third.example/").unwrap().host, "third.example");
        assert_eq!(go("HTTPS://Third.Example/").unwrap().host, "third.example");
        assert!(go("http://example.com/").is_none());
        assert!(go("relative/path").is_none());
    }

    /// Sends one byte per read, slowly, for longer than any test should take.
    struct Trickle {
        left: usize,
    }

    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.left == 0 || buf.is_empty() {
                return Ok(0);
            }
            std::thread::sleep(Duration::from_millis(20));
            self.left -= 1;
            buf[0] = b'x';
            Ok(1)
        }
    }

    #[test]
    fn a_trickling_server_cannot_outlast_the_deadline() {
        // 500 bytes at 20 ms each is ten seconds; the deadline is 0.3 s.
        let started = Instant::now();
        let raw = read_response(
            &mut Trickle { left: 500 },
            MAX_BODY,
            started + Duration::from_millis(300),
        )
        .unwrap();
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "read for {took:?}");
        assert!(!raw.is_empty() && raw.len() < 500);
        // The cap still applies.
        let raw = read_response(
            &mut io::repeat(b'y'),
            64 * 1024,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert!(raw.len() > 64 * 1024 && raw.len() <= 80 * 1024);
    }

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    #[test]
    fn a_dead_address_leaves_time_for_the_next_one() {
        // The first address stands for one that never answers: it uses up
        // whatever it is given. The second one accepts at once.
        let all = addrs(&["[2001:db8::1]:443", "192.0.2.1:443"]);
        let timeout = Duration::from_secs(10);
        let mut limits = Vec::new();
        let r = connect_first(&all, timeout, Instant::now() + timeout, |a, limit| {
            limits.push(limit);
            if a.is_ipv6() {
                Err(io::ErrorKind::TimedOut.into())
            } else {
                Ok(*a)
            }
        });
        assert_eq!(r, Ok(all[1]));
        assert!(limits[0] <= timeout / 2, "first attempt: {:?}", limits[0]);
        assert!(limits[1] > timeout / 2, "last attempt: {:?}", limits[1]);
    }

    #[test]
    fn an_attempt_is_never_too_short_to_succeed() {
        let all = addrs(&["192.0.2.1:443"; 20]);
        let limits = |timeout| {
            let mut limits = Vec::new();
            let r = connect_first(&all, timeout, Instant::now() + timeout, |_, limit| {
                limits.push(limit);
                Err::<(), _>(io::ErrorKind::ConnectionRefused.into())
            });
            assert!(r.is_err_and(|e| e.starts_with("connect 192.0.2.1:443: ")));
            assert_eq!(limits.len(), all.len());
            limits
        };
        // An equal share of 10 s would be half a second.
        assert_eq!(limits(Duration::from_secs(10))[0], MIN_ATTEMPT);
        // With less than that left, an attempt gets what there is.
        assert!(limits(Duration::from_secs(1))[0] <= Duration::from_secs(1));
    }

    #[test]
    fn no_attempt_starts_after_the_deadline() {
        let r = connect_first(
            &addrs(&["192.0.2.1:443"]),
            Duration::from_secs(3),
            Instant::now(),
            |_, _| -> io::Result<()> { panic!("no time was left") },
        );
        assert_eq!(r, Err("no connection within 3 s".to_owned()));
        let none = connect_first(&[], MIN_ATTEMPT, Instant::now(), |_, _| Ok(()));
        assert_eq!(none, Err("no addresses".to_owned()));
    }

    #[test]
    fn address_families_take_turns() {
        let turns = |list: &[&str]| alternate_families(addrs(list));
        let (a6, b6, c6) = ("[2001:db8::a]:1", "[2001:db8::b]:1", "[2001:db8::c]:1");
        let (a4, b4) = ("192.0.2.1:1", "192.0.2.2:1");
        assert_eq!(turns(&[a6, b6, c6, a4, b4]), addrs(&[a6, a4, b6, b4, c6]));
        // The resolver's first choice stays first.
        assert_eq!(turns(&[a4, b4, a6]), addrs(&[a4, a6, b4]));
        assert_eq!(turns(&[a6, a4, b4]), addrs(&[a6, a4, b4]));
        assert_eq!(turns(&[a4, b4]), addrs(&[a4, b4]));
        assert!(turns(&[]).is_empty());
    }

    #[test]
    fn a_trickling_handshake_cannot_outlast_the_deadline() {
        use std::net::TcpListener;
        // A loopback "server" that announces a 16 KiB TLS record and then
        // sends it a byte every 20 ms: each read finishes well inside any
        // per-read timeout, so only an overall deadline ends the request
        // (it used to take about five and a half minutes).
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let port = listener.local_addr().expect("local address").port();
        let server = thread::spawn(move || {
            let Ok((mut s, _)) = listener.accept() else {
                return;
            };
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
            for _ in 0..1000 {
                thread::sleep(Duration::from_millis(20));
                if s.write_all(&[0]).is_err() {
                    break;
                }
            }
        });
        let cfg = client_config(Groups::Default).expect("client config");
        let t = parse_url(&format!("https://127.0.0.1:{port}/")).expect("url");
        let started = Instant::now();
        let r = fetch_once(&cfg, &t, Duration::from_secs(1));
        let took = started.elapsed();
        assert!(took < Duration::from_secs(4), "request ran for {took:?}");
        assert_eq!(r.err().as_deref(), Some("no complete response within 1 s"));
        server.join().expect("server thread");
    }

    #[test]
    fn host_header_brackets_ipv6() {
        let t = |host: &str, port| Target {
            host: host.into(),
            port,
            path: "/".into(),
        };
        assert_eq!(host_header(&t("example.com", 443)), "example.com");
        assert_eq!(host_header(&t("example.com", 8443)), "example.com:8443");
        assert_eq!(host_header(&t("2001:db8::1", 443)), "[2001:db8::1]");
        assert_eq!(host_header(&t("2001:db8::1", 8443)), "[2001:db8::1]:8443");
    }

    #[test]
    fn response_parsing_and_chunking() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\n4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n";
        let (s, h, b) = parse_response(raw).unwrap();
        assert_eq!(s, 200);
        assert_eq!(header(&h, "X-A"), Some("1"));
        assert_eq!(b, b"Wikipedia");
        assert!(parse_response(b"garbage").is_err());
        assert!(parse_response(b"SSH-2.0\r\n\r\n").is_err());
        // Truncated chunk keeps what arrived.
        assert_eq!(dechunk(b"a\r\n0123"), b"0123");
    }

    #[test]
    fn interim_responses_are_not_the_answer() {
        // RFC 9110 section 15.2: any number of 1xx responses may come first.
        let raw = b"HTTP/1.1 100 Continue\r\n\r\n\
            HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n\
            HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=63072000\r\n\r\nhello";
        let (status, headers, body) = parse_response(raw).unwrap();
        assert_eq!((status, body.as_slice()), (200, &b"hello"[..]));
        assert!(header(&headers, "strict-transport-security").is_some());
        assert_eq!(header(&headers, "link"), None);
        // Interim responses alone are no answer.
        assert!(parse_response(b"HTTP/1.1 100 Continue\r\n\r\n").is_err());
    }

    #[test]
    fn robots_preferences() {
        let body = "User-agent: *\nAllow: /\n\nUser-agent: GPTBot\nUser-agent: ClaudeBot\nDisallow: /\n\nContent-Usage: train-ai=n, search=y\n# Content-Signal: ai-train=no\n";
        let o = analyze_robots(200, body);
        assert_eq!(o.status, Status::Pass);
        assert!(o.details.iter().any(|d| d.contains("train-ai=n")));
        assert!(o.details.iter().any(|d| d.contains("ClaudeBot, GPTBot")));
        // The commented-out signal is ignored.
        assert!(!o.details.iter().any(|d| d.starts_with("Content-Signal")));
        assert_eq!(
            analyze_robots(200, "User-agent: *\nDisallow:\n").status,
            Status::Warn
        );
        assert_eq!(analyze_robots(404, "").status, Status::Warn);
    }

    #[test]
    fn security_txt_dates() {
        let today = days_from_civil(2026, 12, 11);
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        let ok = "Contact: mailto:security@example.com\nExpires: 2027-06-30T00:00:00Z\n";
        assert_eq!(analyze_security_txt(200, ok, today).status, Status::Pass);
        let old = "Contact: https://example.com/report\nExpires: 2026-01-01T00:00:00.000Z\n";
        assert_eq!(analyze_security_txt(200, old, today).status, Status::Fail);
        let far = "Contact: x\nExpires: 2030-01-01T00:00:00Z\n";
        assert_eq!(analyze_security_txt(200, far, today).status, Status::Warn);
        assert_eq!(
            analyze_security_txt(200, "Contact: x\n", today).status,
            Status::Warn
        );
        assert_eq!(
            analyze_security_txt(200, "<html>", today).status,
            Status::Warn
        );
        assert_eq!(analyze_security_txt(404, "", today).status, Status::Warn);
    }

    #[test]
    fn header_judgement() {
        let h = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<Vec<_>>()
        };
        let good = h(&[
            (
                "strict-transport-security",
                "max-age=63072000; includeSubDomains; preload",
            ),
            (
                "content-security-policy",
                "default-src 'self'; frame-ancestors 'none'",
            ),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("permissions-policy", "camera=()"),
        ]);
        assert_eq!(analyze_headers(&good).status, Status::Pass);
        // A browser applies every policy it is sent, not only the first.
        let mut two = h(&[("content-security-policy", "upgrade-insecure-requests")]);
        two.extend(good.clone());
        assert_eq!(analyze_headers(&two).status, Status::Pass);
        let short = h(&[("strict-transport-security", "max-age=300")]);
        assert_eq!(analyze_headers(&short).status, Status::Warn);
        assert_eq!(analyze_headers(&[]).status, Status::Fail);
    }

    #[test]
    fn edge_and_tls_judgement() {
        let h = vec![("cf-ray".to_owned(), "abc-LHR".to_owned())];
        assert_eq!(detect_edge(&h), Some("Cloudflare"));
        assert_eq!(detect_edge(&[]), None);
        assert_eq!(analyze_tls_version("TLSv1_3").status, Status::Pass);
        assert_eq!(analyze_tls_version("TLSv1_2").status, Status::Warn);
        assert_eq!(
            analyze_group("X25519MLKEM768", Groups::Default).status,
            Status::Pass
        );
        assert_eq!(
            analyze_group("MLKEM1024", Groups::Cnsa).status,
            Status::Pass
        );
        assert_eq!(
            analyze_group("X25519", Groups::Default).status,
            Status::Warn
        );
    }

    #[test]
    fn site_checks_are_well_formed() {
        for c in SITE_CHECKS {
            assert!(c.id.starts_with("SAIT-SITE-"));
            assert!(!c.controls.is_empty());
        }
        assert_eq!(
            finding("SAIT-SITE-UND-02", Outcome::info("x")).id,
            "SAIT-SITE-UND-02"
        );
    }
}
