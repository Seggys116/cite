//! DNS provider clients and the planner that brings a zone in line with the sites on the nodes.
//! Record names are full, lower case, no trailing dot; priority is its own field, not in `content`.

use std::fmt;
use std::time::Duration;

use bytes::BytesMut;
use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};
use reqwest::{Method, StatusCode};
use serde_json::Value;

use crate::error::ClientError;

pub mod cloudflare;
pub mod digitalocean;
pub mod hetzner;
pub mod plan;
pub mod porkbun;

pub type Res<T> = std::result::Result<T, ClientError>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REPLY_BYTES: usize = 16 * 1024 * 1024;
const MAX_RETRY_WAIT: Duration = Duration::from_secs(10);
const MAX_ERROR_CHARS: usize = 300;
pub const MAX_CREDENTIAL_BYTES: usize = 512;

// record TTL that means "let the provider choose"
pub const TTL_AUTO: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProviderKind {
    Cloudflare,
    Hetzner,
    DigitalOcean,
    Porkbun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    pub proxy: bool,
    pub comments: bool,
    pub tags: bool,
    // several changes in one request that apply together or not at all
    pub atomic_batch: bool,
    pub min_ttl: u32,
    pub max_ttl: u32,
    // the provider has an automatic TTL (TTL_AUTO); otherwise it is mapped to its default
    pub auto_ttl: bool,
}

impl ProviderKind {
    pub const ALL: [ProviderKind; 4] = [
        ProviderKind::Cloudflare,
        ProviderKind::Hetzner,
        ProviderKind::DigitalOcean,
        ProviderKind::Porkbun,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Hetzner => "hetzner",
            Self::DigitalOcean => "digitalocean",
            Self::Porkbun => "porkbun",
        }
    }

    pub fn parse(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.slug() == slug)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Cloudflare => "Cloudflare",
            Self::Hetzner => "Hetzner",
            Self::DigitalOcean => "DigitalOcean",
            Self::Porkbun => "Porkbun",
        }
    }

    pub fn capabilities(self) -> Capabilities {
        match self {
            Self::Cloudflare => Capabilities {
                proxy: true,
                comments: true,
                tags: true,
                atomic_batch: true,
                min_ttl: 60,
                max_ttl: 86_400,
                auto_ttl: true,
            },
            Self::Hetzner => Capabilities {
                proxy: false,
                comments: true,
                tags: false,
                atomic_batch: false,
                min_ttl: 60,
                max_ttl: 2_147_483_647,
                auto_ttl: false,
            },
            Self::DigitalOcean => Capabilities {
                proxy: false,
                comments: false,
                tags: false,
                atomic_batch: false,
                min_ttl: 30,
                max_ttl: 2_147_483_647,
                auto_ttl: false,
            },
            Self::Porkbun => Capabilities {
                proxy: false,
                comments: true,
                tags: false,
                atomic_batch: false,
                min_ttl: 600,
                max_ttl: 86_400,
                auto_ttl: false,
            },
        }
    }

    // a key and a secret joined by a colon
    pub fn credential_is_pair(self) -> bool {
        matches!(self, Self::Porkbun)
    }

    // only Cloudflare accepts a link that pre-fills the scopes
    pub fn token_url(self) -> &'static str {
        match self {
            Self::Cloudflare => CLOUDFLARE_TOKEN_URL,
            Self::Hetzner => "https://console.hetzner.com/",
            Self::DigitalOcean => "https://cloud.digitalocean.com/account/api/tokens",
            Self::Porkbun => "https://porkbun.com/account/api",
        }
    }

    pub fn token_steps(self) -> &'static str {
        match self {
            Self::Cloudflare => {
                "Opens Cloudflare with a token that has Zone: Read and DNS: Edit already ticked. Press Continue to summary, then Create Token, and paste the token here."
            }
            Self::Hetzner => {
                "In the Hetzner Console open the project that holds your zones, then Security, API tokens, and create a token with Read & Write. Tokens from the old DNS Console do not work."
            }
            Self::DigitalOcean => {
                "Create a personal access token with a custom scope: domain read, create, update and delete."
            }
            Self::Porkbun => {
                "Create an API key and secret, and switch on API access for each domain you want to manage."
            }
        }
    }

    pub fn credential_hint(self) -> &'static str {
        match self {
            Self::Cloudflare => "API token",
            Self::Hetzner => "Project API token",
            Self::DigitalOcean => "Personal access token",
            Self::Porkbun => "API key and secret key",
        }
    }
}

// pre-fills Zone: Read and DNS: Edit for every zone on the create-token page
pub const CLOUDFLARE_TOKEN_URL: &str = "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%5D&accountId=%2A&zoneId=all&name=Cite%20DNS";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Zone {
    // the domain name where the provider has no other id
    pub id: String,
    // lower case, no trailing dot
    pub name: String,
    pub status: Option<String>,
    pub nameservers: Vec<String>,
    pub account: Option<String>,
    // decides some limits, such as Cloudflare comment length
    pub plan: Option<String>,
    // changes are refused or do not go live (a paused zone, or API access switched off)
    pub paused: bool,
}

impl Zone {
    pub fn max_comment(&self, kind: ProviderKind) -> Option<usize> {
        match kind {
            ProviderKind::Cloudflare => {
                let free = self
                    .plan
                    .as_deref()
                    .is_none_or(|p| p.to_ascii_lowercase().contains("free"));
                Some(if free { 100 } else { 500 })
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    // empty until the provider has created the record
    pub id: String,
    // upper case
    pub rtype: String,
    // full name, lower case, no trailing dot; `*.example.com` for a wildcard
    pub name: String,
    // the value without its priority; for SRV it is `weight port target`
    pub content: String,
    // seconds, or TTL_AUTO
    pub ttl: u32,
    // MX and SRV only
    pub priority: Option<u16>,
    pub proxied: bool,
    // whether the provider lets this record be proxied (Cloudflare A, AAAA and CNAME)
    pub proxiable: bool,
    pub comment: String,
    pub tags: Vec<String>,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            id: String::new(),
            rtype: "A".into(),
            name: String::new(),
            content: String::new(),
            ttl: TTL_AUTO,
            priority: None,
            proxied: false,
            proxiable: false,
            comment: String::new(),
            tags: Vec::new(),
        }
    }
}

// other types are listed and left alone
pub const EDITABLE_TYPES: [&str; 8] = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"];

impl Record {
    pub fn editable(&self) -> bool {
        EDITABLE_TYPES.contains(&self.rtype.as_str())
    }

    pub fn proxy_type(&self) -> bool {
        matches!(self.rtype.as_str(), "A" | "AAAA" | "CNAME")
    }

    // the group a change to this record competes in: same name and type
    pub fn set_key(&self) -> (String, String) {
        (self.name.clone(), self.rtype.clone())
    }

    pub fn same_settings(&self, other: &Record) -> bool {
        self.rtype == other.rtype
            && self.name == other.name
            && self.content == other.content
            && self.ttl == other.ttl
            && self.priority == other.priority
            && self.proxied == other.proxied
            && self.comment == other.comment
            && self.tags == other.tags
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    // its id is ignored
    Create(Record),
    // `before` is needed by providers that store sets of records, to rewrite the set
    Update { before: Record, after: Record },
    Delete(Record),
}

impl Change {
    pub fn describe(&self) -> String {
        match self {
            Self::Create(r) => format!("create {} {}", r.rtype, r.name),
            Self::Update { after, .. } => format!("update {} {}", after.rtype, after.name),
            Self::Delete(r) => format!("delete {} {}", r.rtype, r.name),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplyReport {
    pub applied: usize,
    // each failed change and the provider's reason
    pub failed: Vec<(String, String)>,
    // provider notes that did not stop a change, such as nameservers that are not its own
    pub warnings: Vec<String>,
}

impl ApplyReport {
    pub fn ok(&self) -> bool {
        self.failed.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verified {
    pub summary: String,
    pub warnings: Vec<String>,
}

// cheap to clone; the connection pool is shared
#[derive(Clone)]
pub struct DnsClient {
    kind: ProviderKind,
    http: Http,
}

impl fmt::Debug for DnsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsClient")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl DnsClient {
    pub fn new(kind: ProviderKind, credential: &str) -> Res<Self> {
        let base = match kind {
            ProviderKind::Cloudflare => cloudflare::BASE,
            ProviderKind::Hetzner => hetzner::BASE,
            ProviderKind::DigitalOcean => digitalocean::BASE,
            ProviderKind::Porkbun => porkbun::BASE,
        };
        Self::with_base(kind, credential, base)
    }

    // plain http is refused unless it is a loopback address, so a credential is never sent in the clear
    pub fn with_base(kind: ProviderKind, credential: &str, base: &str) -> Res<Self> {
        check_credential(kind, credential)?;
        check_base(base)?;
        let (headers, error_text) = match kind {
            ProviderKind::Cloudflare => (
                cloudflare::auth_headers(credential)?,
                cloudflare::error_text as ErrorText,
            ),
            ProviderKind::Hetzner => (
                bearer_headers(credential)?,
                hetzner::error_text as ErrorText,
            ),
            ProviderKind::DigitalOcean => (
                bearer_headers(credential)?,
                digitalocean::error_text as ErrorText,
            ),
            ProviderKind::Porkbun => (
                porkbun::auth_headers(credential)?,
                porkbun::error_text as ErrorText,
            ),
        };
        let http = Http::new(kind.label(), base, headers, error_text)?;
        Ok(Self { kind, http })
    }

    pub fn kind(&self) -> ProviderKind {
        self.kind
    }

    pub async fn verify(&self) -> Res<Verified> {
        match self.kind {
            ProviderKind::Cloudflare => cloudflare::verify(&self.http).await,
            ProviderKind::Hetzner => hetzner::verify(&self.http).await,
            ProviderKind::DigitalOcean => digitalocean::verify(&self.http).await,
            ProviderKind::Porkbun => porkbun::verify(&self.http).await,
        }
    }

    pub async fn list_zones(&self) -> Res<Vec<Zone>> {
        let mut zones = match self.kind {
            ProviderKind::Cloudflare => cloudflare::list_zones(&self.http).await?,
            ProviderKind::Hetzner => hetzner::list_zones(&self.http).await?,
            ProviderKind::DigitalOcean => digitalocean::list_zones(&self.http).await?,
            ProviderKind::Porkbun => porkbun::list_zones(&self.http).await?,
        };
        zones.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(zones)
    }

    pub async fn list_records(&self, zone: &Zone) -> Res<Vec<Record>> {
        let mut records = match self.kind {
            ProviderKind::Cloudflare => cloudflare::list_records(&self.http, zone).await?,
            ProviderKind::Hetzner => hetzner::list_records(&self.http, zone).await?,
            ProviderKind::DigitalOcean => digitalocean::list_records(&self.http, zone).await?,
            ProviderKind::Porkbun => porkbun::list_records(&self.http, zone).await?,
        };
        records.sort_by(|a, b| {
            record_order(a)
                .cmp(&record_order(b))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.content.cmp(&b.content))
        });
        Ok(records)
    }

    // a failed change is reported and the rest still run, except where the provider's batch is
    // atomic and the whole chunk fails
    pub async fn apply(&self, zone: &Zone, changes: &[Change]) -> Res<ApplyReport> {
        for change in changes {
            self.check_change(change)?;
        }
        match self.kind {
            ProviderKind::Cloudflare => cloudflare::apply(&self.http, zone, changes).await,
            ProviderKind::Hetzner => hetzner::apply(&self.http, zone, changes).await,
            ProviderKind::DigitalOcean => digitalocean::apply(&self.http, zone, changes).await,
            ProviderKind::Porkbun => porkbun::apply(&self.http, zone, changes).await,
        }
    }

    fn check_change(&self, change: &Change) -> Res<()> {
        match change {
            Change::Create(r) | Change::Delete(r) => validate_record(self.kind, r),
            Change::Update { after, .. } => validate_record(self.kind, after),
        }
    }
}

// records sort by how people read a zone: apex-ish types first
fn record_order(r: &Record) -> usize {
    [
        "A", "AAAA", "CNAME", "ALIAS", "MX", "TXT", "NS", "SRV", "CAA",
    ]
    .iter()
    .position(|t| *t == r.rtype)
    .unwrap_or(99)
}

pub fn validate_record(kind: ProviderKind, r: &Record) -> Res<()> {
    let caps = kind.capabilities();
    let fail = |m: String| Err(ClientError::Provider(format!("{}: {m}", kind.label())));
    if !r.editable() {
        return fail(format!("{} records cannot be changed here", r.rtype));
    }
    if r.name.is_empty() || r.name.len() > 253 || r.name.contains(char::is_whitespace) {
        return fail(format!("{:?} is not a valid record name", r.name));
    }
    if r.content.trim().is_empty() {
        return fail("the value is empty".into());
    }
    if r.content.contains(['\n', '\r']) {
        return fail("the value has a line break".into());
    }
    let wants_priority = matches!(r.rtype.as_str(), "MX" | "SRV");
    if wants_priority && r.priority.is_none() {
        return fail(format!("{} needs a priority", r.rtype));
    }
    if !wants_priority && r.priority.is_some() {
        return fail(format!("{} has no priority", r.rtype));
    }
    if r.ttl != TTL_AUTO && (r.ttl < caps.min_ttl || r.ttl > caps.max_ttl) {
        return fail(format!(
            "the TTL must be Auto or between {} and {} seconds",
            caps.min_ttl, caps.max_ttl
        ));
    }
    if r.proxied && !caps.proxy {
        return fail("this provider has no proxy".into());
    }
    if r.proxied && !r.proxy_type() {
        return fail(format!("{} records cannot be proxied", r.rtype));
    }
    if r.proxied && r.ttl != TTL_AUTO {
        return fail("a proxied record has an automatic TTL".into());
    }
    if !r.comment.is_empty() && !caps.comments {
        return fail("this provider keeps no comments".into());
    }
    if r.comment.contains(['\n', '\r']) {
        return fail("a comment is one line".into());
    }
    if !r.tags.is_empty() && !caps.tags {
        return fail("this provider has no tags".into());
    }
    Ok(())
}

pub fn check_credential(kind: ProviderKind, credential: &str) -> Res<()> {
    let fail = |m: &str| Err(ClientError::Provider(format!("{}: {m}", kind.label())));
    if credential.is_empty() {
        return fail("paste the credential first");
    }
    if credential.len() > MAX_CREDENTIAL_BYTES {
        return fail("that credential is too long");
    }
    if !credential.bytes().all(|b| b.is_ascii_graphic()) {
        return fail("that credential has spaces or characters a credential never has");
    }
    if kind.credential_is_pair() {
        match credential.split_once(':') {
            Some((a, b)) if !a.is_empty() && !b.is_empty() && !b.contains(':') => {}
            _ => return fail("give the API key and the secret key"),
        }
    }
    Ok(())
}

// the form the keychain entry holds a key and secret in
pub fn join_pair(key: &str, secret: &str) -> String {
    format!("{}:{}", key.trim(), secret.trim())
}

fn check_base(base: &str) -> Res<()> {
    let bad = || {
        Err(ClientError::Config(format!(
            "invalid provider url {base:?}"
        )))
    };
    if base.ends_with('/') {
        return bad();
    }
    if base.starts_with("https://") {
        return Ok(());
    }
    let local = ["http://127.0.0.1", "http://localhost", "http://[::1]"]
        .iter()
        .any(|p| {
            base.strip_prefix(p)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/']))
        });
    if local { Ok(()) } else { bad() }
}

pub(crate) fn bearer_headers(credential: &str) -> Res<HeaderMap> {
    let mut headers = HeaderMap::new();
    let mut value = HeaderValue::from_str(&format!("Bearer {credential}"))
        .map_err(|_| ClientError::Config("the credential is not a valid header value".into()))?;
    value.set_sensitive(true);
    headers.insert(reqwest::header::AUTHORIZATION, value);
    Ok(headers)
}

pub(crate) fn sensitive_header(
    headers: &mut HeaderMap,
    name: &'static str,
    value: &str,
) -> Res<()> {
    let mut v = HeaderValue::from_str(value)
        .map_err(|_| ClientError::Config("the credential is not a valid header value".into()))?;
    v.set_sensitive(true);
    headers.insert(HeaderName::from_static(name), v);
    Ok(())
}

type ErrorText = fn(u16, &Value) -> String;

pub(crate) struct Reply {
    pub status: u16,
    pub body: Value,
}

// one pooled client, a body cap, one retry after a 429, and error text that never contains the credential
#[derive(Clone)]
pub(crate) struct Http {
    provider: &'static str,
    client: reqwest::Client,
    base: String,
    error_text: ErrorText,
}

impl Http {
    fn new(
        provider: &'static str,
        base: &str,
        headers: HeaderMap,
        error_text: ErrorText,
    ) -> Res<Self> {
        let client = cite_tls::client_builder()
            .default_headers(headers)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("cite-desktop")
            .build()
            .map_err(|e| ClientError::Config(format!("cannot build the http client: {e}")))?;
        Ok(Self {
            provider,
            client,
            base: base.to_string(),
            error_text,
        })
    }

    pub fn provider(&self) -> &'static str {
        self.provider
    }

    pub fn fail(&self, message: impl fmt::Display) -> ClientError {
        ClientError::Provider(format!("{}: {message}", self.provider))
    }

    // returns whatever status came back; only transport trouble is an error
    pub async fn raw(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Res<Reply> {
        let mut retried = false;
        loop {
            let mut req = self
                .client
                .request(method.clone(), format!("{}{path}", self.base));
            if !query.is_empty() {
                req = req.query(query);
            }
            if let Some(body) = body {
                req = req.json(body);
            }
            let resp = req.send().await.map_err(|e| self.transport(e))?;
            let status = resp.status();
            if status == StatusCode::TOO_MANY_REQUESTS && !retried {
                let wait = retry_wait(resp.headers());
                // a long wait is not worth holding the screen for
                if wait <= MAX_RETRY_WAIT {
                    retried = true;
                    tokio::time::sleep(wait).await;
                    continue;
                }
            }
            let bytes = read_capped(resp).await.map_err(|m| self.fail(m))?;
            let body = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap_or(Value::Null)
            };
            return Ok(Reply {
                status: status.as_u16(),
                body,
            });
        }
    }

    // like `raw`, but a status outside 200 to 299 is an error carrying the provider's own message
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Res<Reply> {
        let reply = self.raw(method, path, query, body).await?;
        if (200..300).contains(&reply.status) {
            return Ok(reply);
        }
        Err(self.status_error(&reply))
    }

    pub fn status_error(&self, reply: &Reply) -> ClientError {
        let text = clean((self.error_text)(reply.status, &reply.body));
        let text = if text.is_empty() {
            "the request failed".to_string()
        } else {
            text
        };
        let mut out = format!("{} ({}): {text}", self.provider, reply.status);
        if reply.status == 429 {
            out.push_str(". Wait a minute and try again");
        }
        ClientError::Provider(out)
    }

    fn transport(&self, err: reqwest::Error) -> ClientError {
        let mut text = err.to_string();
        let mut source = std::error::Error::source(&err);
        while let Some(next) = source {
            text.push_str(": ");
            text.push_str(&next.to_string());
            source = next.source();
        }
        if err.is_timeout() {
            text = "request timed out".into();
        }
        self.fail(format!("cannot reach {}: {}", self.provider, clean(text)))
    }
}

fn retry_wait(headers: &HeaderMap) -> Duration {
    headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(2))
}

async fn read_capped(resp: reqwest::Response) -> std::result::Result<Vec<u8>, String> {
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_REPLY_BYTES as u64)
    {
        return Err("the reply is larger than 16 MiB".into());
    }
    let mut buf = BytesMut::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("the reply broke off: {e}"))?;
        if buf.len() + chunk.len() > MAX_REPLY_BYTES {
            return Err("the reply is larger than 16 MiB".into());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf.to_vec())
}

// provider text is shown to the person, so it is cut to one short printable line
pub(crate) fn clean(text: impl AsRef<str>) -> String {
    let one_line: String = text
        .as_ref()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = one_line.split_whitespace().collect::<Vec<_>>().join(" ");
    trimmed.chars().take(MAX_ERROR_CHARS).collect()
}

pub(crate) fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

pub(crate) fn uint(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(|n| {
        n.as_u64()
            .or_else(|| n.as_str().and_then(|s| s.trim().parse().ok()))
    })
}

pub fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

// `@` or empty is the apex
pub fn full_name(relative: &str, zone: &str) -> String {
    let rel = relative.trim().trim_end_matches('.');
    if rel.is_empty() || rel == "@" {
        return normalize_name(zone);
    }
    let rel = normalize_name(rel);
    let zone = normalize_name(zone);
    if rel == zone || rel.ends_with(&format!(".{zone}")) {
        rel
    } else {
        format!("{rel}.{zone}")
    }
}

pub fn relative_name(full: &str, zone: &str) -> String {
    let full = normalize_name(full);
    let zone = normalize_name(zone);
    if full == zone {
        return "@".into();
    }
    match full.strip_suffix(&format!(".{zone}")) {
        Some(rel) => rel.to_string(),
        None => full,
    }
}

pub fn split_srv(content: &str) -> Option<(u16, u16, String)> {
    let mut parts = content.split_whitespace();
    let weight = parts.next()?.parse().ok()?;
    let port = parts.next()?.parse().ok()?;
    let target = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    Some((weight, port, target.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(rtype: &str, name: &str, content: &str) -> Record {
        Record {
            rtype: rtype.into(),
            name: name.into(),
            content: content.into(),
            ..Record::default()
        }
    }

    #[test]
    fn names_round_trip_between_full_and_relative() {
        assert_eq!(full_name("@", "Example.com."), "example.com");
        assert_eq!(full_name("", "example.com"), "example.com");
        assert_eq!(full_name("www", "example.com"), "www.example.com");
        assert_eq!(
            full_name("www.example.com.", "example.com"),
            "www.example.com"
        );
        assert_eq!(full_name("*", "example.com"), "*.example.com");
        assert_eq!(relative_name("example.com", "example.com"), "@");
        assert_eq!(relative_name("a.b.example.com", "example.com"), "a.b");
        assert_eq!(relative_name("other.net", "example.com"), "other.net");
    }

    #[test]
    fn kinds_parse_from_their_slugs() {
        for kind in ProviderKind::ALL {
            assert_eq!(ProviderKind::parse(kind.slug()), Some(kind));
        }
        assert_eq!(ProviderKind::parse("route53"), None);
    }

    #[test]
    fn credentials_are_checked_before_they_are_used() {
        assert!(check_credential(ProviderKind::Cloudflare, "abc123").is_ok());
        assert!(check_credential(ProviderKind::Cloudflare, "").is_err());
        assert!(check_credential(ProviderKind::Cloudflare, "has space").is_err());
        assert!(check_credential(ProviderKind::Cloudflare, &"x".repeat(600)).is_err());
        assert!(check_credential(ProviderKind::Porkbun, "pk1_a:sk1_b").is_ok());
        assert!(check_credential(ProviderKind::Porkbun, "pk1_a").is_err());
        assert!(check_credential(ProviderKind::Porkbun, ":sk1_b").is_err());
        assert_eq!(join_pair(" a ", " b "), "a:b");
    }

    #[test]
    fn plain_http_is_only_for_loopback() {
        assert!(check_base("https://api.example.com/v4").is_ok());
        assert!(check_base("http://127.0.0.1:8080").is_ok());
        assert!(check_base("http://localhost:9").is_ok());
        assert!(check_base("http://127.0.0.1.evil.com").is_err());
        assert!(check_base("http://example.com").is_err());
        assert!(check_base("https://api.example.com/").is_err());
    }

    #[test]
    fn a_record_is_checked_against_what_its_provider_can_store() {
        let mut a = rec("A", "www.example.com", "192.0.2.1");
        assert!(validate_record(ProviderKind::Cloudflare, &a).is_ok());
        a.proxied = true;
        assert!(validate_record(ProviderKind::Cloudflare, &a).is_ok());
        assert!(validate_record(ProviderKind::Hetzner, &a).is_err());
        a.ttl = 300;
        assert!(validate_record(ProviderKind::Cloudflare, &a).is_err());
        a.proxied = false;
        assert!(validate_record(ProviderKind::Cloudflare, &a).is_ok());
        a.ttl = 5;
        assert!(validate_record(ProviderKind::Cloudflare, &a).is_err());
        let mut mx = rec("MX", "example.com", "mail.example.com");
        assert!(validate_record(ProviderKind::Cloudflare, &mx).is_err());
        mx.priority = Some(10);
        assert!(validate_record(ProviderKind::Cloudflare, &mx).is_ok());
        let mut txt = rec("TXT", "example.com", "v=spf1 -all");
        txt.proxied = true;
        assert!(validate_record(ProviderKind::Cloudflare, &txt).is_err());
        txt.proxied = false;
        txt.comment = "x".into();
        assert!(validate_record(ProviderKind::DigitalOcean, &txt).is_err());
        let ds = rec("DS", "example.com", "1 2 3 abc");
        assert!(validate_record(ProviderKind::Cloudflare, &ds).is_err());
    }

    #[test]
    fn srv_content_splits_into_weight_port_and_target() {
        assert_eq!(
            split_srv("5 5060 sip.example.com"),
            Some((5, 5060, "sip.example.com".into()))
        );
        assert_eq!(split_srv("5 x sip.example.com"), None);
        assert_eq!(split_srv("5 5060"), None);
        assert_eq!(split_srv("5 5060 a b"), None);
    }

    #[test]
    fn provider_text_is_one_short_line() {
        let long = format!("bad\nthing\t{}", "x".repeat(900));
        let out = clean(long);
        assert!(!out.contains('\n') && out.len() <= MAX_ERROR_CHARS);
        assert!(out.starts_with("bad thing"));
    }

    #[test]
    fn cloudflare_comment_limits_follow_the_plan() {
        let mut z = Zone::default();
        assert_eq!(z.max_comment(ProviderKind::Cloudflare), Some(100));
        z.plan = Some("Pro Website".into());
        assert_eq!(z.max_comment(ProviderKind::Cloudflare), Some(500));
        assert_eq!(z.max_comment(ProviderKind::Hetzner), None);
    }

    #[test]
    fn the_cloudflare_token_link_asks_for_zone_read_and_dns_edit() {
        assert!(
            CLOUDFLARE_TOKEN_URL.starts_with("https://dash.cloudflare.com/profile/api-tokens?")
        );
        assert!(CLOUDFLARE_TOKEN_URL.contains("%22key%22%3A%22dns%22%2C%22type%22%3A%22edit%22"));
        assert!(CLOUDFLARE_TOKEN_URL.contains("%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22"));
    }
}
