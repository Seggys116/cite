//! Porkbun DNS: domains and their records over the v3 JSON API, one request per change.
//! A refusal is HTTP 400 with `"status":"ERROR"`, but a 200 whose status is not SUCCESS is one too.

use reqwest::Method;
use reqwest::header::HeaderMap;
use serde_json::{Value, json};

use crate::error::ClientError;

use super::{
    ApplyReport, Change, Http, Record, Reply, Res, TTL_AUTO, Verified, Zone, clean, full_name,
    normalize_name, relative_name, sensitive_header, split_srv, text, uint,
};

pub(super) const BASE: &str = "https://api.porkbun.com/api/json/v3";

const PAGE_SIZE: usize = 1000;
const MAX_PAGES: usize = 50;
const DEFAULT_TTL: u32 = 600;
const SHOWN_DOMAINS: usize = 5;
const BAD_KEYS: &str = "INVALID_API_KEYS_001";

pub(super) fn auth_headers(credential: &str) -> Res<HeaderMap> {
    let (key, secret) = credential.split_once(':').ok_or_else(|| {
        ClientError::Config("the Porkbun credential is the API key and the secret key".into())
    })?;
    let mut headers = HeaderMap::new();
    sensitive_header(&mut headers, "x-api-key", key)?;
    sensitive_header(&mut headers, "x-secret-api-key", secret)?;
    Ok(headers)
}

pub(super) fn error_text(_status: u16, body: &Value) -> String {
    let code = text(body, "code");
    let message = if code == BAD_KEYS {
        "Porkbun refused the API key and secret"
    } else {
        text(body, "message")
    };
    match (message.is_empty(), code.is_empty()) {
        (true, true) => String::new(),
        (true, false) => code.to_string(),
        (false, true) => message.to_string(),
        (false, false) => format!("{message} ({code})"),
    }
}

fn accepted(reply: &Reply) -> bool {
    (200..300).contains(&reply.status)
        && text(&reply.body, "status").eq_ignore_ascii_case("SUCCESS")
}

// names go into url paths, so anything that is not a plain domain is refused
fn path_domain<'a>(http: &Http, name: &'a str) -> Res<&'a str> {
    let plain = !name.is_empty()
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    if plain {
        Ok(name)
    } else {
        Err(http.fail("the domain name is not valid"))
    }
}

fn path_id<'a>(http: &Http, change: &Change, id: &'a str) -> Res<&'a str> {
    if id.is_empty() {
        return Err(http.fail(format!("{} has no record id", change.describe())));
    }
    if id.bytes().all(|b| b.is_ascii_digit()) {
        Ok(id)
    } else {
        Err(http.fail(format!(
            "the record id of {} is not valid",
            change.describe()
        )))
    }
}

async fn post(http: &Http, path: &str, body: &Value) -> Res<Reply> {
    let reply = http.raw(Method::POST, path, &[], Some(body)).await?;
    if accepted(&reply) {
        Ok(reply)
    } else {
        Err(http.status_error(&reply))
    }
}

// `start` is an offset; a page shorter than the page size is the last one
async fn all_domains(http: &Http) -> Res<Vec<Value>> {
    let mut domains = Vec::new();
    let mut start = 0usize;
    for _ in 0..MAX_PAGES {
        let reply = post(http, "/domain/listAll", &json!({ "start": start })).await?;
        let mut body = reply.body;
        let batch = match body.get_mut("domains").map(Value::take) {
            Some(Value::Array(batch)) => batch,
            _ => Vec::new(),
        };
        let got = batch.len();
        domains.extend(batch);
        if got < PAGE_SIZE {
            return Ok(domains);
        }
        start += got;
    }
    Err(http.fail("there are too many domains to list"))
}

// the flags are numbers, but a string or a boolean is read the same way
fn flag(v: &Value, key: &str) -> Option<bool> {
    let n = v.get(key)?;
    if let Some(b) = n.as_bool() {
        return Some(b);
    }
    uint(v, key).map(|n| n != 0)
}

fn api_access_warning(off: &[String]) -> Option<String> {
    if off.is_empty() {
        return None;
    }
    let mut shown = off
        .iter()
        .take(SHOWN_DOMAINS)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if off.len() > SHOWN_DOMAINS {
        shown.push_str(&format!(" and {} more", off.len() - SHOWN_DOMAINS));
    }
    Some(format!(
        "API access is off for {shown}. Switch it on for each domain in Porkbun."
    ))
}

pub(super) async fn verify(http: &Http) -> Res<Verified> {
    let domains = all_domains(http).await?;
    let count = domains.len();
    let summary = format!(
        "Keys work, {count} {}",
        if count == 1 { "domain" } else { "domains" }
    );
    let mut warnings = Vec::new();
    if count == 0 {
        warnings.push("These keys see no domains".to_string());
    }
    let off: Vec<String> = domains
        .iter()
        .filter(|d| flag(d, "apiAccess") == Some(false))
        .map(|d| text(d, "domain").trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    warnings.extend(api_access_warning(&off));
    Ok(Verified { summary, warnings })
}

fn parse_zone(v: &Value) -> Option<Zone> {
    let domain = text(v, "domain").trim();
    let name = normalize_name(domain);
    if name.is_empty() {
        return None;
    }
    let status = text(v, "status").trim().to_lowercase();
    Some(Zone {
        id: domain.to_string(),
        name,
        status: (!status.is_empty()).then_some(status),
        paused: flag(v, "apiAccess") == Some(false) || flag(v, "notLocal") == Some(true),
        ..Zone::default()
    })
}

pub(super) async fn list_zones(http: &Http) -> Res<Vec<Zone>> {
    let domains = all_domains(http).await?;
    Ok(domains.iter().filter_map(parse_zone).collect())
}

pub(super) async fn list_records(http: &Http, zone: &Zone) -> Res<Vec<Record>> {
    let path = format!("/dns/retrieve/{}", path_domain(http, &zone.name)?);
    let reply = post(http, &path, &json!({})).await?;
    let zone = normalize_name(&zone.name);
    Ok(reply
        .body
        .get("records")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| parse_record(v, &zone))
                .collect()
        })
        .unwrap_or_default())
}

fn has_priority(rtype: &str) -> bool {
    matches!(rtype, "MX" | "SRV")
}

fn is_target_type(rtype: &str) -> bool {
    matches!(rtype, "CNAME" | "NS" | "MX" | "SRV")
}

// ids and numbers come as strings; create is the one place an id is a number
fn record_id(v: &Value) -> Option<String> {
    if let Some(n) = uint(v, "id") {
        return Some(n.to_string());
    }
    Some(text(v, "id"))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_record(v: &Value, zone: &str) -> Option<Record> {
    let rtype = text(v, "type").trim().to_ascii_uppercase();
    if rtype.is_empty() {
        return None;
    }
    let id = record_id(v)?;
    let content = text(v, "content");
    // the target is the last word of every type that has one, so one trim covers SRV too
    let content = if is_target_type(&rtype) {
        content.trim().trim_end_matches('.').to_string()
    } else {
        content.to_string()
    };
    Some(Record {
        id,
        name: full_name(text(v, "name"), zone),
        content,
        ttl: uint(v, "ttl")
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(DEFAULT_TTL),
        priority: has_priority(&rtype).then(|| {
            uint(v, "prio")
                .and_then(|n| u16::try_from(n).ok())
                .unwrap_or(0)
        }),
        comment: text(v, "notes").to_string(),
        rtype,
        ..Record::default()
    })
}

// the name goes without the domain: empty for the apex, `*` for the wildcard
fn record_body(zone: &str, r: &Record) -> std::result::Result<Value, String> {
    let name = match relative_name(&r.name, zone).as_str() {
        "@" => String::new(),
        rel => rel.to_string(),
    };
    let content = if is_target_type(&r.rtype) {
        r.content.trim().trim_end_matches('.').to_string()
    } else {
        r.content.clone()
    };
    if r.rtype == "SRV" && split_srv(&content).is_none() {
        return Err(format!(
            "the SRV value of {} must be weight, port and target",
            r.name
        ));
    }
    let ttl = if r.ttl == TTL_AUTO {
        DEFAULT_TTL
    } else {
        r.ttl
    };
    let mut body = json!({
        "name": name,
        "type": r.rtype,
        "content": content,
        "ttl": ttl,
        "notes": r.comment,
    });
    if has_priority(&r.rtype) {
        let prio = r
            .priority
            .ok_or_else(|| format!("the {} record {} needs a priority", r.rtype, r.name))?;
        body["prio"] = Value::from(prio);
    }
    Ok(body)
}

struct Prepared {
    path: String,
    body: Value,
}

fn prepare(http: &Http, zone: &str, change: &Change) -> Res<Prepared> {
    let body = |r: &Record| record_body(zone, r).map_err(|m| http.fail(m));
    Ok(match change {
        Change::Create(r) => Prepared {
            path: format!("/dns/create/{zone}"),
            body: body(r)?,
        },
        Change::Update { before, after } => {
            let id = if after.id.is_empty() {
                &before.id
            } else {
                &after.id
            };
            Prepared {
                path: format!("/dns/edit/{zone}/{}", path_id(http, change, id)?),
                body: body(after)?,
            }
        }
        Change::Delete(r) => Prepared {
            path: format!("/dns/delete/{zone}/{}", path_id(http, change, &r.id)?),
            body: json!({}),
        },
    })
}

// the provider's own text, without the "Porkbun (400): " lead the caller adds
fn reason(http: &Http, reply: &Reply) -> String {
    let full = http.status_error(reply).to_string();
    match full.split_once("): ") {
        Some((_, rest)) => rest.to_string(),
        None => full,
    }
}

fn transport_reason(http: &Http, err: &ClientError) -> String {
    let text = err.to_string();
    let lead = format!("{}: ", http.provider());
    clean(text.strip_prefix(&lead).unwrap_or(&text))
}

fn collect_warnings(warnings: &mut Vec<String>, body: &Value) {
    let Some(list) = body.get("warnings").and_then(Value::as_array) else {
        return;
    };
    for warning in list.iter().filter_map(Value::as_str) {
        let warning = clean(warning);
        if !warning.is_empty() && !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
}

pub(super) async fn apply(http: &Http, zone: &Zone, changes: &[Change]) -> Res<ApplyReport> {
    let mut report = ApplyReport::default();
    if changes.is_empty() {
        return Ok(report);
    }
    let zone_name = normalize_name(&zone.name);
    path_domain(http, &zone_name)?;
    // every body is built first so a malformed record stops the run before anything is sent
    let requests = changes
        .iter()
        .map(|change| prepare(http, &zone_name, change))
        .collect::<Res<Vec<_>>>()?;
    for (change, request) in changes.iter().zip(&requests) {
        let sent = http
            .raw(Method::POST, &request.path, &[], Some(&request.body))
            .await;
        let why = match sent {
            Ok(reply) if accepted(&reply) => {
                report.applied += 1;
                collect_warnings(&mut report.warnings, &reply.body);
                continue;
            }
            Ok(reply) => reason(http, &reply),
            Err(err) => transport_reason(http, &err),
        };
        report.failed.push((change.describe(), why));
    }
    Ok(report)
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
    fn credentials_become_two_sensitive_headers() {
        let headers = auth_headers("pk1_a:sk1_b").expect("headers");
        let key = headers.get("x-api-key").expect("key");
        let secret = headers.get("x-secret-api-key").expect("secret");
        assert_eq!(key, "pk1_a");
        assert_eq!(secret, "sk1_b");
        assert!(key.is_sensitive() && secret.is_sensitive());
        assert!(auth_headers("no-colon").is_err());
    }

    #[test]
    fn provider_errors_carry_their_code_and_bad_keys_get_a_plain_message() {
        let body = json!({ "status": "ERROR", "code": "DUPLICATE_RECORD", "message": "duplicate" });
        assert_eq!(error_text(400, &body), "duplicate (DUPLICATE_RECORD)");
        let keys =
            json!({ "status": "ERROR", "code": "INVALID_API_KEYS_001", "message": "Invalid" });
        assert_eq!(
            error_text(400, &keys),
            "Porkbun refused the API key and secret (INVALID_API_KEYS_001)"
        );
        assert_eq!(error_text(400, &json!({ "message": "plain" })), "plain");
        assert_eq!(error_text(400, &json!({ "code": "X" })), "X");
        assert_eq!(error_text(500, &Value::Null), "");
    }

    #[test]
    fn flags_read_numbers_strings_and_booleans() {
        let v = json!({ "a": 1, "b": 0, "c": "1", "d": "0", "e": true, "f": null });
        assert_eq!(flag(&v, "a"), Some(true));
        assert_eq!(flag(&v, "b"), Some(false));
        assert_eq!(flag(&v, "c"), Some(true));
        assert_eq!(flag(&v, "d"), Some(false));
        assert_eq!(flag(&v, "e"), Some(true));
        assert_eq!(flag(&v, "f"), None);
        assert_eq!(flag(&v, "missing"), None);
    }

    #[test]
    fn the_api_access_warning_lists_five_domains_then_a_count() {
        assert_eq!(api_access_warning(&[]), None);
        let two = ["a.com".to_string(), "b.com".to_string()];
        assert_eq!(
            api_access_warning(&two).as_deref(),
            Some("API access is off for a.com, b.com. Switch it on for each domain in Porkbun.")
        );
        let seven: Vec<String> = (1..=7).map(|i| format!("d{i}.com")).collect();
        assert_eq!(
            api_access_warning(&seven).as_deref(),
            Some(
                "API access is off for d1.com, d2.com, d3.com, d4.com, d5.com and 2 more. Switch it on for each domain in Porkbun."
            )
        );
    }

    #[test]
    fn zones_are_paused_without_api_access_or_when_managed_elsewhere() {
        let ok = parse_zone(
            &json!({ "domain": "Example.com", "status": "ACTIVE", "apiAccess": 1, "notLocal": 0 }),
        )
        .expect("zone");
        assert_eq!(ok.id, "Example.com");
        assert_eq!(ok.name, "example.com");
        assert_eq!(ok.status.as_deref(), Some("active"));
        assert!(!ok.paused);
        let off =
            parse_zone(&json!({ "domain": "a.com", "apiAccess": 0, "notLocal": 0 })).expect("zone");
        assert!(off.paused);
        let remote = parse_zone(&json!({ "domain": "a.com", "apiAccess": "1", "notLocal": "1" }))
            .expect("zone");
        assert!(remote.paused);
        assert!(parse_zone(&json!({ "status": "ACTIVE" })).is_none());
    }

    #[test]
    fn records_are_read_from_strings_with_full_names() {
        let v = json!({
            "id": "106926659", "name": "mail.example.com", "type": "mx",
            "content": "mx.example.net.", "ttl": "3600", "prio": "10", "notes": "mail",
        });
        let r = parse_record(&v, "example.com").expect("record");
        assert_eq!(r.id, "106926659");
        assert_eq!(r.rtype, "MX");
        assert_eq!(r.name, "mail.example.com");
        assert_eq!(r.content, "mx.example.net");
        assert_eq!(r.ttl, 3600);
        assert_eq!(r.priority, Some(10));
        assert_eq!(r.comment, "mail");
        assert!(!r.proxied && !r.proxiable);

        let apex = json!({
            "id": "1", "name": "example.com", "type": "A", "content": "1.2.3.4",
            "ttl": "600", "prio": "0", "notes": null,
        });
        let r = parse_record(&apex, "example.com").expect("apex");
        assert_eq!(r.name, "example.com");
        assert_eq!(r.priority, None);
        assert_eq!(r.comment, "");

        let srv = json!({
            "id": "2", "name": "_sip._tcp.example.com", "type": "SRV",
            "content": "5 5060 sip.example.com.", "ttl": "600", "prio": null,
        });
        let r = parse_record(&srv, "example.com").expect("srv");
        assert_eq!(r.content, "5 5060 sip.example.com");
        assert_eq!(r.priority, Some(0));

        let txt =
            json!({ "id": "3", "name": "example.com", "type": "TXT", "content": "v=spf1 -all." });
        assert_eq!(
            parse_record(&txt, "example.com").expect("txt").content,
            "v=spf1 -all."
        );
        assert_eq!(
            parse_record(&txt, "example.com").expect("txt").ttl,
            DEFAULT_TTL
        );
    }

    #[test]
    fn bodies_use_relative_names_and_always_carry_notes() {
        let body =
            record_body("example.com", &rec("A", "www.example.com", "192.0.2.1")).expect("a");
        assert_eq!(
            body,
            json!({ "name": "www", "type": "A", "content": "192.0.2.1", "ttl": 600, "notes": "" })
        );
        let mut apex = rec("TXT", "example.com", "v=spf1 -all");
        apex.comment = "spf".into();
        apex.ttl = 900;
        let body = record_body("example.com", &apex).expect("txt");
        assert_eq!(body["name"], "");
        assert_eq!(body["ttl"], 900);
        assert_eq!(body["notes"], "spf");
        assert!(body.get("prio").is_none());
        let wild =
            record_body("example.com", &rec("A", "*.example.com", "192.0.2.1")).expect("wild");
        assert_eq!(wild["name"], "*");
        let mut mx = rec("MX", "example.com", "mail.example.com.");
        mx.priority = Some(10);
        let body = record_body("example.com", &mx).expect("mx");
        assert_eq!(body["prio"], 10);
        assert_eq!(body["content"], "mail.example.com");
    }

    #[test]
    fn a_missing_priority_or_a_malformed_srv_is_refused() {
        assert!(record_body("example.com", &rec("MX", "example.com", "mail.example.com")).is_err());
        let mut srv = rec("SRV", "_sip._tcp.example.com", "5 x sip.example.com");
        srv.priority = Some(10);
        assert!(record_body("example.com", &srv).is_err());
        srv.content = "5 5060 sip.example.com".into();
        let body = record_body("example.com", &srv).expect("srv");
        assert_eq!(body["name"], "_sip._tcp");
        assert_eq!(body["content"], "5 5060 sip.example.com");
        assert_eq!(body["prio"], 10);
    }

    #[test]
    fn warnings_are_collected_once_each() {
        let mut out = Vec::new();
        collect_warnings(
            &mut out,
            &json!({ "status": "SUCCESS", "warnings": ["a", "b"] }),
        );
        collect_warnings(
            &mut out,
            &json!({ "status": "SUCCESS", "warnings": ["b", "c", 4] }),
        );
        collect_warnings(&mut out, &json!({ "status": "SUCCESS" }));
        assert_eq!(out, ["a", "b", "c"]);
    }
}
