//! DigitalOcean DNS: domains and their records over the v2 API, one request per change.

use reqwest::Method;
use serde_json::{Value, json};

use crate::error::ClientError;

use super::{
    ApplyReport, Change, Http, Record, Reply, Res, TTL_AUTO, Verified, Zone, clean, full_name,
    normalize_name, relative_name, split_srv, text, uint,
};

pub(super) const BASE: &str = "https://api.digitalocean.com/v2";

const PER_PAGE: u32 = 200;
const MAX_PAGES: u64 = 200;
// what DigitalOcean calls its default; it has no automatic ttl
const AUTO_TTL: u32 = 1800;
const OWN_NS_SUFFIX: &str = ".digitalocean.com";

pub(super) fn error_text(_status: u16, body: &Value) -> String {
    let message = text(body, "message");
    let id = text(body, "id");
    match (message.is_empty(), id.is_empty()) {
        (true, true) => String::new(),
        (true, false) => id.to_string(),
        (false, true) => message.to_string(),
        (false, false) => format!("{message} ({id})"),
    }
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

pub(super) async fn verify(http: &Http) -> Res<Verified> {
    // a domain-scoped token cannot call /account, so the domain list is the check
    let reply = http
        .call(
            Method::GET,
            "/domains",
            &[("per_page", "1".to_string())],
            None,
        )
        .await?;
    let listed = reply
        .body
        .get("domains")
        .and_then(Value::as_array)
        .map_or(0, Vec::len) as u64;
    let total = reply
        .body
        .get("meta")
        .and_then(|m| uint(m, "total"))
        .map_or(listed, |n| n.max(listed));
    let summary = format!(
        "Token works, {total} {}",
        if total == 1 { "domain" } else { "domains" }
    );
    let mut warnings = Vec::new();
    if total == 0 {
        warnings.push("This token sees no domains".to_string());
    }
    Ok(Verified { summary, warnings })
}

fn has_next(body: &Value) -> bool {
    body.get("links")
        .and_then(|l| l.get("pages"))
        .and_then(|p| p.get("next"))
        .and_then(Value::as_str)
        .is_some_and(|next| !next.is_empty())
}

async fn paged(http: &Http, path: &str, key: &str) -> Res<Vec<Value>> {
    let mut items = Vec::new();
    let mut page = 1u64;
    loop {
        let query = [
            ("per_page", PER_PAGE.to_string()),
            ("page", page.to_string()),
        ];
        let reply = http.call(Method::GET, path, &query, None).await?;
        let mut body = reply.body;
        let more = has_next(&body);
        let Some(Value::Array(batch)) = body.get_mut(key).map(Value::take) else {
            return Err(http.fail("unexpected reply: no list of results"));
        };
        let empty = batch.is_empty();
        items.extend(batch);
        if empty || !more {
            return Ok(items);
        }
        if page >= MAX_PAGES {
            return Err(http.fail("there are too many pages of results to list"));
        }
        page += 1;
    }
}

pub(super) async fn list_zones(http: &Http) -> Res<Vec<Zone>> {
    let items = paged(http, "/domains", "domains").await?;
    Ok(items
        .iter()
        .filter_map(|v| {
            let name = text(v, "name").trim();
            let normal = normalize_name(name);
            if normal.is_empty() {
                return None;
            }
            Some(Zone {
                id: name.to_string(),
                name: normal,
                ..Zone::default()
            })
        })
        .collect())
}

pub(super) async fn list_records(http: &Http, zone: &Zone) -> Res<Vec<Record>> {
    let path = format!("/domains/{}/records", path_domain(http, &zone.name)?);
    let items = paged(http, &path, "domain_records").await?;
    let zone = normalize_name(&zone.name);
    Ok(items
        .iter()
        .filter_map(|v| parse_record(v, &zone))
        .collect())
}

fn small(v: &Value, key: &str) -> Option<u16> {
    uint(v, key).and_then(|n| u16::try_from(n).ok())
}

// ids can come as numbers or as strings
fn record_id(v: &Value) -> Option<String> {
    if let Some(n) = uint(v, "id") {
        return Some(n.to_string());
    }
    Some(text(v, "id"))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

// `@` is the zone itself and a trailing dot only marks the name as absolute
fn target(data: &str, zone: &str) -> String {
    let data = data.trim();
    if data == "@" {
        zone.to_string()
    } else {
        data.trim_end_matches('.').to_string()
    }
}

fn is_own_ns(data: &str) -> bool {
    normalize_name(data).ends_with(OWN_NS_SUFFIX)
}

fn parse_record(v: &Value, zone: &str) -> Option<Record> {
    let rtype = text(v, "type").trim().to_ascii_uppercase();
    if rtype.is_empty() || rtype == "SOA" {
        return None;
    }
    let id = record_id(v)?;
    let name = full_name(text(v, "name"), zone);
    let data = text(v, "data");
    if rtype == "NS" && name == zone && is_own_ns(data) {
        return None;
    }
    let mut priority = None;
    let content = match rtype.as_str() {
        "CNAME" | "NS" => target(data, zone),
        "MX" => {
            priority = small(v, "priority");
            target(data, zone)
        }
        "SRV" => {
            priority = small(v, "priority");
            format!(
                "{} {} {}",
                uint(v, "weight").unwrap_or(0),
                uint(v, "port").unwrap_or(0),
                target(data, zone)
            )
        }
        "CAA" => format!(
            "{} {} \"{}\"",
            uint(v, "flags").unwrap_or(0),
            text(v, "tag"),
            data.trim().trim_end_matches('.')
        ),
        _ => data.to_string(),
    };
    Some(Record {
        id,
        rtype,
        name,
        content,
        ttl: uint(v, "ttl")
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(AUTO_TTL),
        priority,
        ..Record::default()
    })
}

// `flags tag "value"`
fn split_caa(content: &str) -> Option<(u8, String, String)> {
    let mut parts = content.trim().splitn(3, char::is_whitespace);
    let flags = parts.next()?.parse().ok()?;
    let tag = parts.next()?;
    let value = parts.next()?.trim();
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value);
    if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_alphanumeric()) || value.is_empty() {
        return None;
    }
    Some((flags, tag.to_ascii_lowercase(), value.to_string()))
}

// an absolute name with exactly one trailing dot; relative names would get the zone appended
fn absolute(target: &str, zone: &str) -> String {
    let target = target.trim();
    let target = if target == "@" { zone } else { target };
    format!("{}.", target.trim_end_matches('.'))
}

// the full key set is always sent, with null where a type has no use for a key
fn record_body(zone: &str, r: &Record) -> std::result::Result<Value, String> {
    let mut priority = Value::Null;
    let mut port = Value::Null;
    let mut weight = Value::Null;
    let mut flags = Value::Null;
    let mut tag = Value::Null;
    let data = match r.rtype.as_str() {
        "SRV" => {
            let (w, p, t) = split_srv(&r.content).ok_or_else(|| {
                format!(
                    "the SRV value of {} must be weight, port and target",
                    r.name
                )
            })?;
            let prio = r
                .priority
                .ok_or_else(|| format!("the SRV record {} needs a priority", r.name))?;
            priority = Value::from(prio);
            weight = Value::from(w);
            port = Value::from(p);
            absolute(&t, zone)
        }
        "CAA" => {
            let (f, t, value) = split_caa(&r.content).ok_or_else(|| {
                format!(
                    "the CAA value of {} must be flags, tag and a quoted value",
                    r.name
                )
            })?;
            flags = Value::from(f);
            tag = Value::from(t);
            value
        }
        "MX" => {
            let prio = r
                .priority
                .ok_or_else(|| format!("the MX record {} needs a priority", r.name))?;
            priority = Value::from(prio);
            absolute(&r.content, zone)
        }
        "CNAME" | "NS" => absolute(&r.content, zone),
        _ => r.content.clone(),
    };
    let ttl = if r.ttl == TTL_AUTO { AUTO_TTL } else { r.ttl };
    Ok(json!({
        "type": r.rtype,
        "name": relative_name(&r.name, zone),
        "data": data,
        "priority": priority,
        "port": port,
        "ttl": ttl,
        "weight": weight,
        "flags": flags,
        "tag": tag,
    }))
}

struct Prepared {
    method: Method,
    path: String,
    body: Option<Value>,
}

fn prepare(http: &Http, zone: &str, base: &str, change: &Change) -> Res<Prepared> {
    let body = |r: &Record| record_body(zone, r).map_err(|m| http.fail(m));
    Ok(match change {
        Change::Create(r) => Prepared {
            method: Method::POST,
            path: base.to_string(),
            body: Some(body(r)?),
        },
        Change::Update { before, after } => {
            let id = if after.id.is_empty() {
                &before.id
            } else {
                &after.id
            };
            Prepared {
                method: Method::PUT,
                path: format!("{base}/{}", path_id(http, change, id)?),
                body: Some(body(after)?),
            }
        }
        Change::Delete(r) => Prepared {
            method: Method::DELETE,
            path: format!("{base}/{}", path_id(http, change, &r.id)?),
            body: None,
        },
    })
}

// the provider's own text, without the "DigitalOcean (400): " lead the caller adds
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

pub(super) async fn apply(http: &Http, zone: &Zone, changes: &[Change]) -> Res<ApplyReport> {
    let mut report = ApplyReport::default();
    if changes.is_empty() {
        return Ok(report);
    }
    let zone_name = normalize_name(&zone.name);
    let base = format!("/domains/{}/records", path_domain(http, &zone_name)?);
    // every request is built first so a malformed record stops the run before anything is sent
    let requests = changes
        .iter()
        .map(|change| prepare(http, &zone_name, &base, change))
        .collect::<Res<Vec<_>>>()?;
    for (change, request) in changes.iter().zip(&requests) {
        let sent = http
            .raw(
                request.method.clone(),
                &request.path,
                &[],
                request.body.as_ref(),
            )
            .await;
        let why = match sent {
            Ok(reply) if (200..300).contains(&reply.status) => {
                report.applied += 1;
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
    fn provider_errors_carry_their_id() {
        let body = json!({ "id": "unauthorized", "message": "Unable to authenticate you." });
        assert_eq!(
            error_text(401, &body),
            "Unable to authenticate you. (unauthorized)"
        );
        assert_eq!(error_text(404, &json!({ "message": "gone" })), "gone");
        assert_eq!(
            error_text(500, &json!({ "id": "server_error" })),
            "server_error"
        );
        assert_eq!(error_text(500, &Value::Null), "");
    }

    #[test]
    fn targets_lose_the_trailing_dot_and_the_at_sign_is_the_zone() {
        assert_eq!(
            target("mail.example.com.", "example.com"),
            "mail.example.com"
        );
        assert_eq!(
            target("mail.example.com", "example.com"),
            "mail.example.com"
        );
        assert_eq!(target("@", "example.com"), "example.com");
        assert_eq!(target("www", "example.com"), "www");
    }

    #[test]
    fn written_targets_are_absolute_with_one_trailing_dot() {
        assert_eq!(
            absolute("mail.example.com", "example.com"),
            "mail.example.com."
        );
        assert_eq!(
            absolute("mail.example.com.", "example.com"),
            "mail.example.com."
        );
        assert_eq!(absolute("@", "example.com"), "example.com.");
    }

    #[test]
    fn caa_content_splits_into_flags_tag_and_value() {
        assert_eq!(
            split_caa("0 issue \"letsencrypt.org\""),
            Some((0, "issue".into(), "letsencrypt.org".into()))
        );
        assert_eq!(
            split_caa("128 iodef \"mailto:a@example.com\""),
            Some((128, "iodef".into(), "mailto:a@example.com".into()))
        );
        assert_eq!(split_caa("0 issue"), None);
        assert_eq!(split_caa("x issue \"a\""), None);
        assert_eq!(split_caa("0 issue \"\""), None);
    }

    #[test]
    fn records_are_read_with_ids_and_numbers_as_strings_or_numbers() {
        let v = json!({
            "id": "28448432", "type": "mx", "name": "@", "data": "mail.example.com.",
            "priority": "10", "port": null, "ttl": "300", "weight": null, "flags": null, "tag": null,
        });
        let r = parse_record(&v, "example.com").expect("record");
        assert_eq!(r.id, "28448432");
        assert_eq!(r.rtype, "MX");
        assert_eq!(r.name, "example.com");
        assert_eq!(r.content, "mail.example.com");
        assert_eq!(r.priority, Some(10));
        assert_eq!(r.ttl, 300);
        assert!(!r.proxied && r.comment.is_empty());
    }

    #[test]
    fn srv_and_caa_records_become_one_content_string() {
        let srv = json!({
            "id": 1, "type": "SRV", "name": "_sip._tcp", "data": "sip.example.com.",
            "priority": 10, "port": 5060, "weight": 5, "ttl": 1800,
        });
        let r = parse_record(&srv, "example.com").expect("srv");
        assert_eq!(r.name, "_sip._tcp.example.com");
        assert_eq!(r.content, "5 5060 sip.example.com");
        assert_eq!(r.priority, Some(10));
        let caa = json!({
            "id": 2, "type": "CAA", "name": "@", "data": "letsencrypt.org.",
            "flags": 0, "tag": "issue", "ttl": 1800,
        });
        let r = parse_record(&caa, "example.com").expect("caa");
        assert_eq!(r.content, "0 issue \"letsencrypt.org\"");
        assert_eq!(r.priority, None);
    }

    #[test]
    fn soa_and_the_providers_own_apex_ns_records_are_skipped() {
        let own = json!({ "id": 1, "type": "NS", "name": "@", "data": "ns1.digitalocean.com", "ttl": 1800 });
        assert!(parse_record(&own, "example.com").is_none());
        let soa = json!({ "id": 2, "type": "SOA", "name": "@", "data": "ns1.digitalocean.com", "ttl": 1800 });
        assert!(parse_record(&soa, "example.com").is_none());
        let custom =
            json!({ "id": 3, "type": "NS", "name": "@", "data": "ns1.example.net", "ttl": 1800 });
        assert!(parse_record(&custom, "example.com").is_some());
        let sub = json!({ "id": 4, "type": "NS", "name": "sub", "data": "ns1.digitalocean.com", "ttl": 1800 });
        assert!(parse_record(&sub, "example.com").is_some());
        let no_id = json!({ "type": "A", "name": "www", "data": "192.0.2.1" });
        assert!(parse_record(&no_id, "example.com").is_none());
    }

    #[test]
    fn bodies_always_carry_the_full_key_set() {
        let body =
            record_body("example.com", &rec("A", "www.example.com", "192.0.2.1")).expect("a");
        assert_eq!(
            body,
            json!({
                "type": "A", "name": "www", "data": "192.0.2.1", "priority": null,
                "port": null, "ttl": 1800, "weight": null, "flags": null, "tag": null,
            })
        );
        let mut mx = rec("MX", "example.com", "mail.example.com");
        mx.priority = Some(10);
        mx.ttl = 300;
        let body = record_body("example.com", &mx).expect("mx");
        assert_eq!(body["name"], "@");
        assert_eq!(body["data"], "mail.example.com.");
        assert_eq!(body["priority"], 10);
        assert_eq!(body["ttl"], 300);
    }

    #[test]
    fn malformed_srv_caa_and_missing_priorities_are_refused() {
        let mut srv = rec("SRV", "_sip._tcp.example.com", "5 x sip.example.com");
        srv.priority = Some(10);
        assert!(record_body("example.com", &srv).is_err());
        srv.content = "5 5060 sip.example.com".into();
        srv.priority = None;
        assert!(record_body("example.com", &srv).is_err());
        assert!(record_body("example.com", &rec("CAA", "example.com", "issue x")).is_err());
        assert!(record_body("example.com", &rec("MX", "example.com", "mail.example.com")).is_err());
    }
}
