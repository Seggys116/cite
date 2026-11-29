//! Cloudflare DNS: zones and records over the v4 API, written through the atomic batch endpoint.

use reqwest::Method;
use reqwest::header::HeaderMap;
use serde_json::{Map, Value, json};

use super::{
    ApplyReport, Change, Http, Record, Reply, Res, TTL_AUTO, Verified, Zone, bearer_headers, clean,
    normalize_name, split_srv, text, uint,
};

pub(super) const BASE: &str = "https://api.cloudflare.com/client/v4";

const BATCH_MAX: usize = 200;
const ZONES_PER_PAGE: u32 = 50;
const ZONES_MAX_PAGES: u64 = 200;
const RECORDS_PER_PAGE: u32 = 1000;
const RECORDS_MAX_PAGES: u64 = 500;

pub(super) fn auth_headers(credential: &str) -> Res<HeaderMap> {
    bearer_headers(credential)
}

pub(super) fn error_text(_status: u16, body: &Value) -> String {
    let Some(errors) = body.get("errors").and_then(Value::as_array) else {
        return String::new();
    };
    errors
        .iter()
        .filter_map(|e| {
            let message = text(e, "message");
            if message.is_empty() {
                return None;
            }
            Some(match e.get("code").and_then(Value::as_u64) {
                Some(code) => format!("{message} ({code})"),
                None => message.to_string(),
            })
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn accepted(reply: &Reply) -> bool {
    (200..300).contains(&reply.status)
        && reply.body.get("success").and_then(Value::as_bool) != Some(false)
}

fn ensure_accepted(http: &Http, reply: &Reply) -> Res<()> {
    if accepted(reply) {
        Ok(())
    } else {
        Err(http.status_error(reply))
    }
}

// ids go into url paths, so anything that is not a plain id is refused
fn path_id<'a>(http: &Http, id: &'a str, what: &str) -> Res<&'a str> {
    let plain = !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if plain {
        Ok(id)
    } else {
        Err(http.fail(format!("the {what} id is not valid")))
    }
}

pub(super) async fn verify(http: &Http) -> Res<Verified> {
    let first = http
        .raw(Method::GET, "/user/tokens/verify", &[], None)
        .await?;
    let result = if accepted(&first) {
        first.body.get("result").cloned().unwrap_or(Value::Null)
    } else {
        match account_verify(http).await {
            Some(result) => result,
            None => return Err(http.status_error(&first)),
        }
    };

    let status = text(&result, "status");
    if status.is_empty() {
        return Err(http.fail("the reply did not say whether the token is active"));
    }
    if status != "active" {
        return Err(http.fail(format!(
            "this token is {status}. Create a new token and paste it here"
        )));
    }

    let mut summary = String::from("Token active");
    let expires = text(&result, "expires_on");
    if !expires.is_empty() {
        let date = expires.split('T').next().unwrap_or(expires);
        summary.push_str(&format!(" until {date}"));
    }

    let mut warnings = Vec::new();
    let probe = http
        .raw(
            Method::GET,
            "/zones",
            &[("per_page", "5".to_string())],
            None,
        )
        .await?;
    if accepted(&probe) {
        let listed = probe
            .body
            .get("result")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let seen = probe
            .body
            .get("result_info")
            .and_then(|i| uint(i, "total_count"))
            .map_or(listed as u64, |n| n.max(listed as u64));
        if seen == 0 {
            warnings.push("This token sees no zones".to_string());
        } else {
            summary.push_str(&format!(
                ", {seen} {}",
                if seen == 1 { "zone" } else { "zones" }
            ));
        }
    } else {
        warnings
            .push("This token cannot list zones. Add the permission Zone: Zone: Read.".to_string());
    }
    Ok(Verified { summary, warnings })
}

// account-owned tokens are not known to the user endpoint, so verify them through their account
async fn account_verify(http: &Http) -> Option<Value> {
    let zones = http
        .raw(
            Method::GET,
            "/zones",
            &[("per_page", "5".to_string())],
            None,
        )
        .await
        .ok()?;
    if !accepted(&zones) {
        return None;
    }
    let account = zones
        .body
        .get("result")?
        .as_array()?
        .first()?
        .get("account")
        .map(|a| text(a, "id"))?;
    let account = path_id(http, account, "account").ok()?;
    let reply = http
        .raw(
            Method::GET,
            &format!("/accounts/{account}/tokens/verify"),
            &[],
            None,
        )
        .await
        .ok()?;
    if accepted(&reply) {
        reply.body.get("result").cloned()
    } else {
        None
    }
}

async fn paged(http: &Http, path: &str, per_page: u32, max_pages: u64) -> Res<Vec<Value>> {
    let mut items = Vec::new();
    let mut page = 1u64;
    loop {
        let query = [
            ("page", page.to_string()),
            ("per_page", per_page.to_string()),
        ];
        let reply = http.call(Method::GET, path, &query, None).await?;
        ensure_accepted(http, &reply)?;
        let mut body = reply.body;
        let total = body
            .get("result_info")
            .and_then(|i| uint(i, "total_pages"))
            .unwrap_or(1);
        let Some(Value::Array(batch)) = body.get_mut("result").map(Value::take) else {
            return Err(http.fail("unexpected reply: no result list"));
        };
        let empty = batch.is_empty();
        items.extend(batch);
        if empty || page >= total {
            return Ok(items);
        }
        if page >= max_pages {
            return Err(http.fail("there are too many pages of results to list"));
        }
        page += 1;
    }
}

pub(super) async fn list_zones(http: &Http) -> Res<Vec<Zone>> {
    let items = paged(http, "/zones", ZONES_PER_PAGE, ZONES_MAX_PAGES).await?;
    Ok(items.iter().filter_map(parse_zone).collect())
}

fn parse_zone(v: &Value) -> Option<Zone> {
    let id = text(v, "id");
    let name = normalize_name(text(v, "name"));
    if id.is_empty() || name.is_empty() {
        return None;
    }
    let nonempty = |s: &str| (!s.is_empty()).then(|| s.to_string());
    Some(Zone {
        id: id.to_string(),
        name,
        status: nonempty(text(v, "status")),
        nameservers: v
            .get("name_servers")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        account: v.get("account").and_then(|a| nonempty(text(a, "name"))),
        plan: v.get("plan").and_then(|p| nonempty(text(p, "name"))),
        paused: v.get("paused").and_then(Value::as_bool).unwrap_or(false),
    })
}

pub(super) async fn list_records(http: &Http, zone: &Zone) -> Res<Vec<Record>> {
    let path = format!("/zones/{}/dns_records", path_id(http, &zone.id, "zone")?);
    let items = paged(http, &path, RECORDS_PER_PAGE, RECORDS_MAX_PAGES).await?;
    Ok(items.iter().filter_map(parse_record).collect())
}

fn parse_record(v: &Value) -> Option<Record> {
    let rtype = text(v, "type").to_ascii_uppercase();
    if rtype.is_empty() {
        return None;
    }
    let mut content = text(v, "content").to_string();
    let mut priority = uint(v, "priority").and_then(|n| u16::try_from(n).ok());
    let data = v.get("data").filter(|d| d.is_object());
    match rtype.as_str() {
        "SRV" => {
            if let Some(d) = data {
                let weight = uint(d, "weight");
                let port = uint(d, "port");
                let target = text(d, "target");
                if let (Some(weight), Some(port), false) = (weight, port, target.is_empty()) {
                    content = format!("{weight} {port} {target}");
                    priority = uint(d, "priority").and_then(|n| u16::try_from(n).ok());
                }
            }
        }
        "CAA" => {
            if let (true, Some(d)) = (content.is_empty(), data) {
                let tag = text(d, "tag");
                let value = text(d, "value");
                if !tag.is_empty() && !value.is_empty() {
                    content = format!("{} {tag} \"{value}\"", uint(d, "flags").unwrap_or(0));
                }
            }
        }
        "TXT" => content = unquote_txt(&content),
        _ => {}
    }
    Some(Record {
        id: text(v, "id").to_string(),
        rtype,
        name: normalize_name(text(v, "name")),
        content,
        ttl: uint(v, "ttl")
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(TTL_AUTO),
        priority,
        proxied: v.get("proxied").and_then(Value::as_bool).unwrap_or(false),
        proxiable: v.get("proxiable").and_then(Value::as_bool).unwrap_or(false),
        comment: text(v, "comment").to_string(),
        tags: v
            .get("tags")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
    })
}

// Cloudflare returns TXT content quoted; one quoted string is shown as the plain text inside it
fn unquote_txt(content: &str) -> String {
    let Some(rest) = content.trim().strip_prefix('"') else {
        return content.to_string();
    };
    let mut out = String::new();
    let mut chars = rest.chars();
    loop {
        match chars.next() {
            Some('\\') => match chars.next() {
                Some(c @ ('"' | '\\')) => out.push(c),
                Some(c) => {
                    out.push('\\');
                    out.push(c);
                }
                None => return content.to_string(),
            },
            Some('"') => {
                return if chars.as_str().is_empty() {
                    out
                } else {
                    content.to_string()
                };
            }
            Some(c) => out.push(c),
            None => return content.to_string(),
        }
    }
}

// `flags tag "value"` as Cloudflare shows it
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

fn record_body(http: &Http, r: &Record, update: bool) -> Res<Map<String, Value>> {
    let mut body = Map::new();
    body.insert("type".into(), r.rtype.clone().into());
    body.insert("name".into(), r.name.clone().into());
    match r.rtype.as_str() {
        "SRV" => {
            let (weight, port, target) = split_srv(&r.content).ok_or_else(|| {
                http.fail(format!(
                    "the SRV value of {} must be weight, port and target",
                    r.name
                ))
            })?;
            let priority = r
                .priority
                .ok_or_else(|| http.fail(format!("the SRV record {} needs a priority", r.name)))?;
            body.insert(
                "data".into(),
                json!({ "priority": priority, "weight": weight, "port": port, "target": target }),
            );
        }
        "CAA" => {
            let (flags, tag, value) = split_caa(&r.content).ok_or_else(|| {
                http.fail(format!(
                    "the CAA value of {} must be flags, tag and a quoted value",
                    r.name
                ))
            })?;
            body.insert(
                "data".into(),
                json!({ "flags": flags, "tag": tag, "value": value }),
            );
        }
        "MX" => {
            let priority = r
                .priority
                .ok_or_else(|| http.fail(format!("the MX record {} needs a priority", r.name)))?;
            body.insert("content".into(), r.content.clone().into());
            body.insert("priority".into(), priority.into());
        }
        _ => {
            body.insert("content".into(), r.content.clone().into());
        }
    }
    body.insert(
        "ttl".into(),
        (if r.proxied { TTL_AUTO } else { r.ttl }).into(),
    );
    if r.proxy_type() {
        body.insert("proxied".into(), r.proxied.into());
    }
    body.insert("comment".into(), r.comment.clone().into());
    if update || !r.tags.is_empty() {
        body.insert("tags".into(), json!(r.tags));
    }
    Ok(body)
}

fn batch_body(http: &Http, chunk: &[Change]) -> Res<Value> {
    let mut deletes = Vec::new();
    let mut puts = Vec::new();
    let mut posts = Vec::new();
    for change in chunk {
        match change {
            Change::Delete(r) => {
                if r.id.is_empty() {
                    return Err(http.fail(format!("{} has no record id", change.describe())));
                }
                deletes.push(json!({ "id": r.id }));
            }
            Change::Update { before, after } => {
                let id = if after.id.is_empty() {
                    &before.id
                } else {
                    &after.id
                };
                if id.is_empty() {
                    return Err(http.fail(format!("{} has no record id", change.describe())));
                }
                let mut body = record_body(http, after, true)?;
                body.insert("id".into(), id.clone().into());
                puts.push(Value::Object(body));
            }
            Change::Create(r) => posts.push(Value::Object(record_body(http, r, false)?)),
        }
    }
    let mut out = Map::new();
    for (key, list) in [("deletes", deletes), ("puts", puts), ("posts", posts)] {
        if !list.is_empty() {
            out.insert(key.into(), Value::Array(list));
        }
    }
    Ok(Value::Object(out))
}

// the provider's own text, without the "Cloudflare (400): " lead the caller adds
fn reason(http: &Http, reply: &Reply) -> String {
    let full = http.status_error(reply).to_string();
    match full.split_once("): ") {
        Some((_, rest)) => rest.to_string(),
        None => full,
    }
}

pub(super) async fn apply(http: &Http, zone: &Zone, changes: &[Change]) -> Res<ApplyReport> {
    let mut report = ApplyReport::default();
    if changes.is_empty() {
        return Ok(report);
    }
    let path = format!(
        "/zones/{}/dns_records/batch",
        path_id(http, &zone.id, "zone")?
    );
    // every body is built first so a malformed record stops the run before anything is sent
    let bodies = changes
        .chunks(BATCH_MAX)
        .map(|chunk| batch_body(http, chunk))
        .collect::<Res<Vec<_>>>()?;
    for (chunk, body) in changes.chunks(BATCH_MAX).zip(&bodies) {
        let why = match http.raw(Method::POST, &path, &[], Some(body)).await {
            Ok(reply) if accepted(&reply) => {
                report.applied += chunk.len();
                continue;
            }
            Ok(reply) => reason(http, &reply),
            Err(err) => {
                let text = err.to_string();
                let lead = format!("{}: ", http.provider());
                clean(text.strip_prefix(&lead).unwrap_or(&text))
            }
        };
        report
            .failed
            .extend(chunk.iter().map(|c| (c.describe(), why.clone())));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_quoted_string_is_unquoted_and_several_are_left_alone() {
        assert_eq!(unquote_txt("\"v=spf1 -all\""), "v=spf1 -all");
        assert_eq!(unquote_txt(r#""say \"hi\" \\ ok""#), r#"say "hi" \ ok"#);
        assert_eq!(unquote_txt("\"a\" \"b\""), "\"a\" \"b\"");
        assert_eq!(unquote_txt("plain"), "plain");
        assert_eq!(unquote_txt("\"open"), "\"open");
        assert_eq!(unquote_txt(r#""ends\""#), r#""ends\""#);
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
    fn provider_errors_are_joined_with_their_codes() {
        let body = json!({ "errors": [
            { "code": 10000, "message": "Authentication error" },
            { "message": "second" },
            { "code": 1, "message": "" }
        ] });
        assert_eq!(
            error_text(403, &body),
            "Authentication error (10000); second"
        );
        assert_eq!(error_text(500, &Value::Null), "");
    }
}
