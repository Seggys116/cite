//! Hetzner Cloud DNS: a change to one record rewrites its whole set (name and type), and every
//! write is an asynchronous action that is polled until it finishes.

use std::time::Duration;

use reqwest::Method;
use serde_json::{Value, json};

use crate::error::ClientError;

use super::{
    ApplyReport, Change, Http, Record, Reply, Res, TTL_AUTO, Verified, Zone, clean, full_name,
    normalize_name, relative_name, split_srv, text, uint,
};

pub(super) const BASE: &str = "https://api.hetzner.cloud/v1";

const ZONES_PER_PAGE: u32 = 50;
const ZONES_MAX_PAGES: u64 = 200;
const RRSETS_PER_PAGE: u32 = 100;
const RRSETS_MAX_PAGES: u64 = 200;
const POLL_EVERY: Duration = Duration::from_millis(300);
const POLL_TRIES: usize = 60;
const TXT_CHUNK_BYTES: usize = 255;

pub(super) fn error_text(_status: u16, body: &Value) -> String {
    let Some(error) = body.get("error") else {
        return String::new();
    };
    let message = text(error, "message");
    let code = text(error, "code");
    match (message.is_empty(), code.is_empty()) {
        (false, false) => format!("{message} ({code})"),
        (false, true) => message.to_string(),
        (true, false) => code.to_string(),
        (true, true) => String::new(),
    }
}

pub(super) async fn verify(http: &Http) -> Res<Verified> {
    let reply = http
        .call(
            Method::GET,
            "/zones",
            &[("per_page", "1".to_string())],
            None,
        )
        .await?;
    let listed = reply
        .body
        .get("zones")
        .and_then(Value::as_array)
        .map_or(0, Vec::len) as u64;
    let total = reply
        .body
        .pointer("/meta/pagination/total_entries")
        .and_then(Value::as_u64)
        .map_or(listed, |n| n.max(listed));
    if total == 0 {
        return Ok(Verified {
            summary: "Token works".to_string(),
            warnings: vec!["This project has no zones".to_string()],
        });
    }
    Ok(Verified {
        summary: format!(
            "Token works, {total} {}",
            if total == 1 { "zone" } else { "zones" }
        ),
        warnings: Vec::new(),
    })
}

// follows meta.pagination.next_page, as the Link header is on its way out
async fn paged(
    http: &Http,
    path: &str,
    key: &str,
    extra: &[(&str, String)],
    per_page: u32,
    max_pages: u64,
) -> Res<Vec<Value>> {
    let mut items = Vec::new();
    let mut page = 1u64;
    loop {
        let mut query = extra.to_vec();
        query.push(("per_page", per_page.to_string()));
        query.push(("page", page.to_string()));
        let reply = http.call(Method::GET, path, &query, None).await?;
        let mut body = reply.body;
        let Some(Value::Array(batch)) = body.get_mut(key).map(Value::take) else {
            return Err(http.fail(format!("unexpected reply: no {key} list")));
        };
        items.extend(batch);
        let next = body
            .pointer("/meta/pagination/next_page")
            .and_then(Value::as_u64);
        match next {
            Some(n) if n > page => {
                if page >= max_pages {
                    return Err(http.fail("there are too many pages of results to list"));
                }
                page = n;
            }
            _ => return Ok(items),
        }
    }
}

// ids and names go into url paths: dots-only segments are refused, all but unreserved characters and `@` are encoded
fn segment(http: &Http, raw: &str, what: &str) -> Res<String> {
    if raw.is_empty() || raw == "." || raw == ".." {
        return Err(http.fail(format!("the {what} is not valid")));
    }
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'*' | b'@' | b'-' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(out)
}

pub(super) async fn list_zones(http: &Http) -> Res<Vec<Zone>> {
    let items = paged(
        http,
        "/zones",
        "zones",
        &[("mode", "primary".to_string())],
        ZONES_PER_PAGE,
        ZONES_MAX_PAGES,
    )
    .await?;
    Ok(items.iter().filter_map(parse_zone).collect())
}

fn parse_zone(v: &Value) -> Option<Zone> {
    let id = uint(v, "id")?;
    let name = normalize_name(text(v, "name"));
    if name.is_empty() {
        return None;
    }
    let status = Some(text(v, "status").to_string()).filter(|s| !s.is_empty());
    Some(Zone {
        id: id.to_string(),
        name,
        nameservers: v
            .pointer("/authoritative_nameservers/assigned")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(normalize_name)
                    .filter(|n| !n.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        paused: status.as_deref() == Some("error"),
        status,
        account: None,
        plan: None,
    })
}

pub(super) async fn list_records(http: &Http, zone: &Zone) -> Res<Vec<Record>> {
    let path = format!("/zones/{}/rrsets", segment(http, &zone.id, "zone id")?);
    let sets = paged(
        http,
        &path,
        "rrsets",
        &[],
        RRSETS_PER_PAGE,
        RRSETS_MAX_PAGES,
    )
    .await?;
    Ok(sets.iter().flat_map(|s| parse_rrset(zone, s)).collect())
}

fn parse_rrset(zone: &Zone, set: &Value) -> Vec<Record> {
    let rtype = text(set, "type").to_ascii_uppercase();
    if rtype.is_empty() || rtype == "SOA" {
        return Vec::new();
    }
    let name = full_name(text(set, "name"), &zone.name);
    let rr = relative_name(&name, &zone.name);
    let ttl = uint(set, "ttl")
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(TTL_AUTO);
    let Some(items) = set.get("records").and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let value = text(item, "value");
            if value.is_empty() {
                return None;
            }
            // Hetzner's own nameservers at the apex are not for people to edit
            let own = rtype == "NS"
                && rr == "@"
                && zone
                    .nameservers
                    .iter()
                    .any(|ns| normalize_name(ns) == normalize_name(value));
            if own {
                return None;
            }
            let (priority, content) = read_value(&rtype, value, &zone.name);
            Some(Record {
                id: record_id(&rr, &rtype, value),
                rtype: rtype.clone(),
                name: name.clone(),
                content,
                ttl,
                priority,
                comment: text(item, "comment").to_string(),
                ..Record::default()
            })
        })
        .collect()
}

// the id carries the stored value, so a record can be found again whatever was done to the set
fn record_id(rr: &str, rtype: &str, value: &str) -> String {
    format!("{rr}/{rtype}#{value}")
}

fn split_id(id: &str) -> Option<(String, String, String)> {
    let (rr, rest) = id.split_once('/')?;
    let (rtype, value) = rest.split_once('#')?;
    if rr.is_empty() || rtype.is_empty() {
        return None;
    }
    Some((rr.to_string(), rtype.to_string(), value.to_string()))
}

// a target as a full name: a trailing dot ends it there, anything else is relative to the zone
fn read_target(value: &str, zone: &str) -> String {
    let v = value.trim();
    if v == "." {
        return ".".to_string();
    }
    if v.ends_with('.') {
        normalize_name(v)
    } else {
        full_name(v, zone)
    }
}

fn dotted(target: &str) -> String {
    let t = target.trim();
    if t.ends_with('.') {
        t.to_string()
    } else {
        format!("{t}.")
    }
}

fn read_mx(value: &str, zone: &str) -> Option<(u16, String)> {
    let (priority, target) = value.trim().split_once(char::is_whitespace)?;
    Some((priority.parse().ok()?, read_target(target, zone)))
}

fn read_srv(value: &str, zone: &str) -> Option<(u16, String)> {
    let mut parts = value.split_whitespace();
    let priority: u16 = parts.next()?.parse().ok()?;
    let weight: u16 = parts.next()?.parse().ok()?;
    let port: u16 = parts.next()?.parse().ok()?;
    let target = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    Some((
        priority,
        format!("{weight} {port} {}", read_target(target, zone)),
    ))
}

// a TXT value of quoted chunks is the plain text of the chunks joined; anything else is left as is
fn read_txt(value: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut chars = value.chars();
    loop {
        match chars.next() {
            None => break,
            Some(c) if c.is_whitespace() => {}
            Some('"') => {
                quoted = true;
                loop {
                    match chars.next() {
                        Some('\\') => match chars.next() {
                            Some(c @ ('"' | '\\')) => out.push(c),
                            Some(c) => {
                                out.push('\\');
                                out.push(c);
                            }
                            None => return value.to_string(),
                        },
                        Some('"') => break,
                        Some(c) => out.push(c),
                        None => return value.to_string(),
                    }
                }
            }
            Some(_) => return value.to_string(),
        }
    }
    if quoted { out } else { value.to_string() }
}

fn read_value(rtype: &str, value: &str, zone: &str) -> (Option<u16>, String) {
    let parsed = match rtype {
        "MX" => read_mx(value, zone),
        "SRV" => read_srv(value, zone),
        _ => None,
    };
    if let Some((priority, content)) = parsed {
        return (Some(priority), content);
    }
    let content = match rtype {
        "CNAME" | "NS" => read_target(value, zone),
        "TXT" => read_txt(value),
        _ => value.to_string(),
    };
    (None, content)
}

fn escape_txt(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

// character-strings hold 255 bytes, so the text is cut there, never inside a character
fn write_txt(content: &str) -> String {
    if content.is_empty() {
        return "\"\"".to_string();
    }
    let mut chunks = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let mut end = rest.len().min(TXT_CHUNK_BYTES);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (head, tail) = rest.split_at(end);
        chunks.push(format!("\"{}\"", escape_txt(head)));
        rest = tail;
    }
    chunks.join(" ")
}

fn write_caa(content: &str) -> Option<String> {
    let (flags, rest) = content.trim().split_once(char::is_whitespace)?;
    let flags: u8 = flags.parse().ok()?;
    let (tag, value) = rest.trim_start().split_once(char::is_whitespace)?;
    if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let value = value.trim();
    let inner = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        &value[1..value.len() - 1]
    } else {
        value
    };
    if inner.is_empty() || inner.contains('"') {
        return None;
    }
    Some(format!("{flags} {} \"{inner}\"", tag.to_ascii_lowercase()))
}

fn write_value(r: &Record) -> std::result::Result<String, String> {
    let rtype = r.rtype.to_ascii_uppercase();
    match rtype.as_str() {
        "MX" => {
            let priority = r
                .priority
                .ok_or_else(|| format!("the MX record {} needs a priority", r.name))?;
            if r.content.trim().is_empty() {
                return Err(format!("the MX record {} needs a target", r.name));
            }
            Ok(format!("{priority} {}", dotted(&r.content)))
        }
        "SRV" => {
            let (weight, port, target) = split_srv(&r.content).ok_or_else(|| {
                format!(
                    "the SRV value of {} must be weight, port and target",
                    r.name
                )
            })?;
            let priority = r
                .priority
                .ok_or_else(|| format!("the SRV record {} needs a priority", r.name))?;
            Ok(format!("{priority} {weight} {port} {}", dotted(&target)))
        }
        "CNAME" | "NS" => {
            if r.content.trim().is_empty() {
                return Err(format!("the {rtype} record {} needs a target", r.name));
            }
            Ok(dotted(&r.content))
        }
        "TXT" => Ok(write_txt(&r.content)),
        "CAA" => write_caa(&r.content).ok_or_else(|| {
            format!(
                "the CAA value of {} must be flags, tag and a quoted value",
                r.name
            )
        }),
        _ => Ok(r.content.trim().to_string()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    value: String,
    comment: String,
}

impl Entry {
    fn json(&self) -> Value {
        if self.comment.is_empty() {
            json!({ "value": self.value })
        } else {
            json!({ "value": self.value, "comment": self.comment })
        }
    }
}

enum Op {
    Add(Entry),
    // the values that may name the record, best first
    Remove(Vec<String>),
    Replace(Vec<String>, Entry),
}

// every change to one set, applied together
struct Group {
    rr: String,
    rtype: String,
    // the ttl the group asks for: None leaves the set's ttl alone, Some(None) is the zone default
    ttl: Option<Option<u32>>,
    ops: Vec<Op>,
    changes: Vec<usize>,
}

fn wire_ttl(r: &Record) -> Option<u32> {
    (r.ttl != TTL_AUTO).then_some(r.ttl)
}

fn set_of(http: &Http, zone: &Zone, r: &Record) -> Res<(String, String)> {
    let name = normalize_name(&r.name);
    let zone_name = normalize_name(&zone.name);
    let rr = if name == zone_name {
        "@".to_string()
    } else {
        match name.strip_suffix(&format!(".{zone_name}")) {
            Some(rel) if !rel.is_empty() => rel.to_string(),
            _ => {
                return Err(http.fail(format!("{} is not inside the zone {}", r.name, zone.name)));
            }
        }
    };
    Ok((rr, r.rtype.to_ascii_uppercase()))
}

fn entry_of(http: &Http, r: &Record) -> Res<Entry> {
    Ok(Entry {
        value: write_value(r).map_err(|m| http.fail(m))?,
        comment: r.comment.clone(),
    })
}

fn hints_of(http: &Http, key: &(String, String), r: &Record, what: &str) -> Res<Vec<String>> {
    let from_id = split_id(&r.id)
        .filter(|(rr, rtype, _)| *rr == key.0 && *rtype == key.1)
        .map(|(_, _, value)| value);
    let mut hints: Vec<String> = from_id.into_iter().collect();
    hints.extend(write_value(r).ok());
    if hints.is_empty() {
        return Err(http.fail(format!("cannot tell which record to {what} on {}", r.name)));
    }
    Ok(hints)
}

// every value is converted before anything is sent, so a malformed record stops the run
fn plan(http: &Http, zone: &Zone, changes: &[Change]) -> Res<Vec<Group>> {
    let mut groups: Vec<Group> = Vec::new();
    for (i, change) in changes.iter().enumerate() {
        let record = match change {
            Change::Create(r) | Change::Delete(r) => r,
            Change::Update { after, .. } => after,
        };
        let key = set_of(http, zone, record)?;
        segment(http, &key.0, "record name")?;
        let before_key = match change {
            Change::Update { before, .. } => Some(set_of(http, zone, before)?),
            _ => None,
        };
        if before_key.is_some_and(|k| k != key) {
            return Err(http.fail(format!(
                "{} cannot move a record to another name or type",
                change.describe()
            )));
        }
        let at = match groups
            .iter()
            .position(|g| g.rr == key.0 && g.rtype == key.1)
        {
            Some(at) => at,
            None => {
                groups.push(Group {
                    rr: key.0.clone(),
                    rtype: key.1.clone(),
                    ttl: None,
                    ops: Vec::new(),
                    changes: Vec::new(),
                });
                groups.len() - 1
            }
        };
        let group = &mut groups[at];
        group.changes.push(i);
        match change {
            Change::Create(r) => {
                group.ttl.get_or_insert(wire_ttl(r));
                group.ops.push(Op::Add(entry_of(http, r)?));
            }
            Change::Update { before, after } => {
                group.ttl.get_or_insert(wire_ttl(after));
                let hints = hints_of(http, &key, before, "change")?;
                group.ops.push(Op::Replace(hints, entry_of(http, after)?));
            }
            Change::Delete(r) => {
                group
                    .ops
                    .push(Op::Remove(hints_of(http, &key, r, "delete")?));
            }
        }
    }
    Ok(groups)
}

fn canon(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

// exact value first; then, except for text, a match that ignores case, spacing and a trailing dot
fn find_entry(entries: &[Entry], rtype: &str, hints: &[String]) -> Option<usize> {
    hints
        .iter()
        .find_map(|h| entries.iter().position(|e| e.value == *h))
        .or_else(|| {
            if rtype == "TXT" {
                return None;
            }
            hints
                .iter()
                .find_map(|h| entries.iter().position(|e| canon(&e.value) == canon(h)))
        })
}

fn dedupe(entries: &mut Vec<Entry>) {
    let mut seen: Vec<String> = Vec::new();
    entries.retain(|e| {
        if seen.contains(&e.value) {
            false
        } else {
            seen.push(e.value.clone());
            true
        }
    });
}

fn same_entries(a: &[Entry], b: &[Entry]) -> bool {
    a.len() == b.len() && a.iter().all(|e| b.contains(e))
}

struct Current {
    entries: Vec<Entry>,
    ttl: Option<u32>,
}

fn parse_current(http: &Http, reply: &Reply) -> Res<Current> {
    let Some(set) = reply.body.get("rrset") else {
        return Err(http.fail("unexpected reply: no rrset"));
    };
    let entries = set
        .get("records")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|r| !text(r, "value").is_empty())
                .map(|r| Entry {
                    value: text(r, "value").to_string(),
                    comment: text(r, "comment").to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Current {
        entries,
        ttl: uint(set, "ttl").and_then(|n| u32::try_from(n).ok()),
    })
}

fn settled(http: &Http, action: &Value) -> Option<Res<()>> {
    match text(action, "status") {
        "success" => Some(Ok(())),
        "error" => {
            let error = action.get("error").unwrap_or(&Value::Null);
            let message = clean(text(error, "message"));
            let message = if message.is_empty() {
                let code = clean(text(error, "code"));
                if code.is_empty() {
                    "the change failed".to_string()
                } else {
                    code
                }
            } else {
                message
            };
            Some(Err(http.fail(message)))
        }
        _ => None,
    }
}

// a write answers with an action that has to finish before the set can be touched again
async fn wait_action(http: &Http, started: Option<&Value>) -> Res<()> {
    let Some(first) = started else {
        return Ok(());
    };
    let mut action = first.clone();
    for _ in 0..POLL_TRIES {
        if let Some(done) = settled(http, &action) {
            return done;
        }
        let Some(id) = uint(&action, "id") else {
            return Ok(());
        };
        tokio::time::sleep(POLL_EVERY).await;
        let reply = http
            .call(Method::GET, &format!("/zones/actions/{id}"), &[], None)
            .await?;
        let Some(next) = reply.body.get("action") else {
            return Ok(());
        };
        action = next.clone();
    }
    settled(http, &action)
        .unwrap_or_else(|| Err(http.fail("the change was accepted but did not finish in time")))
}

async fn write(http: &Http, method: Method, path: &str, body: Option<&Value>) -> Res<()> {
    let reply = http.call(method, path, &[], body).await?;
    wait_action(http, reply.body.get("action")).await
}

async fn run_group(http: &Http, zone_path: &str, group: &Group) -> Res<()> {
    let rr = segment(http, &group.rr, "record name")?;
    let rtype = segment(http, &group.rtype, "record type")?;
    let set_path = format!("{zone_path}/rrsets/{rr}/{rtype}");

    let reply = http.raw(Method::GET, &set_path, &[], None).await?;
    let current = match reply.status {
        404 => None,
        200..=299 => Some(parse_current(http, &reply)?),
        _ => return Err(http.status_error(&reply)),
    };
    let before = current
        .as_ref()
        .map(|c| c.entries.clone())
        .unwrap_or_default();
    let current_ttl = current.as_ref().and_then(|c| c.ttl);

    let mut entries = before.clone();
    for op in &group.ops {
        match op {
            Op::Add(entry) => entries.push(entry.clone()),
            Op::Remove(hints) => {
                // a record that is already gone is the state that was asked for
                if let Some(i) = find_entry(&entries, &group.rtype, hints) {
                    entries.remove(i);
                }
            }
            Op::Replace(hints, entry) => match find_entry(&entries, &group.rtype, hints) {
                Some(i) => entries[i] = entry.clone(),
                None => return Err(http.fail("the record to change is no longer there")),
            },
        }
    }
    dedupe(&mut entries);
    let wanted = group.ttl.unwrap_or(current_ttl);
    let records = Value::Array(entries.iter().map(Entry::json).collect());

    match (current.is_some(), entries.is_empty()) {
        (false, true) => Ok(()),
        (true, true) => write(http, Method::DELETE, &set_path, None).await,
        (false, false) => {
            let body = json!({
                "name": group.rr,
                "type": group.rtype,
                "ttl": wanted,
                "records": records,
            });
            write(
                http,
                Method::POST,
                &format!("{zone_path}/rrsets"),
                Some(&body),
            )
            .await
        }
        (true, false) => {
            if !same_entries(&before, &entries) {
                let body = json!({ "records": records });
                let path = format!("{set_path}/actions/set_records");
                write(http, Method::POST, &path, Some(&body)).await?;
            }
            if wanted != current_ttl {
                // ttl is required in this body; null means the zone default
                let body = json!({ "ttl": wanted });
                let path = format!("{set_path}/actions/change_ttl");
                write(http, Method::POST, &path, Some(&body)).await?;
            }
            Ok(())
        }
    }
}

// the provider's own text, without the "Hetzner (422): " lead the caller adds
fn reason(http: &Http, err: &ClientError) -> String {
    let full = err.to_string();
    let provider = http.provider();
    if let Some(rest) = full.strip_prefix(&format!("{provider}: ")) {
        return clean(rest);
    }
    let coded = full
        .strip_prefix(provider)
        .and_then(|r| r.strip_prefix(" ("))
        .and_then(|r| r.split_once("): "));
    match coded {
        Some((_, rest)) => clean(rest),
        None => clean(&full),
    }
}

pub(super) async fn apply(http: &Http, zone: &Zone, changes: &[Change]) -> Res<ApplyReport> {
    let mut report = ApplyReport::default();
    if changes.is_empty() {
        return Ok(report);
    }
    let zone_path = format!("/zones/{}", segment(http, &zone.id, "zone id")?);
    let groups = plan(http, zone, changes)?;
    for group in &groups {
        match run_group(http, &zone_path, group).await {
            Ok(()) => report.applied += group.changes.len(),
            Err(err) => {
                let why = reason(http, &err);
                report.failed.extend(
                    group
                        .changes
                        .iter()
                        .map(|&i| (changes[i].describe(), why.clone())),
                );
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(rtype: &str, name: &str, content: &str, priority: Option<u16>) -> Record {
        Record {
            rtype: rtype.into(),
            name: name.into(),
            content: content.into(),
            priority,
            ..Record::default()
        }
    }

    fn written(rtype: &str, content: &str, priority: Option<u16>) -> String {
        write_value(&rec(rtype, "example.com", content, priority)).expect("write")
    }

    fn round_trip(rtype: &str, content: &str, priority: Option<u16>) {
        let value = written(rtype, content, priority);
        let (back_priority, back) = read_value(rtype, &value, "example.com");
        assert_eq!(back, content, "{value}");
        assert_eq!(back_priority, priority, "{value}");
    }

    #[test]
    fn mx_carries_its_priority_in_the_value() {
        assert_eq!(
            written("MX", "mail.example.com", Some(10)),
            "10 mail.example.com."
        );
        assert_eq!(
            written("MX", "mail.example.com.", Some(10)),
            "10 mail.example.com."
        );
        assert_eq!(
            read_value("MX", "10 mail.example.com.", "example.com"),
            (Some(10), "mail.example.com".to_string())
        );
        round_trip("MX", "smtp.other.net", Some(20));
        assert!(write_value(&rec("MX", "example.com", "mail.example.com", None)).is_err());
    }

    #[test]
    fn a_target_without_a_trailing_dot_is_relative_to_the_zone() {
        assert_eq!(
            read_value("MX", "10 smtp", "example.com"),
            (Some(10), "smtp.example.com".to_string())
        );
        assert_eq!(
            read_value("MX", "5 @", "example.com"),
            (Some(5), "example.com".to_string())
        );
        assert_eq!(
            read_value("CNAME", "web", "example.com"),
            (None, "web.example.com".to_string())
        );
        assert_eq!(
            read_value("NS", "NS1.Other.NET.", "example.com"),
            (None, "ns1.other.net".to_string())
        );
        assert_eq!(
            read_value("MX", "0 .", "example.com"),
            (Some(0), ".".to_string())
        );
        round_trip("MX", ".", Some(0));
    }

    #[test]
    fn an_mx_value_that_does_not_parse_is_kept_whole() {
        assert_eq!(
            read_value("MX", "mail.example.com.", "example.com"),
            (None, "mail.example.com.".to_string())
        );
    }

    #[test]
    fn srv_splits_priority_from_weight_port_and_target() {
        assert_eq!(
            written("SRV", "60 5060 sip.example.com", Some(10)),
            "10 60 5060 sip.example.com."
        );
        assert_eq!(
            read_value("SRV", "10 60 5060 sip.example.com.", "example.com"),
            (Some(10), "60 5060 sip.example.com".to_string())
        );
        round_trip("SRV", "5 25565 mc.example.com", Some(0));
        assert!(
            write_value(&rec(
                "SRV",
                "_sip._tcp.example.com",
                "60 x sip.example.com",
                Some(1)
            ))
            .is_err()
        );
        assert!(write_value(&rec("SRV", "_sip._tcp.example.com", "60 5060", Some(1))).is_err());
        assert!(write_value(&rec("SRV", "_sip._tcp.example.com", "60 5060 a", None)).is_err());
    }

    #[test]
    fn cname_and_ns_targets_get_one_trailing_dot() {
        assert_eq!(
            written("CNAME", "www.example.com", None),
            "www.example.com."
        );
        assert_eq!(
            written("CNAME", "www.example.com.", None),
            "www.example.com."
        );
        assert_eq!(written("NS", "ns1.other.net", None), "ns1.other.net.");
        round_trip("CNAME", "www.example.com", None);
        round_trip("NS", "ns1.other.net", None);
        assert!(write_value(&rec("CNAME", "a.example.com", " ", None)).is_err());
    }

    #[test]
    fn address_values_pass_through() {
        assert_eq!(written("A", "192.0.2.1", None), "192.0.2.1");
        assert_eq!(written("AAAA", "2001:db8::1", None), "2001:db8::1");
        round_trip("AAAA", "2001:db8::1", None);
    }

    #[test]
    fn txt_is_quoted_and_escaped() {
        assert_eq!(written("TXT", "v=spf1 -all", None), "\"v=spf1 -all\"");
        assert_eq!(
            written("TXT", r#"say "hi" \ ok"#, None),
            r#""say \"hi\" \\ ok""#
        );
        round_trip("TXT", "v=spf1 -all", None);
        round_trip("TXT", r#"say "hi" \ ok"#, None);
        round_trip("TXT", r#"ends with a backslash \"#, None);
    }

    #[test]
    fn long_txt_is_split_into_chunks_of_at_most_255_bytes() {
        let long = "a".repeat(600);
        let value = written("TXT", &long, None);
        let lens: Vec<usize> = value
            .split("\" \"")
            .map(|c| c.trim_matches('"').len())
            .collect();
        assert_eq!(lens, [255, 255, 90]);
        round_trip("TXT", &long, None);
    }

    #[test]
    fn txt_chunks_never_split_a_character() {
        let text: String = "\u{e9}".repeat(200);
        let value = written("TXT", &text, None);
        let chunks: Vec<&str> = value.split("\" \"").map(|c| c.trim_matches('"')).collect();
        assert_eq!(chunks.len(), 2);
        assert!(chunks.iter().all(|c| c.len() <= 255));
        assert_eq!(chunks[0].len(), 254);
        round_trip("TXT", &text, None);
    }

    #[test]
    fn quoted_txt_chunks_are_joined_and_other_text_is_left_alone() {
        assert_eq!(read_txt("\"abc\" \"def\""), "abcdef");
        assert_eq!(read_txt("\"abc\"\"def\""), "abcdef");
        assert_eq!(read_txt("\"\""), "");
        assert_eq!(read_txt("plain"), "plain");
        assert_eq!(read_txt("\"open"), "\"open");
        assert_eq!(read_txt("\"a\" b"), "\"a\" b");
        assert_eq!(read_txt(r#""ends\""#), r#""ends\""#);
    }

    #[test]
    fn caa_values_are_quoted_when_written() {
        assert_eq!(
            written("CAA", "0 issue letsencrypt.org", None),
            "0 issue \"letsencrypt.org\""
        );
        assert_eq!(
            written("CAA", "0 issue \"letsencrypt.org\"", None),
            "0 issue \"letsencrypt.org\""
        );
        assert_eq!(
            written("CAA", "128  Iodef   mailto:a@example.com", None),
            "128 iodef \"mailto:a@example.com\""
        );
        round_trip("CAA", "0 issue \"letsencrypt.org\"", None);
        assert!(write_value(&rec("CAA", "example.com", "issue letsencrypt.org", None)).is_err());
        assert!(write_value(&rec("CAA", "example.com", "0 issue", None)).is_err());
        assert!(write_value(&rec("CAA", "example.com", "0 issue \"\"", None)).is_err());
    }

    #[test]
    fn ids_hold_the_name_type_and_value() {
        let id = record_id("@", "MX", "10 mail.example.com.");
        assert_eq!(id, "@/MX#10 mail.example.com.");
        assert_eq!(
            split_id(&id),
            Some(("@".into(), "MX".into(), "10 mail.example.com.".into()))
        );
        let odd = record_id("_a._tcp", "TXT", "\"x/y#z\"");
        assert_eq!(
            split_id(&odd),
            Some(("_a._tcp".into(), "TXT".into(), "\"x/y#z\"".into()))
        );
        assert_eq!(split_id(""), None);
        assert_eq!(split_id("www/A"), None);
        assert_eq!(split_id("/A#1"), None);
    }

    #[test]
    fn values_are_found_by_hint_then_loosely() {
        let entries = vec![
            Entry {
                value: "10 Mail.Example.com.".into(),
                comment: String::new(),
            },
            Entry {
                value: "20 backup.example.com.".into(),
                comment: String::new(),
            },
        ];
        let hints = ["20 backup.example.com.".to_string()];
        assert_eq!(find_entry(&entries, "MX", &hints), Some(1));
        let loose = ["10 mail.example.com".to_string()];
        assert_eq!(find_entry(&entries, "MX", &loose), Some(0));
        let txt = vec![Entry {
            value: "\"A\"".into(),
            comment: String::new(),
        }];
        assert_eq!(find_entry(&txt, "TXT", &["\"a\"".to_string()]), None);
        assert_eq!(find_entry(&txt, "TXT", &["\"A\"".to_string()]), Some(0));
    }

    #[test]
    fn duplicate_values_keep_the_first() {
        let mut entries = vec![
            Entry {
                value: "a".into(),
                comment: "one".into(),
            },
            Entry {
                value: "b".into(),
                comment: String::new(),
            },
            Entry {
                value: "a".into(),
                comment: "two".into(),
            },
        ];
        dedupe(&mut entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].comment, "one");
    }

    #[test]
    fn provider_errors_carry_their_code() {
        let body = json!({ "error": { "code": "unauthorized", "message": "unable to authenticate", "details": null } });
        assert_eq!(
            error_text(401, &body),
            "unable to authenticate (unauthorized)"
        );
        let no_message = json!({ "error": { "code": "locked" } });
        assert_eq!(error_text(423, &no_message), "locked");
        let no_code = json!({ "error": { "message": "boom" } });
        assert_eq!(error_text(500, &no_code), "boom");
        assert_eq!(error_text(500, &Value::Null), "");
    }

    #[test]
    fn zones_read_their_nameservers_without_trailing_dots() {
        let zone = parse_zone(&json!({
            "id": 42,
            "name": "Example.COM",
            "status": "error",
            "authoritative_nameservers": { "assigned": ["Hydrogen.ns.hetzner.com.", "oxygen.ns.hetzner.com."] },
        }))
        .expect("zone");
        assert_eq!(zone.id, "42");
        assert_eq!(zone.name, "example.com");
        assert_eq!(
            zone.nameservers,
            ["hydrogen.ns.hetzner.com", "oxygen.ns.hetzner.com"]
        );
        assert!(zone.paused);
        assert!(parse_zone(&json!({ "name": "x.com" })).is_none());
    }
}
