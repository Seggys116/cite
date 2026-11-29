use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri, header};
use axum::response::Response;
use cite_client::dns::{Change, DnsClient, ProviderKind, Record, TTL_AUTO, Zone};
use serde_json::{Value, json};

const TOKEN: &str = "test-token";
const ZONE_ID: &str = "42";
const ACTION_FAILURE: &str = "invalid input in field 'records': is invalid";

#[derive(Clone)]
struct Seen {
    method: String,
    path: String,
    query: HashMap<String, String>,
    auth: Option<String>,
    body: Value,
}

#[derive(Clone)]
struct Set {
    name: String,
    rtype: String,
    ttl: Option<u64>,
    records: Vec<Value>,
}

impl Set {
    fn json(&self) -> Value {
        json!({
            "id": format!("{}/{}", self.name, self.rtype),
            "name": self.name,
            "type": self.rtype,
            "ttl": self.ttl,
            "labels": {},
            "protection": { "change": false },
            "records": self.records,
            "zone": 42,
        })
    }

    fn values(&self) -> Vec<String> {
        self.records
            .iter()
            .map(|r| field(r, "value").to_string())
            .collect()
    }
}

#[derive(Default)]
struct Inner {
    sets: Vec<Set>,
    // action id -> polls so far and whether it ends in error
    polls: HashMap<u64, (u32, bool)>,
    next_action: u64,
    violations: Vec<String>,
    seen: Vec<Seen>,
}

struct Fake {
    zones: Vec<Value>,
    zone_page: usize,
    set_page: usize,
    // "name/TYPE" of sets whose writes end in an action error
    failing: Vec<String>,
    // "name/TYPE" of sets that answer writes with 423
    locked: Vec<String>,
    inner: Mutex<Inner>,
}

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn set(name: &str, rtype: &str, ttl: Option<u64>, records: &[(&str, &str)]) -> Set {
    Set {
        name: name.into(),
        rtype: rtype.into(),
        ttl,
        records: records
            .iter()
            .map(|(value, comment)| {
                if comment.is_empty() {
                    json!({ "value": value })
                } else {
                    json!({ "value": value, "comment": comment })
                }
            })
            .collect(),
    }
}

fn fake(sets: Vec<Set>) -> Fake {
    Fake {
        zones: Vec::new(),
        zone_page: 50,
        set_page: 100,
        failing: Vec::new(),
        locked: Vec::new(),
        inner: Mutex::new(Inner {
            sets,
            ..Inner::default()
        }),
    }
}

fn reply(status: u16, body: Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("response")
}

fn error(status: u16, code: &str, message: &str) -> Response {
    reply(
        status,
        json!({ "error": { "code": code, "message": message, "details": null } }),
    )
}

fn paged(key: &str, items: Vec<Value>, query: &HashMap<String, String>, cap: usize) -> Response {
    let number = |name: &str, default: usize| {
        query
            .get(name)
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(default)
    };
    let per_page = number("per_page", 25).clamp(1, cap);
    let page = number("page", 1).max(1);
    let last = items.len().div_ceil(per_page).max(1);
    let slice: Vec<Value> = items
        .iter()
        .skip((page - 1) * per_page)
        .take(per_page)
        .cloned()
        .collect();
    let next = if page < last {
        json!(page + 1)
    } else {
        Value::Null
    };
    let previous = if page > 1 {
        json!(page - 1)
    } else {
        Value::Null
    };
    let mut body = json!({
        "meta": { "pagination": {
            "page": page,
            "per_page": per_page,
            "previous_page": previous,
            "next_page": next,
            "last_page": last,
            "total_entries": items.len(),
        } },
    });
    body[key] = Value::Array(slice);
    reply(200, body)
}

fn action_json(id: u64, command: &str, status: &str, message: Option<&str>) -> Value {
    let progress = if status == "running" { 50 } else { 100 };
    let error = message.map(|m| json!({ "code": "invalid_input", "message": m }));
    json!({
        "id": id,
        "command": command,
        "status": status,
        "progress": progress,
        "started": "2026-11-25T10:00:00Z",
        "finished": null,
        "resources": [{ "id": 42, "type": "zone" }],
        "error": error,
    })
}

fn start(inner: &mut Inner, command: &str, fails: bool) -> Value {
    inner.next_action += 1;
    let id = inner.next_action;
    inner.polls.insert(id, (0, fails));
    action_json(id, command, "running", None)
}

fn poll(inner: &mut Inner, id: &str) -> Response {
    let Some(entry) = id.parse::<u64>().ok().and_then(|n| {
        inner.polls.get_mut(&n).map(|e| {
            e.0 += 1;
            (n, *e)
        })
    }) else {
        return error(404, "not_found", "action not found");
    };
    let (n, (count, fails)) = entry;
    let action = if count < 2 {
        action_json(n, "action", "running", None)
    } else if fails {
        action_json(n, "action", "error", Some(ACTION_FAILURE))
    } else {
        action_json(n, "action", "success", None)
    };
    reply(200, json!({ "action": action }))
}

fn create(f: &Fake, inner: &mut Inner, body: &Value) -> Response {
    let name = field(body, "name");
    let rtype = field(body, "type");
    let key = format!("{name}/{rtype}");
    if f.locked.contains(&key) {
        return error(423, "locked", "an action is already running");
    }
    let records = body
        .get("records")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if name.is_empty() || rtype.is_empty() || records.is_empty() {
        return error(422, "invalid_input", "invalid input");
    }
    if inner
        .sets
        .iter()
        .any(|s| s.name == name && s.rtype == rtype)
    {
        return error(409, "uniqueness_error", "the rrset already exists");
    }
    let created = Set {
        name: name.into(),
        rtype: rtype.into(),
        ttl: body.get("ttl").and_then(Value::as_u64),
        records,
    };
    let fails = f.failing.contains(&key);
    if !fails {
        inner.sets.push(created.clone());
    }
    let action = start(inner, "create_rrset", fails);
    reply(201, json!({ "rrset": created.json(), "action": action }))
}

fn change(
    f: &Fake,
    inner: &mut Inner,
    name: &str,
    rtype: &str,
    verb: &str,
    body: &Value,
) -> Response {
    let key = format!("{name}/{rtype}");
    if f.locked.contains(&key) {
        return error(423, "locked", "an action is already running");
    }
    let Some(at) = inner
        .sets
        .iter()
        .position(|s| s.name == name && s.rtype == rtype)
    else {
        return error(404, "not_found", "rrset not found");
    };
    let fails = f.failing.contains(&key);
    match verb {
        "set_records" => {
            let records = body
                .get("records")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if records.is_empty() || records.iter().any(|r| field(r, "value").is_empty()) {
                return error(422, "invalid_input", "invalid records");
            }
            if !fails {
                inner.sets[at].records = records;
            }
            let action = start(inner, "set_rrset_records", fails);
            reply(201, json!({ "action": action }))
        }
        "change_ttl" => {
            let Some(ttl) = body.get("ttl") else {
                inner
                    .violations
                    .push(format!("change_ttl on {key} had no ttl key: {body}"));
                return error(
                    422,
                    "invalid_input",
                    "invalid input in field 'ttl': is required",
                );
            };
            if !ttl.is_null() && ttl.as_u64().is_none() {
                return error(422, "invalid_input", "invalid input in field 'ttl'");
            }
            if !fails {
                inner.sets[at].ttl = ttl.as_u64();
            }
            let action = start(inner, "change_rrset_ttl", fails);
            reply(201, json!({ "action": action }))
        }
        _ => error(404, "not_found", "no route"),
    }
}

fn route(
    f: &Fake,
    method: &str,
    path: &str,
    query: &HashMap<String, String>,
    body: &Value,
) -> Response {
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let mut guard = f.inner.lock().expect("lock");
    let inner = &mut *guard;
    match (method, parts.as_slice()) {
        ("GET", ["zones"]) => paged("zones", f.zones.clone(), query, f.zone_page),
        ("GET", ["zones", "actions", id]) => poll(inner, id),
        ("GET", ["zones", zid, "rrsets"]) if *zid == ZONE_ID => paged(
            "rrsets",
            inner.sets.iter().map(Set::json).collect(),
            query,
            f.set_page,
        ),
        ("POST", ["zones", zid, "rrsets"]) if *zid == ZONE_ID => create(f, inner, body),
        ("GET", ["zones", zid, "rrsets", name, rtype]) if *zid == ZONE_ID => {
            match inner
                .sets
                .iter()
                .find(|s| s.name == *name && s.rtype == *rtype)
            {
                Some(s) => reply(200, json!({ "rrset": s.json() })),
                None => error(404, "not_found", "rrset not found"),
            }
        }
        ("DELETE", ["zones", zid, "rrsets", name, rtype]) if *zid == ZONE_ID => {
            let key = format!("{name}/{rtype}");
            if f.locked.contains(&key) {
                return error(423, "locked", "an action is already running");
            }
            let Some(at) = inner
                .sets
                .iter()
                .position(|s| s.name == *name && s.rtype == *rtype)
            else {
                return error(404, "not_found", "rrset not found");
            };
            let fails = f.failing.contains(&key);
            if !fails {
                inner.sets.remove(at);
            }
            let action = start(inner, "delete_rrset", fails);
            reply(201, json!({ "action": action }))
        }
        ("POST", ["zones", zid, "rrsets", name, rtype, "actions", verb]) if *zid == ZONE_ID => {
            change(f, inner, name, rtype, verb, body)
        }
        _ => error(404, "not_found", "no route"),
    }
}

async fn handle(
    State(f): State<Arc<Fake>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_string();
    let query: HashMap<String, String> = uri
        .query()
        .unwrap_or("")
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    f.inner.lock().expect("lock").seen.push(Seen {
        method: method.to_string(),
        path: path.clone(),
        query: query.clone(),
        auth: auth.clone(),
        body: body.clone(),
    });
    if auth.as_deref() != Some(format!("Bearer {TOKEN}").as_str()) {
        return error(401, "unauthorized", "unable to authenticate");
    }
    route(&f, method.as_str(), &path, &query, &body)
}

async fn serve(f: Fake) -> (Arc<Fake>, String) {
    let f = Arc::new(f);
    let app = Router::new().fallback(handle).with_state(f.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (f, format!("http://{addr}"))
}

fn seen(f: &Fake) -> Vec<Seen> {
    f.inner.lock().expect("lock").seen.clone()
}

fn seen_for(f: &Fake, method: &str, path: &str) -> Vec<Seen> {
    seen(f)
        .into_iter()
        .filter(|r| r.method == method && r.path == path)
        .collect()
}

fn writes(f: &Fake) -> Vec<Seen> {
    seen(f).into_iter().filter(|r| r.method != "GET").collect()
}

fn stored(f: &Fake, name: &str, rtype: &str) -> Option<Set> {
    f.inner
        .lock()
        .expect("lock")
        .sets
        .iter()
        .find(|s| s.name == name && s.rtype == rtype)
        .cloned()
}

// change_ttl without its ttl key is rejected by the fake and remembered here
fn assert_no_violations(f: &Fake) {
    let violations = f.inner.lock().expect("lock").violations.clone();
    assert!(violations.is_empty(), "{violations:?}");
}

fn client(base: &str) -> DnsClient {
    DnsClient::with_base(ProviderKind::Hetzner, TOKEN, base).expect("client")
}

fn zone_json(id: u64, name: &str, status: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "mode": "primary",
        "status": status,
        "ttl": 3600,
        "record_count": 4,
        "protection": { "delete": false },
        "labels": {},
        "created": "2026-01-01T00:00:00Z",
        "registrar": "hetzner",
        "primary_nameservers": [],
        "authoritative_nameservers": {
            "assigned": ["hydrogen.ns.hetzner.com.", "oxygen.ns.hetzner.com.", "helium.ns.hetzner.de."],
            "delegated": [],
            "delegation_last_check": null,
            "delegation_status": "valid",
        },
    })
}

fn example_zone() -> Zone {
    Zone {
        id: ZONE_ID.into(),
        name: "example.com".into(),
        nameservers: vec![
            "hydrogen.ns.hetzner.com".into(),
            "oxygen.ns.hetzner.com".into(),
            "helium.ns.hetzner.de".into(),
        ],
        ..Zone::default()
    }
}

fn rec(rtype: &str, name: &str, content: &str) -> Record {
    Record {
        rtype: rtype.into(),
        name: name.into(),
        content: content.into(),
        ..Record::default()
    }
}

fn with_ttl(mut r: Record, ttl: u32) -> Record {
    r.ttl = ttl;
    r
}

fn with_id(mut r: Record, id: &str) -> Record {
    r.id = id.into();
    r
}

#[tokio::test]
async fn verify_counts_the_zones() {
    let mut f = fake(vec![]);
    f.zones = vec![
        zone_json(1, "alpha.example.com", "ok"),
        zone_json(2, "beta.example.net", "ok"),
        zone_json(3, "gamma.example.org", "ok"),
    ];
    let (f, base) = serve(f).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Token works, 3 zones");
    assert!(verified.warnings.is_empty(), "{:?}", verified.warnings);
    let requests = seen_for(&f, "GET", "/zones");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].query["per_page"], "1");
}

#[tokio::test]
async fn verify_says_zone_in_the_singular() {
    let mut f = fake(vec![]);
    f.zones = vec![zone_json(1, "alpha.example.com", "ok")];
    let (_f, base) = serve(f).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Token works, 1 zone");
}

#[tokio::test]
async fn verify_warns_when_the_project_has_no_zones() {
    let (_f, base) = serve(fake(vec![])).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Token works");
    assert_eq!(verified.warnings, ["This project has no zones"]);
}

#[tokio::test]
async fn verify_reports_a_rejected_token_with_the_provider_text() {
    let (_f, base) = serve(fake(vec![])).await;
    let wrong = "wrong-token-9f3a";
    let err = DnsClient::with_base(ProviderKind::Hetzner, wrong, &base)
        .expect("client")
        .verify()
        .await
        .expect_err("rejected");
    assert_eq!(
        err.to_string(),
        "Hetzner (401): unable to authenticate (unauthorized)"
    );
    assert!(!err.to_string().contains(wrong));
}

#[tokio::test]
async fn zones_are_listed_across_pages() {
    let mut f = fake(vec![]);
    f.zone_page = 2;
    f.zones = vec![
        zone_json(3, "Gamma.example.org", "ok"),
        zone_json(1, "alpha.example.com", "ok"),
        zone_json(2, "beta.example.net", "error"),
    ];
    let (f, base) = serve(f).await;
    let zones = client(&base).list_zones().await.expect("zones");
    let names: Vec<&str> = zones.iter().map(|z| z.name.as_str()).collect();
    assert_eq!(
        names,
        ["alpha.example.com", "beta.example.net", "gamma.example.org"]
    );

    let alpha = &zones[0];
    assert_eq!(alpha.id, "1");
    assert_eq!(alpha.status.as_deref(), Some("ok"));
    assert_eq!(
        alpha.nameservers,
        [
            "hydrogen.ns.hetzner.com",
            "oxygen.ns.hetzner.com",
            "helium.ns.hetzner.de"
        ]
    );
    assert_eq!(alpha.account, None);
    assert_eq!(alpha.plan, None);
    assert!(!alpha.paused);
    assert!(zones[1].paused);
    assert_eq!(zones[1].status.as_deref(), Some("error"));
    assert_eq!(zones[2].id, "3");

    let requests = seen_for(&f, "GET", "/zones");
    let pages: Vec<&str> = requests.iter().map(|r| r.query["page"].as_str()).collect();
    assert_eq!(pages, ["1", "2"]);
    assert!(requests.iter().all(|r| r.query["per_page"] == "50"));
    assert!(requests.iter().all(|r| r.query["mode"] == "primary"));
}

fn record_fixtures() -> Vec<Set> {
    vec![
        set(
            "@",
            "SOA",
            Some(3600),
            &[(
                "hydrogen.ns.hetzner.com. dns.hetzner.com. 1 86400 10800 3600000 3600",
                "",
            )],
        ),
        set(
            "@",
            "NS",
            None,
            &[
                ("hydrogen.ns.hetzner.com.", ""),
                ("oxygen.ns.hetzner.com.", ""),
                ("helium.ns.hetzner.de.", ""),
                ("ns.custom.net.", "secondary"),
            ],
        ),
        set(
            "@",
            "MX",
            Some(3600),
            &[("10 mail.example.com.", ""), ("20 backup", "")],
        ),
        set(
            "_sip._tcp",
            "SRV",
            None,
            &[("10 5 5060 sip.example.com.", "")],
        ),
        set("@", "TXT", Some(300), &[("\"v=spf1 -all\"", "")]),
        set("long", "TXT", Some(300), &[("\"abc\" \"def\"", "")]),
        set("quote", "TXT", Some(300), &[(r#""say \"hi\"""#, "")]),
        set("www", "CNAME", Some(600), &[("web", "")]),
        set(
            "@",
            "CAA",
            Some(3600),
            &[("0 issue \"letsencrypt.org\"", "")],
        ),
        set("api", "A", Some(300), &[("192.0.2.1", "primary")]),
    ]
}

#[tokio::test]
async fn records_are_flattened_across_pages_and_normalised() {
    let mut f = fake(record_fixtures());
    f.set_page = 3;
    let (f, base) = serve(f).await;
    let records = client(&base)
        .list_records(&example_zone())
        .await
        .expect("records");
    assert_eq!(records.len(), 10, "{records:#?}");
    assert!(records.iter().all(|r| r.rtype != "SOA"));
    assert!(
        records.iter().all(|r| !r.content.contains("hetzner")),
        "{records:#?}"
    );
    let by_id = |id: &str| {
        records
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("no record {id}: {records:#?}"))
    };

    let mx = by_id("@/MX#10 mail.example.com.");
    assert_eq!(mx.name, "example.com");
    assert_eq!(mx.rtype, "MX");
    assert_eq!(mx.priority, Some(10));
    assert_eq!(mx.content, "mail.example.com");
    assert_eq!(mx.ttl, 3600);
    assert_eq!(mx.comment, "");
    assert!(!mx.proxiable && !mx.proxied && mx.tags.is_empty());

    let backup = by_id("@/MX#20 backup");
    assert_eq!(backup.priority, Some(20));
    assert_eq!(backup.content, "backup.example.com");

    let srv = by_id("_sip._tcp/SRV#10 5 5060 sip.example.com.");
    assert_eq!(srv.name, "_sip._tcp.example.com");
    assert_eq!(srv.priority, Some(10));
    assert_eq!(srv.content, "5 5060 sip.example.com");
    assert_eq!(srv.ttl, TTL_AUTO);

    let spf = by_id("@/TXT#\"v=spf1 -all\"");
    assert_eq!(spf.content, "v=spf1 -all");
    assert_eq!(spf.ttl, 300);
    assert_eq!(by_id("long/TXT#\"abc\" \"def\"").content, "abcdef");
    assert_eq!(by_id("long/TXT#\"abc\" \"def\"").name, "long.example.com");
    assert_eq!(by_id(r#"quote/TXT#"say \"hi\"""#).content, r#"say "hi""#);

    let cname = by_id("www/CNAME#web");
    assert_eq!(cname.name, "www.example.com");
    assert_eq!(cname.content, "web.example.com");
    assert_eq!(cname.ttl, 600);

    assert_eq!(
        by_id("@/CAA#0 issue \"letsencrypt.org\"").content,
        "0 issue \"letsencrypt.org\""
    );

    let api = by_id("api/A#192.0.2.1");
    assert_eq!(api.comment, "primary");
    assert_eq!(api.content, "192.0.2.1");

    let ns = by_id("@/NS#ns.custom.net.");
    assert_eq!(ns.content, "ns.custom.net");
    assert_eq!(ns.comment, "secondary");
    assert_eq!(ns.ttl, TTL_AUTO);

    let requests = seen_for(&f, "GET", "/zones/42/rrsets");
    let pages: Vec<&str> = requests.iter().map(|r| r.query["page"].as_str()).collect();
    assert_eq!(pages, ["1", "2", "3", "4"]);
    assert!(requests.iter().all(|r| r.query["per_page"] == "100"));
}

#[tokio::test]
async fn apply_without_changes_sends_nothing() {
    let (f, base) = serve(fake(vec![])).await;
    let report = client(&base)
        .apply(&example_zone(), &[])
        .await
        .expect("apply");
    assert_eq!(report.applied, 0);
    assert!(report.ok());
    assert!(seen(&f).is_empty());
}

#[tokio::test]
async fn apply_creates_a_record_in_a_new_set() {
    let (f, base) = serve(fake(vec![])).await;
    let mut a = with_ttl(rec("A", "www.example.com", "192.0.2.7"), 300);
    a.comment = "web".into();
    let report = client(&base)
        .apply(&example_zone(), &[Change::Create(a)])
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(report.applied, 1);

    assert_eq!(seen_for(&f, "GET", "/zones/42/rrsets/www/A").len(), 1);
    let posts = writes(&f);
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].method, "POST");
    assert_eq!(posts[0].path, "/zones/42/rrsets");
    assert_eq!(
        posts[0].body,
        json!({
            "name": "www", "type": "A", "ttl": 300,
            "records": [{ "value": "192.0.2.7", "comment": "web" }],
        })
    );
    let made = stored(&f, "www", "A").expect("set");
    assert_eq!(made.ttl, Some(300));
    assert_eq!(made.values(), ["192.0.2.7"]);
    assert_eq!(seen_for(&f, "GET", "/zones/actions/1").len(), 2);
    assert_no_violations(&f);
}

#[tokio::test]
async fn apply_writes_apex_names_as_at_and_values_in_zone_file_form() {
    let (f, base) = serve(fake(vec![])).await;
    let mut mx = rec("MX", "example.com", "mail.example.com");
    mx.priority = Some(10);
    let mut srv = with_ttl(
        rec("SRV", "_sip._tcp.example.com", "5 5060 sip.example.com"),
        3600,
    );
    srv.priority = Some(10);
    let cname = rec("CNAME", "alias.example.com", "www.example.com.");
    let caa = rec("CAA", "example.com", "0 issue letsencrypt.org");
    let report = client(&base)
        .apply(
            &example_zone(),
            &[
                Change::Create(mx),
                Change::Create(srv),
                Change::Create(cname),
                Change::Create(caa),
            ],
        )
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(report.applied, 4);

    assert_eq!(seen_for(&f, "GET", "/zones/42/rrsets/@/MX").len(), 1);
    assert_eq!(
        seen_for(&f, "GET", "/zones/42/rrsets/_sip._tcp/SRV").len(),
        1
    );
    let posts = writes(&f);
    assert_eq!(
        posts[0].body,
        json!({ "name": "@", "type": "MX", "ttl": null, "records": [{ "value": "10 mail.example.com." }] })
    );
    assert_eq!(
        posts[1].body,
        json!({
            "name": "_sip._tcp", "type": "SRV", "ttl": 3600,
            "records": [{ "value": "10 5 5060 sip.example.com." }],
        })
    );
    assert_eq!(
        posts[2].body,
        json!({ "name": "alias", "type": "CNAME", "ttl": null, "records": [{ "value": "www.example.com." }] })
    );
    assert_eq!(
        posts[3].body,
        json!({
            "name": "@", "type": "CAA", "ttl": null,
            "records": [{ "value": "0 issue \"letsencrypt.org\"" }],
        })
    );
}

#[tokio::test]
async fn changes_to_one_set_are_applied_together_in_first_seen_order() {
    let (f, base) = serve(fake(vec![])).await;
    let changes = [
        Change::Create(with_ttl(rec("A", "www.example.com", "192.0.2.1"), 300)),
        Change::Create(with_ttl(rec("A", "api.example.com", "192.0.2.5"), 120)),
        Change::Create(with_ttl(rec("A", "www.example.com", "192.0.2.2"), 600)),
        Change::Create(with_ttl(rec("A", "www.example.com", "192.0.2.1"), 300)),
    ];
    let report = client(&base)
        .apply(&example_zone(), &changes)
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(report.applied, 4);

    let posts = writes(&f);
    assert_eq!(posts.len(), 2);
    // the first record's ttl wins, and a repeated value is kept once
    assert_eq!(
        posts[0].body,
        json!({
            "name": "www", "type": "A", "ttl": 300,
            "records": [{ "value": "192.0.2.1" }, { "value": "192.0.2.2" }],
        })
    );
    assert_eq!(posts[1].body["name"], "api");
    assert_eq!(posts[1].body["ttl"], 120);
}

#[tokio::test]
async fn adding_to_an_existing_set_rewrites_it_with_both_values() {
    let f = fake(vec![set("www", "A", Some(300), &[("192.0.2.1", "edge")])]);
    let (f, base) = serve(f).await;
    let report = client(&base)
        .apply(
            &example_zone(),
            &[Change::Create(with_ttl(
                rec("A", "www.example.com", "192.0.2.2"),
                300,
            ))],
        )
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(report.applied, 1);

    let posts = writes(&f);
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].path, "/zones/42/rrsets/www/A/actions/set_records");
    assert_eq!(
        posts[0].body,
        json!({ "records": [
            { "value": "192.0.2.1", "comment": "edge" },
            { "value": "192.0.2.2" },
        ] })
    );
    assert_eq!(
        stored(&f, "www", "A").expect("set").values(),
        ["192.0.2.1", "192.0.2.2"]
    );
    assert_no_violations(&f);
}

#[tokio::test]
async fn updating_a_record_replaces_only_its_value_and_comment() {
    let f = fake(vec![set(
        "www",
        "A",
        Some(300),
        &[("192.0.2.1", ""), ("192.0.2.2", "keep")],
    )]);
    let (f, base) = serve(f).await;
    let before = with_id(
        with_ttl(rec("A", "www.example.com", "192.0.2.1"), 300),
        "www/A#192.0.2.1",
    );
    let mut after = before.clone();
    after.content = "192.0.2.9".into();
    after.comment = "moved".into();
    let report = client(&base)
        .apply(&example_zone(), &[Change::Update { before, after }])
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);

    let posts = writes(&f);
    assert_eq!(posts.len(), 1);
    assert_eq!(
        posts[0].body,
        json!({ "records": [
            { "value": "192.0.2.9", "comment": "moved" },
            { "value": "192.0.2.2", "comment": "keep" },
        ] })
    );
}

#[tokio::test]
async fn an_update_finds_its_record_by_the_value_in_the_id_when_the_content_differs() {
    let f = fake(vec![set("www", "CNAME", Some(300), &[("web", "")])]);
    let (f, base) = serve(f).await;
    let before = with_id(
        with_ttl(rec("CNAME", "www.example.com", "web.example.com"), 300),
        "www/CNAME#web",
    );
    let mut after = before.clone();
    after.content = "other.example.net".into();
    let report = client(&base)
        .apply(&example_zone(), &[Change::Update { before, after }])
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(
        stored(&f, "www", "CNAME").expect("set").values(),
        ["other.example.net."]
    );
}

#[tokio::test]
async fn deleting_one_of_two_records_keeps_the_other() {
    let f = fake(vec![set(
        "www",
        "A",
        Some(300),
        &[("192.0.2.1", ""), ("192.0.2.2", "")],
    )]);
    let (f, base) = serve(f).await;
    let gone = with_id(
        with_ttl(rec("A", "www.example.com", "192.0.2.1"), 300),
        "www/A#192.0.2.1",
    );
    let report = client(&base)
        .apply(&example_zone(), &[Change::Delete(gone)])
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(report.applied, 1);

    let posts = writes(&f);
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].path, "/zones/42/rrsets/www/A/actions/set_records");
    assert_eq!(
        posts[0].body,
        json!({ "records": [{ "value": "192.0.2.2" }] })
    );
    assert_eq!(stored(&f, "www", "A").expect("set").values(), ["192.0.2.2"]);
}

#[tokio::test]
async fn deleting_the_last_record_deletes_the_set() {
    let f = fake(vec![set("www", "A", Some(300), &[("192.0.2.1", "")])]);
    let (f, base) = serve(f).await;
    // no id: the record is found by its value
    let gone = rec("A", "www.example.com", "192.0.2.1");
    let report = client(&base)
        .apply(&example_zone(), &[Change::Delete(gone)])
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(report.applied, 1);

    let calls = writes(&f);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "DELETE");
    assert_eq!(calls[0].path, "/zones/42/rrsets/www/A");
    assert!(stored(&f, "www", "A").is_none());
}

#[tokio::test]
async fn deleting_a_record_that_is_already_gone_writes_nothing() {
    let f = fake(vec![set("www", "A", Some(300), &[("192.0.2.1", "")])]);
    let (f, base) = serve(f).await;
    let report = client(&base)
        .apply(
            &example_zone(),
            &[
                Change::Delete(rec("A", "www.example.com", "192.0.2.99")),
                Change::Delete(rec("A", "missing.example.com", "192.0.2.3")),
            ],
        )
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(report.applied, 2);
    assert!(writes(&f).is_empty());
}

#[tokio::test]
async fn a_ttl_change_is_sent_with_the_required_ttl_key() {
    let f = fake(vec![set("www", "A", Some(300), &[("192.0.2.1", "")])]);
    let (f, base) = serve(f).await;
    let before = with_id(
        with_ttl(rec("A", "www.example.com", "192.0.2.1"), 300),
        "www/A#192.0.2.1",
    );
    let mut after = before.clone();
    after.ttl = 3600;
    let report = client(&base)
        .apply(
            &example_zone(),
            &[Change::Update {
                before,
                after: after.clone(),
            }],
        )
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    let calls = writes(&f);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].path, "/zones/42/rrsets/www/A/actions/change_ttl");
    assert_eq!(calls[0].body, json!({ "ttl": 3600 }));
    assert_eq!(stored(&f, "www", "A").expect("set").ttl, Some(3600));

    // back to the zone default: the key is still there, as null
    let before = with_id(after.clone(), "www/A#192.0.2.1");
    let mut auto = after;
    auto.ttl = TTL_AUTO;
    let report = client(&base)
        .apply(
            &example_zone(),
            &[Change::Update {
                before,
                after: auto,
            }],
        )
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    let calls = writes(&f);
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].body, json!({ "ttl": null }));
    assert_eq!(stored(&f, "www", "A").expect("set").ttl, None);
    assert_no_violations(&f);
}

#[tokio::test]
async fn a_new_value_and_a_new_ttl_are_written_in_two_waited_steps() {
    let f = fake(vec![set("www", "A", Some(300), &[("192.0.2.1", "")])]);
    let (f, base) = serve(f).await;
    let report = client(&base)
        .apply(
            &example_zone(),
            &[Change::Create(with_ttl(
                rec("A", "www.example.com", "192.0.2.2"),
                900,
            ))],
        )
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    let paths: Vec<String> = writes(&f).into_iter().map(|r| r.path).collect();
    assert_eq!(
        paths,
        [
            "/zones/42/rrsets/www/A/actions/set_records",
            "/zones/42/rrsets/www/A/actions/change_ttl",
        ]
    );
    let all = seen(&f);
    let at = |needle: &str, nth: usize| {
        all.iter()
            .enumerate()
            .filter(|(_, r)| r.path.ends_with(needle))
            .nth(nth)
            .map(|(i, _)| i)
            .unwrap_or_else(|| panic!("no request for {needle}"))
    };
    // the first action is polled to the end before the next write starts
    assert!(at("/zones/actions/1", 1) < at("/change_ttl", 0));
    assert_no_violations(&f);
}

#[tokio::test]
async fn txt_is_written_as_quoted_chunks_of_at_most_255_bytes() {
    let (f, base) = serve(fake(vec![])).await;
    let long = format!("{}{}", "a".repeat(255), "b".repeat(45));
    let report = client(&base)
        .apply(
            &example_zone(),
            &[
                Change::Create(rec("TXT", "example.com", &long)),
                Change::Create(rec("TXT", "quote.example.com", r#"say "hi" \ ok"#)),
            ],
        )
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);

    let posts = writes(&f);
    let want = format!("\"{}\" \"{}\"", "a".repeat(255), "b".repeat(45));
    assert_eq!(posts[0].body["records"][0]["value"], want.as_str());
    assert_eq!(
        posts[1].body["records"][0]["value"],
        r#""say \"hi\" \\ ok""#
    );
}

#[tokio::test]
async fn an_action_that_ends_in_error_fails_its_group_and_the_others_still_apply() {
    let mut f = fake(vec![]);
    f.failing = vec!["bad/A".into()];
    let (f, base) = serve(f).await;
    let changes = [
        Change::Create(rec("A", "bad.example.com", "192.0.2.1")),
        Change::Create(rec("A", "bad.example.com", "192.0.2.2")),
        Change::Create(rec("A", "ok.example.com", "192.0.2.3")),
    ];
    let report = client(&base)
        .apply(&example_zone(), &changes)
        .await
        .expect("apply");
    assert_eq!(report.applied, 1);
    assert_eq!(
        report.failed,
        [
            (
                "create A bad.example.com".to_string(),
                ACTION_FAILURE.to_string()
            ),
            (
                "create A bad.example.com".to_string(),
                ACTION_FAILURE.to_string()
            ),
        ]
    );
    assert!(!report.ok());
    assert!(stored(&f, "bad", "A").is_none());
    assert_eq!(stored(&f, "ok", "A").expect("set").values(), ["192.0.2.3"]);
}

#[tokio::test]
async fn a_refused_write_is_reported_with_the_provider_text_and_no_lead() {
    let mut f = fake(vec![set("locked", "A", Some(300), &[("192.0.2.1", "")])]);
    f.locked = vec!["locked/A".into()];
    let (f, base) = serve(f).await;
    let changes = [
        Change::Create(with_ttl(rec("A", "locked.example.com", "192.0.2.2"), 300)),
        Change::Create(rec("A", "free.example.com", "192.0.2.3")),
    ];
    let report = client(&base)
        .apply(&example_zone(), &changes)
        .await
        .expect("apply");
    assert_eq!(report.applied, 1);
    assert_eq!(
        report.failed,
        [(
            "create A locked.example.com".to_string(),
            "an action is already running (locked)".to_string()
        )]
    );
    assert_eq!(
        stored(&f, "locked", "A").expect("set").values(),
        ["192.0.2.1"]
    );
    assert!(stored(&f, "free", "A").is_some());
}

#[tokio::test]
async fn an_update_whose_record_is_gone_fails_its_group() {
    let f = fake(vec![set("www", "A", Some(300), &[("192.0.2.1", "")])]);
    let (f, base) = serve(f).await;
    let before = with_id(
        with_ttl(rec("A", "www.example.com", "192.0.2.7"), 300),
        "www/A#192.0.2.7",
    );
    let mut after = before.clone();
    after.content = "192.0.2.8".into();
    let report = client(&base)
        .apply(&example_zone(), &[Change::Update { before, after }])
        .await
        .expect("apply");
    assert_eq!(report.applied, 0);
    assert_eq!(
        report.failed,
        [(
            "update A www.example.com".to_string(),
            "the record to change is no longer there".to_string()
        )]
    );
    assert!(writes(&f).is_empty());
}

#[tokio::test]
async fn a_value_that_cannot_be_written_stops_before_anything_is_sent() {
    let (f, base) = serve(fake(vec![])).await;
    let mut srv = rec(
        "SRV",
        "_sip._tcp.example.com",
        "5 not-a-port sip.example.com",
    );
    srv.priority = Some(10);
    let err = client(&base)
        .apply(
            &example_zone(),
            &[
                Change::Create(rec("A", "www.example.com", "192.0.2.1")),
                Change::Create(srv),
            ],
        )
        .await
        .expect_err("bad srv");
    assert!(err.to_string().starts_with("Hetzner: "), "{err}");
    assert!(err.to_string().contains("SRV"), "{err}");

    let err = client(&base)
        .apply(
            &example_zone(),
            &[Change::Create(rec(
                "CAA",
                "example.com",
                "issue letsencrypt.org",
            ))],
        )
        .await
        .expect_err("bad caa");
    assert!(err.to_string().contains("CAA"), "{err}");

    let err = client(&base)
        .apply(
            &example_zone(),
            &[Change::Create(rec("A", "www.other.net", "192.0.2.1"))],
        )
        .await
        .expect_err("outside the zone");
    assert!(err.to_string().contains("not inside the zone"), "{err}");

    let before = rec("A", "a.example.com", "192.0.2.1");
    let after = rec("A", "b.example.com", "192.0.2.1");
    let err = client(&base)
        .apply(&example_zone(), &[Change::Update { before, after }])
        .await
        .expect_err("moved");
    assert!(err.to_string().contains("cannot move"), "{err}");
    assert!(seen(&f).is_empty());
}

#[tokio::test]
async fn every_request_carries_the_bearer_token_and_no_error_shows_it() {
    let mut f = fake(record_fixtures());
    f.zones = vec![zone_json(42, "example.com", "ok")];
    let (f, base) = serve(f).await;
    let c = client(&base);
    c.verify().await.expect("verify");
    c.list_zones().await.expect("zones");
    c.list_records(&example_zone()).await.expect("records");
    c.apply(
        &example_zone(),
        &[Change::Create(rec("A", "new.example.com", "192.0.2.1"))],
    )
    .await
    .expect("apply");
    let all = seen(&f);
    assert!(all.len() >= 6);
    let want = format!("Bearer {TOKEN}");
    assert!(all.iter().all(|r| r.auth.as_deref() == Some(want.as_str())));
    assert!(!format!("{c:?}").contains(TOKEN));

    let wrong = "wrong-token-9f3a";
    let bad = DnsClient::with_base(ProviderKind::Hetzner, wrong, &base).expect("client");
    for err in [
        bad.list_zones().await.expect_err("zones"),
        bad.list_records(&example_zone())
            .await
            .expect_err("records"),
    ] {
        assert_eq!(
            err.to_string(),
            "Hetzner (401): unable to authenticate (unauthorized)"
        );
        assert!(!err.to_string().contains(wrong));
    }
    let report = bad
        .apply(
            &example_zone(),
            &[Change::Create(rec("A", "x.example.com", "192.0.2.1"))],
        )
        .await
        .expect("apply");
    assert_eq!(report.applied, 0);
    assert_eq!(
        report.failed,
        [(
            "create A x.example.com".to_string(),
            "unable to authenticate (unauthorized)".to_string()
        )]
    );
    assert!(!format!("{report:?}").contains(wrong));

    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = closed.local_addr().expect("addr");
    drop(closed);
    let err = client(&format!("http://{addr}"))
        .list_zones()
        .await
        .expect_err("unreachable");
    assert!(err.to_string().starts_with("Hetzner: "), "{err}");
    assert!(!err.to_string().contains(TOKEN));
}
