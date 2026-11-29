use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri, header};
use axum::response::Response;
use cite_client::dns::{Change, DnsClient, ProviderKind, Record, Zone};
use serde_json::{Value, json};

const KEY: &str = "pk1_test";
const SECRET: &str = "sk1_test";
const CREDENTIAL: &str = "pk1_test:sk1_test";

#[derive(Clone)]
struct Seen {
    method: String,
    path: String,
    key: Option<String>,
    secret: Option<String>,
    content_type: Option<String>,
    body: Value,
}

struct Canned {
    status: u16,
    body: Value,
}

impl Canned {
    fn new(status: u16, body: Value) -> Self {
        Self { status, body }
    }

    fn render(self) -> Response {
        Response::builder()
            .status(self.status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(self.body.to_string()))
            .expect("response")
    }
}

struct Fake {
    domains: Vec<Value>,
    records: Mutex<Vec<Value>>,
    next_id: Mutex<u64>,
    scripts: Mutex<HashMap<String, VecDeque<Canned>>>,
    seen: Mutex<Vec<Seen>>,
}

fn fake(domains: Vec<Value>, records: Vec<Value>) -> Arc<Fake> {
    Arc::new(Fake {
        domains,
        records: Mutex::new(records),
        next_id: Mutex::new(5000),
        scripts: Mutex::new(HashMap::new()),
        seen: Mutex::new(Vec::new()),
    })
}

fn script(fake: &Fake, key: &str, canned: Canned) {
    fake.scripts
        .lock()
        .expect("lock")
        .entry(key.to_string())
        .or_default()
        .push_back(canned);
}

fn seen(fake: &Fake) -> Vec<Seen> {
    fake.seen.lock().expect("lock").clone()
}

fn seen_for(fake: &Fake, path: &str) -> Vec<Seen> {
    seen(fake).into_iter().filter(|r| r.path == path).collect()
}

fn error(code: &str, message: &str) -> Canned {
    Canned::new(
        400,
        json!({ "status": "ERROR", "code": code, "message": message }),
    )
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn id_is(record: &Value, id: &str) -> bool {
    record["id"].as_str() == Some(id)
}

fn fqdn(name: &str, domain: &str) -> String {
    if name.is_empty() {
        domain.to_string()
    } else {
        format!("{name}.{domain}")
    }
}

fn prio_of(body: &Value) -> Value {
    body.get("prio")
        .and_then(Value::as_u64)
        .map_or(Value::Null, |p| json!(p.to_string()))
}

async fn handle(
    State(fake): State<Arc<Fake>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_string();
    let key = header_text(&headers, "x-api-key");
    let secret = header_text(&headers, "x-secret-api-key");
    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    fake.seen.lock().expect("lock").push(Seen {
        method: method.to_string(),
        path: path.clone(),
        key: key.clone(),
        secret: secret.clone(),
        content_type: header_text(&headers, "content-type"),
        body: parsed.clone(),
    });
    if key.as_deref() != Some(KEY) || secret.as_deref() != Some(SECRET) {
        return error("INVALID_API_KEYS_001", "Invalid API key. (001)").render();
    }
    let next = fake
        .scripts
        .lock()
        .expect("lock")
        .get_mut(&format!("{method} {path}"))
        .and_then(VecDeque::pop_front);
    if let Some(canned) = next {
        return canned.render();
    }
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method.as_str(), parts.as_slice()) {
        ("POST", ["domain", "listAll"]) => {
            let start = parsed["start"].as_u64().unwrap_or(0) as usize;
            let page: Vec<Value> = fake
                .domains
                .iter()
                .skip(start)
                .take(1000)
                .cloned()
                .collect();
            Canned::new(
                200,
                json!({ "status": "SUCCESS", "count": page.len(), "domains": page }),
            )
            .render()
        }
        ("POST", ["dns", "retrieve", _]) => {
            let records = fake.records.lock().expect("lock").clone();
            Canned::new(
                200,
                json!({ "status": "SUCCESS", "cloudflare": "disabled", "records": records }),
            )
            .render()
        }
        ("POST", ["dns", "create", domain]) => {
            let name = fqdn(parsed["name"].as_str().unwrap_or(""), domain);
            let mut records = fake.records.lock().expect("lock");
            let duplicate = records.iter().find(|r| {
                r["name"] == json!(name)
                    && r["type"] == parsed["type"]
                    && r["content"] == parsed["content"]
            });
            if let Some(existing) = duplicate {
                return Canned::new(
                    400,
                    json!({
                        "status": "ERROR", "code": "DUPLICATE_RECORD",
                        "message": "Create error: duplicate record", "existingId": existing["id"],
                    }),
                )
                .render();
            }
            let mut next = fake.next_id.lock().expect("lock");
            *next += 1;
            let id = *next;
            records.push(json!({
                "id": id.to_string(), "name": name, "type": parsed["type"],
                "content": parsed["content"], "ttl": parsed["ttl"].to_string(),
                "prio": prio_of(&parsed), "notes": parsed["notes"],
            }));
            Canned::new(200, json!({ "status": "SUCCESS", "id": id })).render()
        }
        ("POST", ["dns", "edit", domain, id]) => {
            let mut records = fake.records.lock().expect("lock");
            let Some(slot) = records.iter_mut().find(|r| id_is(r, id)) else {
                return error("INVALID_RECORD_ID", "Invalid record id.").render();
            };
            if let Some(name) = parsed.get("name").and_then(Value::as_str) {
                slot["name"] = json!(fqdn(name, domain));
            }
            for field in ["type", "content", "notes"] {
                if let Some(v) = parsed.get(field) {
                    slot[field] = v.clone();
                }
            }
            if let Some(ttl) = parsed.get("ttl") {
                slot["ttl"] = json!(ttl.to_string());
            }
            if parsed.get("prio").is_some() {
                slot["prio"] = prio_of(&parsed);
            }
            Canned::new(200, json!({ "status": "SUCCESS" })).render()
        }
        ("POST", ["dns", "delete", _, id]) => {
            let mut records = fake.records.lock().expect("lock");
            let before = records.len();
            records.retain(|r| !id_is(r, id));
            if records.len() == before {
                return error("INVALID_RECORD_ID", "Invalid record id.").render();
            }
            Canned::new(200, json!({ "status": "SUCCESS" })).render()
        }
        _ => error("INVALID_DOMAIN", "No route").render(),
    }
}

async fn serve(fake: Arc<Fake>) -> String {
    let app = Router::new().fallback(handle).with_state(fake);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn client(base: &str) -> DnsClient {
    DnsClient::with_base(ProviderKind::Porkbun, CREDENTIAL, base).expect("client")
}

fn domain_json(name: &str, api_access: u8, not_local: u8) -> Value {
    json!({
        "domain": name, "status": "ACTIVE", "tld": "com",
        "createDate": "2021-01-15 10:00:00", "expireDate": "2027-01-15 10:00:00",
        "securityLock": 1, "whoisPrivacy": 1, "autoRenew": 1,
        "apiAccess": api_access, "notLocal": not_local,
    })
}

fn example_zone() -> Zone {
    Zone {
        id: "example.com".into(),
        name: "example.com".into(),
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

fn stored(id: &str, rtype: &str, name: &str, content: &str, ttl: &str, notes: &str) -> Value {
    json!({
        "id": id, "name": name, "type": rtype, "content": content,
        "ttl": ttl, "prio": "0", "notes": notes,
    })
}

fn starts(requests: &[Seen]) -> Vec<u64> {
    requests
        .iter()
        .map(|r| r.body["start"].as_u64().expect("start"))
        .collect()
}

const LIST_ALL: &str = "/domain/listAll";
const CREATE: &str = "/dns/create/example.com";

#[tokio::test]
async fn wrong_keys_are_refused_with_a_plain_message_and_never_echoed() {
    let f = fake(vec![domain_json("example.com", 1, 0)], vec![]);
    let base = serve(f.clone()).await;
    let c =
        DnsClient::with_base(ProviderKind::Porkbun, "pk1_wrong:sk1_wrong", &base).expect("client");
    let want = "Porkbun (400): Porkbun refused the API key and secret (INVALID_API_KEYS_001)";
    assert_eq!(c.verify().await.expect_err("verify").to_string(), want);
    assert_eq!(c.list_zones().await.expect_err("zones").to_string(), want);
    assert_eq!(
        c.list_records(&example_zone())
            .await
            .expect_err("records")
            .to_string(),
        want
    );
    let report = c
        .apply(
            &example_zone(),
            &[Change::Create(rec("A", "www.example.com", "192.0.2.1"))],
        )
        .await
        .expect("apply");
    assert_eq!(report.applied, 0);
    assert_eq!(
        report.failed,
        [(
            "create A www.example.com".to_string(),
            "Porkbun refused the API key and secret (INVALID_API_KEYS_001)".to_string()
        )]
    );
    for (_, why) in &report.failed {
        assert!(!why.contains("pk1_wrong") && !why.contains("sk1_wrong"));
    }
    assert!(!format!("{c:?}").contains("wrong"));
    assert!(f.records.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn every_request_is_a_json_post_with_both_key_headers() {
    let f = fake(
        vec![domain_json("example.com", 1, 0)],
        vec![stored("1", "A", "example.com", "192.0.2.1", "600", "")],
    );
    let base = serve(f.clone()).await;
    let c = client(&base);
    c.verify().await.expect("verify");
    c.list_zones().await.expect("zones");
    c.list_records(&example_zone()).await.expect("records");
    c.apply(
        &example_zone(),
        &[Change::Delete(Record {
            id: "1".into(),
            ..rec("A", "example.com", "192.0.2.1")
        })],
    )
    .await
    .expect("apply");
    let all = seen(&f);
    assert_eq!(all.len(), 4);
    for r in &all {
        assert_eq!(r.method, "POST", "{}", r.path);
        assert_eq!(r.key.as_deref(), Some(KEY));
        assert_eq!(r.secret.as_deref(), Some(SECRET));
        assert!(
            r.content_type
                .as_deref()
                .is_some_and(|t| t.starts_with("application/json")),
            "{:?}",
            r.content_type
        );
        assert!(r.body.is_object(), "{}", r.path);
    }
    let debug = format!("{c:?}");
    assert!(!debug.contains(KEY) && !debug.contains(SECRET));

    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = closed.local_addr().expect("addr");
    drop(closed);
    let err = client(&format!("http://{addr}"))
        .list_zones()
        .await
        .expect_err("unreachable");
    assert!(err.to_string().starts_with("Porkbun: "), "{err}");
    assert!(!err.to_string().contains(KEY) && !err.to_string().contains(SECRET));
}

#[tokio::test]
async fn verify_counts_domains_and_names_those_without_api_access() {
    let f = fake(
        vec![
            domain_json("a.com", 0, 0),
            domain_json("b.com", 1, 0),
            domain_json("c.com", 0, 0),
        ],
        vec![],
    );
    let base = serve(f.clone()).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Keys work, 3 domains");
    assert_eq!(
        verified.warnings,
        ["API access is off for a.com, c.com. Switch it on for each domain in Porkbun."]
    );
    let requests = seen_for(&f, LIST_ALL);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body, json!({ "start": 0 }));
}

#[tokio::test]
async fn verify_lists_five_domains_then_a_count() {
    let mut domains: Vec<Value> = (1..=7)
        .map(|i| domain_json(&format!("d{i}.com"), 0, 0))
        .collect();
    domains.push(domain_json("ok.com", 1, 0));
    let f = fake(domains, vec![]);
    let base = serve(f).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Keys work, 8 domains");
    assert_eq!(
        verified.warnings,
        [
            "API access is off for d1.com, d2.com, d3.com, d4.com, d5.com and 2 more. Switch it on for each domain in Porkbun."
        ]
    );
}

#[tokio::test]
async fn verify_without_problems_has_no_warnings_and_an_empty_account_is_flagged() {
    let f = fake(vec![domain_json("a.com", 1, 0)], vec![]);
    let base = serve(f).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Keys work, 1 domain");
    assert!(verified.warnings.is_empty(), "{:?}", verified.warnings);

    let empty = fake(vec![], vec![]);
    let base = serve(empty).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Keys work, 0 domains");
    assert_eq!(verified.warnings, ["These keys see no domains"]);
}

#[tokio::test]
async fn domains_are_listed_across_pages_of_a_thousand() {
    let domains: Vec<Value> = (0..1003)
        .map(|i| domain_json(&format!("d{i:04}.example"), 1, 0))
        .collect();
    let f = fake(domains, vec![]);
    let base = serve(f.clone()).await;
    let c = client(&base);
    let zones = c.list_zones().await.expect("zones");
    assert_eq!(zones.len(), 1003);
    assert_eq!(zones[0].name, "d0000.example");
    assert_eq!(zones[1002].name, "d1002.example");
    assert_eq!(starts(&seen_for(&f, LIST_ALL)), [0, 1000]);

    let verified = c.verify().await.expect("verify");
    assert_eq!(verified.summary, "Keys work, 1003 domains");
    assert_eq!(starts(&seen_for(&f, LIST_ALL)), [0, 1000, 0, 1000]);
}

#[tokio::test]
async fn a_full_last_page_costs_one_more_request_that_ends_the_list() {
    let domains: Vec<Value> = (0..1000)
        .map(|i| domain_json(&format!("d{i:04}.example"), 1, 0))
        .collect();
    let f = fake(domains, vec![]);
    let base = serve(f.clone()).await;
    let zones = client(&base).list_zones().await.expect("zones");
    assert_eq!(zones.len(), 1000);
    assert_eq!(starts(&seen_for(&f, LIST_ALL)), [0, 1000]);
}

#[tokio::test]
async fn zones_carry_status_and_are_paused_without_api_access_or_when_not_local() {
    let f = fake(
        vec![
            domain_json("Gamma.example.org", 1, 0),
            domain_json("alpha.example.com", 0, 0),
            domain_json("beta.example.net", 1, 1),
            json!({ "domain": "delta.example.io", "status": "EXPIRED", "apiAccess": "1", "notLocal": "0" }),
        ],
        vec![],
    );
    let base = serve(f).await;
    let zones = client(&base).list_zones().await.expect("zones");
    let names: Vec<&str> = zones.iter().map(|z| z.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "alpha.example.com",
            "beta.example.net",
            "delta.example.io",
            "gamma.example.org"
        ]
    );
    let paused: Vec<bool> = zones.iter().map(|z| z.paused).collect();
    assert_eq!(paused, [true, true, false, false]);
    assert_eq!(zones[3].id, "Gamma.example.org");
    assert_eq!(zones[3].status.as_deref(), Some("active"));
    assert_eq!(zones[2].status.as_deref(), Some("expired"));
    assert!(
        zones
            .iter()
            .all(|z| z.nameservers.is_empty() && z.account.is_none() && z.plan.is_none())
    );
}

fn record_fixtures() -> Vec<Value> {
    vec![
        json!({ "id": "1", "name": "example.com", "type": "A", "content": "192.0.2.1",
                "ttl": "600", "prio": "0", "notes": "" }),
        json!({ "id": "2", "name": "WWW.example.com", "type": "CNAME", "content": "example.com.",
                "ttl": "300", "prio": null, "notes": "site" }),
        json!({ "id": "3", "name": "example.com", "type": "MX", "content": "mail.example.com",
                "ttl": "600", "prio": "10", "notes": null }),
        json!({ "id": "4", "name": "_sip._tcp.example.com", "type": "SRV",
                "content": "5 5060 sip.example.com.", "ttl": "3600", "prio": "10", "notes": "" }),
        json!({ "id": "5", "name": "example.com", "type": "TXT", "content": "v=spf1 -all",
                "ttl": "600", "prio": "0", "notes": "" }),
        json!({ "id": "6", "name": "example.com", "type": "CAA", "content": "0 issue \"letsencrypt.org\"",
                "ttl": "600", "prio": "0", "notes": "" }),
        json!({ "id": "7", "name": "sub.example.com", "type": "NS", "content": "ns1.other.net.",
                "ttl": 3600, "prio": "0", "notes": "" }),
        json!({ "id": "8", "name": "example.com", "type": "HTTPS", "content": "1 . alpn=h2",
                "ttl": "600", "prio": "0", "notes": "" }),
    ]
}

#[tokio::test]
async fn records_are_read_from_string_fields_and_full_names() {
    let f = fake(vec![], record_fixtures());
    let base = serve(f.clone()).await;
    let records = client(&base)
        .list_records(&example_zone())
        .await
        .expect("records");
    assert_eq!(records.len(), 8);
    let by_id = |id: &str| records.iter().find(|r| r.id == id).expect(id);

    let apex = by_id("1");
    assert_eq!(apex.name, "example.com");
    assert_eq!(apex.ttl, 600);
    assert_eq!(apex.priority, None);
    assert_eq!(apex.comment, "");
    assert!(!apex.proxied && !apex.proxiable);

    let www = by_id("2");
    assert_eq!(www.name, "www.example.com");
    assert_eq!(www.content, "example.com");
    assert_eq!(www.ttl, 300);
    assert_eq!(www.comment, "site");

    let mx = by_id("3");
    assert_eq!(mx.priority, Some(10));
    assert_eq!(mx.content, "mail.example.com");
    assert_eq!(mx.comment, "");

    let srv = by_id("4");
    assert_eq!(srv.name, "_sip._tcp.example.com");
    assert_eq!(srv.content, "5 5060 sip.example.com");
    assert_eq!(srv.priority, Some(10));
    assert_eq!(srv.ttl, 3600);

    assert_eq!(by_id("5").content, "v=spf1 -all");
    assert_eq!(by_id("6").content, "0 issue \"letsencrypt.org\"");
    assert_eq!(by_id("6").priority, None);
    let ns = by_id("7");
    assert_eq!(ns.content, "ns1.other.net");
    assert_eq!(ns.ttl, 3600);
    assert!(!by_id("8").editable());

    let requests = seen_for(&f, "/dns/retrieve/example.com");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body, json!({}));
}

#[tokio::test]
async fn create_edit_and_delete_send_the_full_field_set() {
    let f = fake(
        vec![],
        vec![
            stored("100", "A", "www.example.com", "192.0.2.1", "600", "old"),
            stored("101", "A", "old.example.com", "192.0.2.9", "600", ""),
        ],
    );
    let base = serve(f.clone()).await;

    let a = rec("A", "api.example.com", "192.0.2.2");
    let mut mx = rec("MX", "example.com", "mail.example.com.");
    mx.priority = Some(10);
    mx.ttl = 3600;
    mx.comment = "mail".into();
    let mut srv = rec("SRV", "_sip._tcp.example.com", "5 5060 sip.example.com");
    srv.priority = Some(10);
    srv.ttl = 900;
    let mut txt = rec("TXT", "*.example.com", "v=spf1 -all");
    txt.ttl = 1200;
    let mut before = rec("A", "www.example.com", "192.0.2.1");
    before.id = "100".into();
    before.comment = "old".into();
    let mut after = before.clone();
    after.id = String::new();
    after.content = "192.0.2.9".into();
    after.ttl = 900;
    after.comment = String::new();
    let mut gone = rec("A", "old.example.com", "192.0.2.9");
    gone.id = "101".into();

    let changes = vec![
        Change::Create(a),
        Change::Create(mx),
        Change::Create(srv),
        Change::Create(txt),
        Change::Update { before, after },
        Change::Delete(gone),
    ];
    let c = client(&base);
    let report = c.apply(&example_zone(), &changes).await.expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(report.applied, 6);
    assert!(report.warnings.is_empty());

    let order: Vec<(String, String)> = seen(&f).into_iter().map(|r| (r.method, r.path)).collect();
    let want: Vec<(String, String)> = [
        CREATE,
        CREATE,
        CREATE,
        CREATE,
        "/dns/edit/example.com/100",
        "/dns/delete/example.com/101",
    ]
    .iter()
    .map(|p| ("POST".to_string(), p.to_string()))
    .collect();
    assert_eq!(order, want);

    let creates = seen_for(&f, CREATE);
    assert_eq!(
        creates[0].body,
        json!({ "name": "api", "type": "A", "content": "192.0.2.2", "ttl": 600, "notes": "" })
    );
    assert_eq!(
        creates[1].body,
        json!({ "name": "", "type": "MX", "content": "mail.example.com", "ttl": 3600,
                "prio": 10, "notes": "mail" })
    );
    assert_eq!(
        creates[2].body,
        json!({ "name": "_sip._tcp", "type": "SRV", "content": "5 5060 sip.example.com",
                "ttl": 900, "prio": 10, "notes": "" })
    );
    assert_eq!(
        creates[3].body,
        json!({ "name": "*", "type": "TXT", "content": "v=spf1 -all", "ttl": 1200, "notes": "" })
    );
    assert_eq!(
        seen_for(&f, "/dns/edit/example.com/100")[0].body,
        json!({ "name": "www", "type": "A", "content": "192.0.2.9", "ttl": 900, "notes": "" })
    );
    assert_eq!(
        seen_for(&f, "/dns/delete/example.com/101")[0].body,
        json!({})
    );

    // the numeric id the create answered with is the string id the list shows
    let records = c.list_records(&example_zone()).await.expect("records");
    assert_eq!(records.len(), 5);
    assert!(records.iter().all(|r| r.id != "101"));
    let api = records
        .iter()
        .find(|r| r.name == "api.example.com")
        .expect("api");
    assert_eq!(api.id, "5001");
    assert_eq!(api.ttl, 600);
    let apex_mx = records.iter().find(|r| r.rtype == "MX").expect("mx");
    assert_eq!(apex_mx.name, "example.com");
    assert_eq!(apex_mx.priority, Some(10));
    assert_eq!(apex_mx.comment, "mail");
    let wildcard = records.iter().find(|r| r.rtype == "TXT").expect("txt");
    assert_eq!(wildcard.name, "*.example.com");
    let www = records.iter().find(|r| r.id == "100").expect("www");
    assert_eq!(
        (www.content.as_str(), www.ttl, www.comment.as_str()),
        ("192.0.2.9", 900, "")
    );
}

#[tokio::test]
async fn provider_warnings_are_collected_once_each() {
    let f = fake(vec![], vec![]);
    let one = "example.com is delegated to nameservers we do not operate";
    let two = "this change does not affect what resolves";
    script(
        &f,
        &format!("POST {CREATE}"),
        Canned::new(
            200,
            json!({ "status": "SUCCESS", "id": 1, "warnings": [one] }),
        ),
    );
    script(
        &f,
        &format!("POST {CREATE}"),
        Canned::new(
            200,
            json!({ "status": "SUCCESS", "id": 2, "warnings": [one, two] }),
        ),
    );
    let base = serve(f.clone()).await;
    let changes = [
        Change::Create(rec("A", "a.example.com", "192.0.2.1")),
        Change::Create(rec("A", "b.example.com", "192.0.2.2")),
        Change::Create(rec("A", "c.example.com", "192.0.2.3")),
    ];
    let report = client(&base)
        .apply(&example_zone(), &changes)
        .await
        .expect("apply");
    assert!(report.ok());
    assert_eq!(report.applied, 3);
    assert_eq!(report.warnings, [one, two]);
}

#[tokio::test]
async fn a_duplicate_is_reported_and_the_next_change_still_runs() {
    let f = fake(
        vec![],
        vec![stored(
            "100",
            "A",
            "www.example.com",
            "192.0.2.1",
            "600",
            "",
        )],
    );
    let base = serve(f.clone()).await;
    let changes = [
        Change::Create(rec("A", "www.example.com", "192.0.2.1")),
        Change::Create(rec("A", "api.example.com", "192.0.2.2")),
    ];
    let report = client(&base)
        .apply(&example_zone(), &changes)
        .await
        .expect("apply");
    assert_eq!(report.applied, 1);
    assert_eq!(
        report.failed,
        [(
            "create A www.example.com".to_string(),
            "Create error: duplicate record (DUPLICATE_RECORD)".to_string()
        )]
    );
    assert!(!report.ok());
    assert_eq!(seen_for(&f, CREATE).len(), 2);
    assert_eq!(f.records.lock().expect("lock").len(), 2);
}

#[tokio::test]
async fn a_200_reply_that_is_not_success_is_a_failure() {
    let f = fake(vec![], vec![]);
    script(
        &f,
        &format!("POST {CREATE}"),
        Canned::new(
            200,
            json!({ "status": "ERROR", "code": "INVALID_INPUT", "message": "Bad content" }),
        ),
    );
    script(
        &f,
        "POST /dns/retrieve/example.com",
        Canned::new(
            200,
            json!({ "status": "ERROR", "code": "X", "message": "nope" }),
        ),
    );
    let base = serve(f.clone()).await;
    let c = client(&base);
    let report = c
        .apply(
            &example_zone(),
            &[Change::Create(rec("A", "a.example.com", "192.0.2.1"))],
        )
        .await
        .expect("apply");
    assert_eq!(report.applied, 0);
    assert_eq!(
        report.failed,
        [(
            "create A a.example.com".to_string(),
            "Bad content (INVALID_INPUT)".to_string()
        )]
    );
    let err = c.list_records(&example_zone()).await.expect_err("records");
    assert_eq!(err.to_string(), "Porkbun (200): nope (X)");
}

#[tokio::test]
async fn editing_a_record_that_is_gone_is_a_failure_with_the_providers_code() {
    let f = fake(vec![], vec![]);
    let base = serve(f).await;
    let mut before = rec("A", "www.example.com", "192.0.2.1");
    before.id = "999".into();
    let after = Record {
        content: "192.0.2.2".into(),
        ..before.clone()
    };
    let report = client(&base)
        .apply(&example_zone(), &[Change::Update { before, after }])
        .await
        .expect("apply");
    assert_eq!(
        report.failed,
        [(
            "update A www.example.com".to_string(),
            "Invalid record id. (INVALID_RECORD_ID)".to_string()
        )]
    );
}

#[tokio::test]
async fn apply_without_changes_sends_nothing() {
    let f = fake(vec![], vec![]);
    let base = serve(f.clone()).await;
    let report = client(&base)
        .apply(&example_zone(), &[])
        .await
        .expect("apply");
    assert_eq!(report.applied, 0);
    assert!(report.ok());
    assert!(report.warnings.is_empty());
    assert!(seen(&f).is_empty());
}

#[tokio::test]
async fn an_invalid_value_or_id_stops_before_anything_is_sent() {
    let f = fake(vec![], vec![]);
    let base = serve(f.clone()).await;
    let c = client(&base);
    let good = Change::Create(rec("A", "www.example.com", "192.0.2.1"));

    let mut srv = rec(
        "SRV",
        "_sip._tcp.example.com",
        "5 not-a-port sip.example.com",
    );
    srv.priority = Some(10);
    let err = c
        .apply(&example_zone(), &[good.clone(), Change::Create(srv)])
        .await
        .expect_err("bad srv");
    assert!(err.to_string().starts_with("Porkbun: "), "{err}");
    assert!(err.to_string().contains("SRV"), "{err}");

    let no_id = rec("A", "old.example.com", "192.0.2.9");
    let err = c
        .apply(&example_zone(), &[good.clone(), Change::Delete(no_id)])
        .await
        .expect_err("no id");
    assert!(err.to_string().contains("no record id"), "{err}");

    let mut odd = rec("A", "old.example.com", "192.0.2.9");
    odd.id = "../1".into();
    let err = c
        .apply(&example_zone(), &[Change::Delete(odd)])
        .await
        .expect_err("odd id");
    assert!(err.to_string().contains("not valid"), "{err}");

    let outside = Zone {
        name: "../example.com".into(),
        ..Zone::default()
    };
    let err = c.apply(&outside, &[good]).await.expect_err("odd zone");
    assert!(err.to_string().contains("not valid"), "{err}");
    assert!(seen(&f).is_empty());
}
