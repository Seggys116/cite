use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri, header};
use axum::response::Response;
use cite_client::dns::{Change, DnsClient, ProviderKind, Record, TTL_AUTO, Zone};
use serde_json::{Map, Value, json};

const TOKEN: &str = "test-token";

#[derive(Clone)]
struct Seen {
    method: String,
    path: String,
    query: HashMap<String, String>,
    auth: Option<String>,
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
    page_size: usize,
    scripts: Mutex<HashMap<String, VecDeque<Canned>>>,
    seen: Mutex<Vec<Seen>>,
}

fn fake(domains: Vec<Value>, records: Vec<Value>, page_size: usize) -> Arc<Fake> {
    Arc::new(Fake {
        domains,
        records: Mutex::new(records),
        next_id: Mutex::new(5000),
        page_size,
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

fn seen_for(fake: &Fake, method: &str, path: &str) -> Vec<Seen> {
    seen(fake)
        .into_iter()
        .filter(|r| r.method == method && r.path == path)
        .collect()
}

fn page_of(items: &[Value], key: &str, query: &HashMap<String, String>, size: usize) -> Response {
    let page: usize = query
        .get("page")
        .and_then(|p| p.parse().ok())
        .unwrap_or(1)
        .max(1);
    let slice: Vec<Value> = items
        .iter()
        .skip((page - 1) * size)
        .take(size)
        .cloned()
        .collect();
    let links = if page * size < items.len() {
        json!({ "pages": {
            "last": format!("https://api.digitalocean.com/v2/x?page={}", items.len().div_ceil(size)),
            "next": format!("https://api.digitalocean.com/v2/x?page={}", page + 1),
        } })
    } else {
        json!({})
    };
    let mut body = Map::new();
    body.insert(key.to_string(), Value::Array(slice));
    body.insert("links".into(), links);
    body.insert("meta".into(), json!({ "total": items.len() }));
    Canned::new(200, Value::Object(body)).render()
}

fn id_is(record: &Value, id: &str) -> bool {
    record["id"].as_u64().map(|n| n.to_string()).as_deref() == Some(id)
}

fn not_found() -> Response {
    Canned::new(
        404,
        json!({ "id": "not_found", "message": "The resource you requested could not be found." }),
    )
    .render()
}

async fn handle(
    State(fake): State<Arc<Fake>>,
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
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    fake.seen.lock().expect("lock").push(Seen {
        method: method.to_string(),
        path: path.clone(),
        query: query.clone(),
        auth: auth.clone(),
        body: parsed.clone(),
    });
    if auth.as_deref() != Some(format!("Bearer {TOKEN}").as_str()) {
        return Canned::new(
            401,
            json!({ "id": "unauthorized", "message": "Unable to authenticate you." }),
        )
        .render();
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
        ("GET", ["domains"]) => page_of(&fake.domains, "domains", &query, fake.page_size),
        ("GET", ["domains", _, "records"]) => {
            let records = fake.records.lock().expect("lock").clone();
            page_of(&records, "domain_records", &query, fake.page_size)
        }
        ("POST", ["domains", _, "records"]) => {
            let mut id = fake.next_id.lock().expect("lock");
            *id += 1;
            let mut record = parsed;
            record["id"] = json!(*id);
            fake.records.lock().expect("lock").push(record.clone());
            Canned::new(201, json!({ "domain_record": record })).render()
        }
        ("PUT", ["domains", _, "records", id]) => {
            let mut records = fake.records.lock().expect("lock");
            let Some(slot) = records.iter_mut().find(|r| id_is(r, id)) else {
                return not_found();
            };
            let mut record = parsed;
            record["id"] = slot["id"].clone();
            *slot = record.clone();
            Canned::new(200, json!({ "domain_record": record })).render()
        }
        ("DELETE", ["domains", _, "records", id]) => {
            let mut records = fake.records.lock().expect("lock");
            let before = records.len();
            records.retain(|r| !id_is(r, id));
            if records.len() == before {
                return not_found();
            }
            Response::builder()
                .status(204)
                .body(Body::empty())
                .expect("response")
        }
        _ => not_found(),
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
    DnsClient::with_base(ProviderKind::DigitalOcean, TOKEN, base).expect("client")
}

fn domain_json(name: &str) -> Value {
    json!({ "name": name, "ttl": 1800, "zone_file": "$ORIGIN example.\n" })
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

// a record as DigitalOcean returns it: every key present, null where unused
fn stored(id: u64, rtype: &str, name: &str, data: &str, ttl: u64) -> Value {
    json!({
        "id": id, "type": rtype, "name": name, "data": data, "priority": null,
        "port": null, "ttl": ttl, "weight": null, "flags": null, "tag": null,
    })
}

const RECORDS: &str = "/domains/example.com/records";

#[tokio::test]
async fn verify_counts_the_domains_through_the_domain_list() {
    let f = fake(
        vec![domain_json("example.com"), domain_json("example.net")],
        vec![],
        20,
    );
    let base = serve(f.clone()).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Token works, 2 domains");
    assert!(verified.warnings.is_empty(), "{:?}", verified.warnings);
    let requests = seen(&f);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, "/domains");
    assert_eq!(requests[0].query["per_page"], "1");
}

#[tokio::test]
async fn verify_warns_when_the_token_sees_no_domains() {
    let f = fake(vec![], vec![], 20);
    let base = serve(f).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Token works, 0 domains");
    assert_eq!(verified.warnings, ["This token sees no domains"]);
}

#[tokio::test]
async fn a_wrong_token_is_reported_with_the_providers_message_and_never_echoed() {
    let f = fake(vec![domain_json("example.com")], vec![], 20);
    let base = serve(f.clone()).await;
    let wrong = "wrong-token-value";
    let c = DnsClient::with_base(ProviderKind::DigitalOcean, wrong, &base).expect("client");
    let want = "DigitalOcean (401): Unable to authenticate you. (unauthorized)";
    let err = c.verify().await.expect_err("verify");
    assert_eq!(err.to_string(), want);
    let err = c.list_zones().await.expect_err("zones");
    assert_eq!(err.to_string(), want);
    let err = c.list_records(&example_zone()).await.expect_err("records");
    assert_eq!(err.to_string(), want);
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
            "Unable to authenticate you. (unauthorized)".to_string()
        )]
    );
    assert!(!format!("{c:?}").contains(wrong));
    assert!(f.records.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn every_request_carries_the_bearer_token_and_no_error_shows_it() {
    let f = fake(
        vec![domain_json("example.com")],
        vec![stored(1, "A", "@", "192.0.2.1", 1800)],
        20,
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
    let want = format!("Bearer {TOKEN}");
    assert!(all.iter().all(|r| r.auth.as_deref() == Some(want.as_str())));
    assert!(!format!("{c:?}").contains(TOKEN));

    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = closed.local_addr().expect("addr");
    drop(closed);
    let err = client(&format!("http://{addr}"))
        .list_zones()
        .await
        .expect_err("unreachable");
    assert!(err.to_string().starts_with("DigitalOcean: "), "{err}");
    assert!(!err.to_string().contains(TOKEN));
}

#[tokio::test]
async fn domains_are_listed_across_pages() {
    let f = fake(
        vec![
            domain_json("Gamma.example.org"),
            domain_json("alpha.example.com"),
            domain_json("beta.example.net"),
        ],
        vec![],
        2,
    );
    let base = serve(f.clone()).await;
    let zones = client(&base).list_zones().await.expect("zones");
    let names: Vec<&str> = zones.iter().map(|z| z.name.as_str()).collect();
    assert_eq!(
        names,
        ["alpha.example.com", "beta.example.net", "gamma.example.org"]
    );
    let gamma = &zones[2];
    assert_eq!(gamma.id, "Gamma.example.org");
    assert_eq!(gamma.status, None);
    assert!(gamma.nameservers.is_empty());
    assert!(!gamma.paused);

    let requests = seen_for(&f, "GET", "/domains");
    let pages: Vec<&str> = requests.iter().map(|r| r.query["page"].as_str()).collect();
    assert_eq!(pages, ["1", "2"]);
    assert!(requests.iter().all(|r| r.query["per_page"] == "200"));
}

fn record_fixtures() -> Vec<Value> {
    let mut srv = stored(8, "SRV", "_sip._tcp", "sip.example.com.", 600);
    srv["priority"] = json!(10);
    srv["weight"] = json!(5);
    srv["port"] = json!(5060);
    let mut mx = stored(7, "MX", "@", "mail.example.com.", 3600);
    mx["priority"] = json!(10);
    let mut caa = stored(9, "CAA", "@", "letsencrypt.org", 1800);
    caa["flags"] = json!(0);
    caa["tag"] = json!("issue");
    let mut www = stored(0, "A", "www", "192.0.2.1", 0);
    www["id"] = json!("5");
    www["ttl"] = json!("300");
    vec![
        stored(1, "NS", "@", "ns1.digitalocean.com", 1800),
        stored(2, "NS", "@", "ns2.digitalocean.com", 1800),
        stored(3, "NS", "@", "ns3.digitalocean.com", 1800),
        stored(4, "NS", "@", "ns1.example.net", 1800),
        stored(99, "SOA", "@", "1800", 1800),
        stored(6, "A", "@", "192.0.2.10", 1800),
        www,
        stored(10, "CNAME", "app", "app.example.net.", 1800),
        stored(11, "CNAME", "alias", "@", 1800),
        mx,
        srv,
        caa,
        stored(12, "TXT", "@", "v=spf1 -all", 1800),
        stored(13, "NS", "sub", "ns1.digitalocean.com", 1800),
    ]
}

#[tokio::test]
async fn records_are_listed_across_pages_and_normalised() {
    let f = fake(vec![], record_fixtures(), 4);
    let base = serve(f.clone()).await;
    let records = client(&base)
        .list_records(&example_zone())
        .await
        .expect("records");
    // the three digitalocean apex NS records and the SOA are not shown
    assert_eq!(records.len(), 10);
    assert!(records.iter().all(|r| r.rtype != "SOA"));
    let by_id = |id: &str| records.iter().find(|r| r.id == id).expect(id);
    assert!(
        records
            .iter()
            .all(|r| !matches!(r.id.as_str(), "1" | "2" | "3" | "99"))
    );

    let custom_ns = by_id("4");
    assert_eq!(custom_ns.name, "example.com");
    assert_eq!(custom_ns.content, "ns1.example.net");
    assert_eq!(by_id("13").name, "sub.example.com");

    let apex = by_id("6");
    assert_eq!(apex.name, "example.com");
    assert_eq!(apex.ttl, 1800);
    assert_eq!(apex.priority, None);
    assert!(!apex.proxied && !apex.proxiable);
    assert_eq!(apex.comment, "");

    let www = by_id("5");
    assert_eq!(www.name, "www.example.com");
    assert_eq!(www.ttl, 300);

    assert_eq!(by_id("10").content, "app.example.net");
    assert_eq!(by_id("11").content, "example.com");

    let mx = by_id("7");
    assert_eq!(mx.content, "mail.example.com");
    assert_eq!(mx.priority, Some(10));
    assert_eq!(mx.ttl, 3600);

    let srv = by_id("8");
    assert_eq!(srv.name, "_sip._tcp.example.com");
    assert_eq!(srv.content, "5 5060 sip.example.com");
    assert_eq!(srv.priority, Some(10));

    let caa = by_id("9");
    assert_eq!(caa.content, "0 issue \"letsencrypt.org\"");
    assert_eq!(caa.priority, None);

    assert_eq!(by_id("12").content, "v=spf1 -all");

    let requests = seen_for(&f, "GET", RECORDS);
    let pages: Vec<&str> = requests.iter().map(|r| r.query["page"].as_str()).collect();
    assert_eq!(pages, ["1", "2", "3", "4"]);
    assert!(requests.iter().all(|r| r.query["per_page"] == "200"));
}

#[tokio::test]
async fn create_update_and_delete_send_the_full_key_set_with_nulls() {
    let f = fake(
        vec![],
        vec![
            stored(11, "A", "www", "192.0.2.1", 300),
            stored(12, "A", "old", "192.0.2.9", 1800),
        ],
        50,
    );
    let base = serve(f.clone()).await;

    let a = rec("A", "api.example.com", "192.0.2.2");
    let mut cname = rec("CNAME", "www2.example.com", "www.example.com");
    cname.ttl = 300;
    let mut mx = rec("MX", "example.com", "mail.example.com");
    mx.priority = Some(10);
    mx.ttl = 3600;
    let mut srv = rec("SRV", "_sip._tcp.example.com", "5 5060 sip.example.com");
    srv.priority = Some(10);
    srv.ttl = 600;
    let mut caa = rec("CAA", "example.com", "0 issue \"letsencrypt.org\"");
    caa.ttl = 300;
    let txt = rec("TXT", "example.com", "v=spf1 -all");
    let mut ns = rec("NS", "sub.example.com", "ns1.example.net");
    ns.ttl = 300;
    let mut before = rec("A", "www.example.com", "192.0.2.1");
    before.id = "11".into();
    before.ttl = 300;
    let mut after = before.clone();
    after.id = String::new();
    after.content = "192.0.2.5".into();
    after.ttl = 600;
    let mut gone = rec("A", "old.example.com", "192.0.2.9");
    gone.id = "12".into();

    let changes = vec![
        Change::Create(a),
        Change::Create(cname),
        Change::Create(mx),
        Change::Create(srv),
        Change::Create(caa),
        Change::Create(txt),
        Change::Create(ns),
        Change::Update { before, after },
        Change::Delete(gone),
    ];
    let c = client(&base);
    let report = c.apply(&example_zone(), &changes).await.expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(report.applied, 9);
    assert!(report.warnings.is_empty());

    let order: Vec<(String, String)> = seen(&f).into_iter().map(|r| (r.method, r.path)).collect();
    let mut want: Vec<(String, String)> = vec![("POST".to_string(), RECORDS.to_string()); 7];
    want.push(("PUT".into(), format!("{RECORDS}/11")));
    want.push(("DELETE".into(), format!("{RECORDS}/12")));
    assert_eq!(order, want);

    let posts = seen_for(&f, "POST", RECORDS);
    let bodies: Vec<&Value> = posts.iter().map(|r| &r.body).collect();
    assert_eq!(
        bodies[0],
        &json!({ "type": "A", "name": "api", "data": "192.0.2.2", "priority": null,
                 "port": null, "ttl": 1800, "weight": null, "flags": null, "tag": null })
    );
    assert_eq!(
        bodies[1],
        &json!({ "type": "CNAME", "name": "www2", "data": "www.example.com.", "priority": null,
                 "port": null, "ttl": 300, "weight": null, "flags": null, "tag": null })
    );
    assert_eq!(
        bodies[2],
        &json!({ "type": "MX", "name": "@", "data": "mail.example.com.", "priority": 10,
                 "port": null, "ttl": 3600, "weight": null, "flags": null, "tag": null })
    );
    assert_eq!(
        bodies[3],
        &json!({ "type": "SRV", "name": "_sip._tcp", "data": "sip.example.com.", "priority": 10,
                 "port": 5060, "ttl": 600, "weight": 5, "flags": null, "tag": null })
    );
    assert_eq!(
        bodies[4],
        &json!({ "type": "CAA", "name": "@", "data": "letsencrypt.org", "priority": null,
                 "port": null, "ttl": 300, "weight": null, "flags": 0, "tag": "issue" })
    );
    assert_eq!(
        bodies[5],
        &json!({ "type": "TXT", "name": "@", "data": "v=spf1 -all", "priority": null,
                 "port": null, "ttl": 1800, "weight": null, "flags": null, "tag": null })
    );
    assert_eq!(
        bodies[6],
        &json!({ "type": "NS", "name": "sub", "data": "ns1.example.net.", "priority": null,
                 "port": null, "ttl": 300, "weight": null, "flags": null, "tag": null })
    );

    let put = &seen_for(&f, "PUT", &format!("{RECORDS}/11"))[0];
    assert_eq!(
        put.body,
        json!({ "type": "A", "name": "www", "data": "192.0.2.5", "priority": null,
                "port": null, "ttl": 600, "weight": null, "flags": null, "tag": null })
    );
    assert_eq!(
        seen_for(&f, "DELETE", &format!("{RECORDS}/12"))[0].body,
        Value::Null
    );

    let records = c.list_records(&example_zone()).await.expect("records");
    assert_eq!(records.len(), 8);
    assert!(records.iter().all(|r| r.name != "old.example.com"));
    let www = records
        .iter()
        .find(|r| r.name == "www.example.com")
        .expect("www");
    assert_eq!(
        (www.id.as_str(), www.content.as_str(), www.ttl),
        ("11", "192.0.2.5", 600)
    );
    let find = |rtype: &str| records.iter().find(|r| r.rtype == rtype).expect(rtype);
    let mx = find("MX");
    assert_eq!(
        (mx.name.as_str(), mx.content.as_str(), mx.priority),
        ("example.com", "mail.example.com", Some(10))
    );
    let srv = find("SRV");
    assert_eq!(
        (srv.name.as_str(), srv.content.as_str(), srv.priority),
        ("_sip._tcp.example.com", "5 5060 sip.example.com", Some(10))
    );
    assert_eq!(find("CAA").content, "0 issue \"letsencrypt.org\"");
    assert_eq!(find("CNAME").content, "www.example.com");
    assert_eq!(find("NS").content, "ns1.example.net");
    assert_eq!(find("TXT").content, "v=spf1 -all");
    let api = records
        .iter()
        .find(|r| r.name == "api.example.com")
        .expect("api");
    assert_eq!(api.ttl, 1800);
    assert_ne!(api.ttl, TTL_AUTO);
}

#[tokio::test]
async fn a_rejected_change_is_reported_and_the_next_one_still_runs() {
    let f = fake(vec![], vec![], 50);
    script(
        &f,
        &format!("POST {RECORDS}"),
        Canned::new(
            422,
            json!({ "id": "unprocessable_entity", "message": "Data needs to end with a dot (.)" }),
        ),
    );
    let base = serve(f.clone()).await;
    let changes = [
        Change::Create(rec("CNAME", "bad.example.com", "www")),
        Change::Create(rec("A", "good.example.com", "192.0.2.1")),
    ];
    let report = client(&base)
        .apply(&example_zone(), &changes)
        .await
        .expect("apply");
    assert_eq!(report.applied, 1);
    assert_eq!(
        report.failed,
        [(
            "create CNAME bad.example.com".to_string(),
            "Data needs to end with a dot (.) (unprocessable_entity)".to_string()
        )]
    );
    assert!(!report.ok());
    assert_eq!(seen_for(&f, "POST", RECORDS).len(), 2);
    assert_eq!(f.records.lock().expect("lock").len(), 1);
}

#[tokio::test]
async fn deleting_a_record_that_is_gone_is_a_failure_not_an_error() {
    let f = fake(vec![], vec![], 50);
    let base = serve(f.clone()).await;
    let mut gone = rec("A", "old.example.com", "192.0.2.9");
    gone.id = "777".into();
    let report = client(&base)
        .apply(&example_zone(), &[Change::Delete(gone)])
        .await
        .expect("apply");
    assert_eq!(report.applied, 0);
    assert_eq!(
        report.failed,
        [(
            "delete A old.example.com".to_string(),
            "The resource you requested could not be found. (not_found)".to_string()
        )]
    );
}

#[tokio::test]
async fn apply_without_changes_sends_nothing() {
    let f = fake(vec![], vec![], 50);
    let base = serve(f.clone()).await;
    let report = client(&base)
        .apply(&example_zone(), &[])
        .await
        .expect("apply");
    assert_eq!(report.applied, 0);
    assert!(report.ok());
    assert!(seen(&f).is_empty());
}

#[tokio::test]
async fn an_invalid_value_or_missing_id_stops_before_anything_is_sent() {
    let f = fake(vec![], vec![], 50);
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
    assert!(err.to_string().starts_with("DigitalOcean: "), "{err}");
    assert!(err.to_string().contains("SRV"), "{err}");

    let caa = rec("CAA", "example.com", "issue letsencrypt.org");
    let err = c
        .apply(&example_zone(), &[Change::Create(caa)])
        .await
        .expect_err("bad caa");
    assert!(err.to_string().contains("CAA"), "{err}");

    let no_id = rec("A", "old.example.com", "192.0.2.9");
    let err = c
        .apply(&example_zone(), &[good, Change::Delete(no_id)])
        .await
        .expect_err("no id");
    assert!(err.to_string().contains("no record id"), "{err}");

    let mut odd = rec("A", "old.example.com", "192.0.2.9");
    odd.id = "../domains".into();
    let err = c
        .apply(&example_zone(), &[Change::Delete(odd)])
        .await
        .expect_err("odd id");
    assert!(err.to_string().contains("not valid"), "{err}");

    let outside = Zone {
        name: "../example.com".into(),
        ..Zone::default()
    };
    let err = c
        .apply(
            &outside,
            &[Change::Create(rec("A", "www.example.com", "192.0.2.1"))],
        )
        .await
        .expect_err("odd zone");
    assert!(err.to_string().contains("not valid"), "{err}");
    assert!(seen(&f).is_empty());
}
