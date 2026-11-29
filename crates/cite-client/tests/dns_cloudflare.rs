use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri, header};
use axum::response::Response;
use cite_client::dns::{Change, DnsClient, ProviderKind, Record, TTL_AUTO, Zone};
use serde_json::{Value, json};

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
    retry_after: Option<&'static str>,
}

impl Canned {
    fn new(status: u16, body: Value) -> Self {
        Self {
            status,
            body,
            retry_after: None,
        }
    }

    fn render(self) -> Response {
        let mut builder = Response::builder()
            .status(self.status)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(wait) = self.retry_after {
            builder = builder.header(header::RETRY_AFTER, wait);
        }
        builder
            .body(Body::from(self.body.to_string()))
            .expect("response")
    }
}

struct Fake {
    zones: Vec<Value>,
    records: Vec<Value>,
    page_size: usize,
    scripts: Mutex<HashMap<String, VecDeque<Canned>>>,
    seen: Mutex<Vec<Seen>>,
}

fn fake(zones: Vec<Value>, records: Vec<Value>, page_size: usize) -> Arc<Fake> {
    Arc::new(Fake {
        zones,
        records,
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

fn page_of(items: &[Value], query: &HashMap<String, String>, size: usize) -> Response {
    let page: usize = query
        .get("page")
        .and_then(|p| p.parse().ok())
        .unwrap_or(1)
        .max(1);
    let total_pages = items.len().div_ceil(size).max(1);
    let slice: Vec<Value> = items
        .iter()
        .skip((page - 1) * size)
        .take(size)
        .cloned()
        .collect();
    Canned::new(
        200,
        json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": slice,
            "result_info": {
                "page": page,
                "per_page": size,
                "count": slice.len(),
                "total_count": items.len(),
                "total_pages": total_pages,
            },
        }),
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
    fake.seen.lock().expect("lock").push(Seen {
        method: method.to_string(),
        path: path.clone(),
        query: query.clone(),
        auth: headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    });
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
        ("GET", ["zones"]) => page_of(&fake.zones, &query, fake.page_size),
        ("GET", ["zones", _, "dns_records"]) => page_of(&fake.records, &query, fake.page_size),
        ("POST", ["zones", _, "dns_records", "batch"]) => Canned::new(
            200,
            json!({ "success": true, "errors": [], "messages": [], "result": {} }),
        )
        .render(),
        _ => Canned::new(
            404,
            json!({ "success": false, "errors": [{ "code": 7003, "message": "No route" }] }),
        )
        .render(),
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
    DnsClient::with_base(ProviderKind::Cloudflare, TOKEN, base).expect("client")
}

fn zone_json(id: &str, name: &str, account: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "status": "active",
        "paused": false,
        "name_servers": ["a.ns.cloudflare.com", "b.ns.cloudflare.com"],
        "account": { "id": account, "name": "Acme" },
        "plan": { "name": "Free Website" },
    })
}

fn example_zone() -> Zone {
    Zone {
        id: "z1".into(),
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

fn token_ok(extra: Value) -> Canned {
    let mut result = json!({ "id": "tok", "status": "active" });
    result
        .as_object_mut()
        .expect("object")
        .extend(extra.as_object().expect("object").clone());
    Canned::new(
        200,
        json!({ "success": true, "errors": [], "messages": [], "result": result }),
    )
}

fn failure(status: u16, code: u32, message: &str) -> Canned {
    Canned::new(
        status,
        json!({ "success": false, "errors": [{ "code": code, "message": message }], "result": null }),
    )
}

const BATCH: &str = "/zones/z1/dns_records/batch";

#[tokio::test]
async fn verify_accepts_a_user_token_without_warnings() {
    let f = fake(
        vec![
            zone_json("z1", "example.com", "acc1"),
            zone_json("z2", "example.net", "acc1"),
        ],
        vec![],
        50,
    );
    script(
        &f,
        "GET /user/tokens/verify",
        token_ok(json!({ "expires_on": "2027-03-01T00:00:00Z" })),
    );
    let base = serve(f.clone()).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Token active until 2027-03-01, 2 zones");
    assert!(verified.warnings.is_empty(), "{:?}", verified.warnings);
    let paths: Vec<String> = seen(&f).into_iter().map(|r| r.path).collect();
    assert_eq!(paths, ["/user/tokens/verify", "/zones"]);
}

#[tokio::test]
async fn verify_falls_back_to_the_account_endpoint() {
    let f = fake(vec![zone_json("z1", "example.com", "acc1")], vec![], 50);
    script(
        &f,
        "GET /user/tokens/verify",
        failure(401, 1000, "Invalid API Token"),
    );
    script(&f, "GET /accounts/acc1/tokens/verify", token_ok(json!({})));
    let base = serve(f.clone()).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Token active, 1 zone");
    assert!(verified.warnings.is_empty());
    assert_eq!(seen_for(&f, "GET", "/accounts/acc1/tokens/verify").len(), 1);
}

#[tokio::test]
async fn verify_falls_back_when_the_user_endpoint_answers_without_success() {
    let f = fake(vec![zone_json("z1", "example.com", "acc1")], vec![], 50);
    script(
        &f,
        "GET /user/tokens/verify",
        Canned::new(
            200,
            json!({ "success": false, "errors": [{ "code": 1000, "message": "Invalid API Token" }] }),
        ),
    );
    script(&f, "GET /accounts/acc1/tokens/verify", token_ok(json!({})));
    let base = serve(f.clone()).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Token active, 1 zone");
}

#[tokio::test]
async fn verify_reports_the_first_error_when_both_endpoints_fail() {
    let f = fake(vec![zone_json("z1", "example.com", "acc1")], vec![], 50);
    script(
        &f,
        "GET /user/tokens/verify",
        failure(401, 1000, "Invalid API Token"),
    );
    let base = serve(f.clone()).await;
    let err = client(&base).verify().await.expect_err("rejected");
    assert_eq!(
        err.to_string(),
        "Cloudflare (401): Invalid API Token (1000)"
    );
}

#[tokio::test]
async fn verify_rejects_a_token_that_is_not_active() {
    let f = fake(vec![zone_json("z1", "example.com", "acc1")], vec![], 50);
    script(
        &f,
        "GET /user/tokens/verify",
        token_ok(json!({ "status": "disabled" })),
    );
    let base = serve(f).await;
    let err = client(&base).verify().await.expect_err("disabled");
    assert!(err.to_string().contains("disabled"), "{err}");
}

#[tokio::test]
async fn verify_warns_when_zones_cannot_be_listed() {
    let f = fake(vec![], vec![], 50);
    script(&f, "GET /user/tokens/verify", token_ok(json!({})));
    script(
        &f,
        "GET /zones",
        failure(403, 9109, "Unauthorized to access requested resource"),
    );
    let base = serve(f).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.summary, "Token active");
    assert_eq!(
        verified.warnings,
        ["This token cannot list zones. Add the permission Zone: Zone: Read."]
    );
}

#[tokio::test]
async fn verify_warns_when_the_token_sees_no_zones() {
    let f = fake(vec![], vec![], 50);
    script(&f, "GET /user/tokens/verify", token_ok(json!({})));
    let base = serve(f).await;
    let verified = client(&base).verify().await.expect("verify");
    assert_eq!(verified.warnings, ["This token sees no zones"]);
}

#[tokio::test]
async fn zones_are_listed_across_pages() {
    let f = fake(
        vec![
            zone_json("z3", "Gamma.example.org", "acc1"),
            zone_json("z1", "alpha.example.com", "acc1"),
            json!({
                "id": "z2",
                "name": "beta.example.net",
                "status": "pending",
                "paused": true,
                "name_servers": ["x.ns.cloudflare.com"],
                "account": { "id": "acc2", "name": "Other" },
                "plan": { "name": "Pro Website" },
                "owner": { "ignored": true },
            }),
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

    let alpha = &zones[0];
    assert_eq!(alpha.id, "z1");
    assert_eq!(alpha.status.as_deref(), Some("active"));
    assert_eq!(alpha.account.as_deref(), Some("Acme"));
    assert_eq!(alpha.plan.as_deref(), Some("Free Website"));
    assert_eq!(
        alpha.nameservers,
        ["a.ns.cloudflare.com", "b.ns.cloudflare.com"]
    );
    assert!(!alpha.paused);
    let beta = &zones[1];
    assert!(beta.paused);
    assert_eq!(beta.status.as_deref(), Some("pending"));
    assert_eq!(beta.plan.as_deref(), Some("Pro Website"));

    let requests = seen_for(&f, "GET", "/zones");
    let pages: Vec<&str> = requests.iter().map(|r| r.query["page"].as_str()).collect();
    assert_eq!(pages, ["1", "2"]);
    assert!(requests.iter().all(|r| r.query["per_page"] == "50"));
}

fn record_fixtures() -> Vec<Value> {
    vec![
        json!({
            "id": "mx1", "type": "MX", "name": "Example.com", "content": "mail.example.com",
            "priority": 10, "ttl": 3600, "proxied": false, "proxiable": false, "comment": null,
            "zone_id": "z1", "zone_name": "example.com", "locked": false, "meta": {},
        }),
        json!({
            "id": "srv1", "type": "SRV", "name": "_sip._tcp.example.com",
            "content": "5 5060 sip.example.com",
            "data": { "priority": 10, "weight": 5, "port": 5060, "target": "sip.example.com" },
            "ttl": 1, "proxied": false, "proxiable": false, "comment": null,
        }),
        json!({
            "id": "txt1", "type": "TXT", "name": "example.com", "content": "\"v=spf1 -all\"",
            "ttl": 1, "proxied": false, "proxiable": false, "comment": null,
        }),
        json!({
            "id": "txt2", "type": "TXT", "name": "multi.example.com", "content": "\"a\" \"b\"",
            "ttl": 120, "proxied": false, "proxiable": false, "comment": null,
        }),
        json!({
            "id": "caa1", "type": "CAA", "name": "example.com",
            "content": "0 issue \"letsencrypt.org\"",
            "data": { "flags": 0, "tag": "issue", "value": "letsencrypt.org" },
            "ttl": 1, "proxied": false, "proxiable": false, "comment": null,
        }),
        json!({
            "id": "a1", "type": "A", "name": "www.example.com", "content": "192.0.2.1",
            "ttl": 1, "proxied": true, "proxiable": true, "comment": "edge",
            "tags": ["env:prod", "team:web"],
        }),
        json!({
            "id": "a2", "type": "A", "name": "api.example.com", "content": "192.0.2.2",
            "ttl": 300, "proxiable": true, "comment": null,
        }),
        json!({
            "id": "https1", "type": "HTTPS", "name": "example.com", "content": "1 . alpn=h2",
            "ttl": 1, "proxied": false, "proxiable": false, "comment": null,
        }),
    ]
}

#[tokio::test]
async fn records_are_listed_across_pages_and_normalised() {
    let f = fake(vec![], record_fixtures(), 3);
    let base = serve(f.clone()).await;
    let records = client(&base)
        .list_records(&example_zone())
        .await
        .expect("records");
    assert_eq!(records.len(), 8);
    let by_id = |id: &str| records.iter().find(|r| r.id == id).expect(id);

    let mx = by_id("mx1");
    assert_eq!(mx.name, "example.com");
    assert_eq!(mx.rtype, "MX");
    assert_eq!(mx.content, "mail.example.com");
    assert_eq!(mx.priority, Some(10));
    assert_eq!(mx.ttl, 3600);
    assert_eq!(mx.comment, "");

    let srv = by_id("srv1");
    assert_eq!(srv.priority, Some(10));
    assert_eq!(srv.content, "5 5060 sip.example.com");
    assert_eq!(srv.ttl, TTL_AUTO);

    assert_eq!(by_id("txt1").content, "v=spf1 -all");
    assert_eq!(by_id("txt2").content, "\"a\" \"b\"");
    assert_eq!(by_id("caa1").content, "0 issue \"letsencrypt.org\"");

    let a1 = by_id("a1");
    assert!(a1.proxied && a1.proxiable);
    assert_eq!(a1.comment, "edge");
    assert_eq!(a1.tags, ["env:prod", "team:web"]);
    assert_eq!(a1.ttl, TTL_AUTO);

    let a2 = by_id("a2");
    assert!(!a2.proxied && a2.proxiable);
    assert_eq!(a2.comment, "");
    assert!(a2.tags.is_empty());
    assert_eq!(a2.ttl, 300);

    let https = by_id("https1");
    assert_eq!(https.rtype, "HTTPS");
    assert_eq!(https.content, "1 . alpn=h2");
    assert!(!https.editable());

    let requests = seen_for(&f, "GET", "/zones/z1/dns_records");
    let pages: Vec<&str> = requests.iter().map(|r| r.query["page"].as_str()).collect();
    assert_eq!(pages, ["1", "2", "3"]);
    assert!(requests.iter().all(|r| r.query["per_page"] == "1000"));
}

#[tokio::test]
async fn apply_sends_one_batch_with_deletes_puts_and_posts() {
    let f = fake(vec![], vec![], 50);
    let base = serve(f.clone()).await;

    let mut a = rec("A", "a.example.com", "192.0.2.2");
    a.ttl = 300;
    let mut cname = rec("CNAME", "c.example.com", "www.example.com");
    cname.proxied = true;
    cname.comment = "c".into();
    cname.tags = vec!["k:v".into()];
    let mut srv = rec("SRV", "_sip._tcp.example.com", "5 5060 sip.example.com");
    srv.priority = Some(10);
    srv.ttl = 3600;
    let caa = rec("CAA", "example.com", "0 issue \"letsencrypt.org\"");
    let mut mx = rec("MX", "example.com", "mail.example.com");
    mx.priority = Some(10);
    mx.ttl = 3600;
    let mut txt = rec("TXT", "example.com", "v=spf1 -all");
    txt.ttl = 600;
    let mut gone = rec("A", "old.example.com", "192.0.2.9");
    gone.id = "del1".into();
    let mut before = rec("A", "www.example.com", "192.0.2.1");
    before.id = "upd1".into();
    before.ttl = 300;
    let mut after = before.clone();
    after.proxied = true;
    after.proxiable = true;
    after.ttl = TTL_AUTO;
    after.comment = "edge".into();

    let changes = vec![
        Change::Create(a),
        Change::Create(cname),
        Change::Create(srv),
        Change::Create(caa),
        Change::Create(mx),
        Change::Create(txt),
        Change::Delete(gone),
        Change::Update { before, after },
    ];
    let report = client(&base)
        .apply(&example_zone(), &changes)
        .await
        .expect("apply");
    assert!(report.ok(), "{:?}", report.failed);
    assert_eq!(report.applied, 8);

    let batches = seen_for(&f, "POST", BATCH);
    assert_eq!(batches.len(), 1);
    let body = &batches[0].body;
    assert_eq!(body["deletes"], json!([{ "id": "del1" }]));
    assert_eq!(
        body["puts"],
        json!([{
            "id": "upd1", "type": "A", "name": "www.example.com", "content": "192.0.2.1",
            "ttl": 1, "proxied": true, "comment": "edge", "tags": [],
        }])
    );
    assert_eq!(
        body["posts"],
        json!([
            { "type": "A", "name": "a.example.com", "content": "192.0.2.2",
              "ttl": 300, "proxied": false, "comment": "" },
            { "type": "CNAME", "name": "c.example.com", "content": "www.example.com",
              "ttl": 1, "proxied": true, "comment": "c", "tags": ["k:v"] },
            { "type": "SRV", "name": "_sip._tcp.example.com",
              "data": { "priority": 10, "weight": 5, "port": 5060, "target": "sip.example.com" },
              "ttl": 3600, "comment": "" },
            { "type": "CAA", "name": "example.com",
              "data": { "flags": 0, "tag": "issue", "value": "letsencrypt.org" },
              "ttl": 1, "comment": "" },
            { "type": "MX", "name": "example.com", "content": "mail.example.com",
              "priority": 10, "ttl": 3600, "comment": "" },
            { "type": "TXT", "name": "example.com", "content": "v=spf1 -all",
              "ttl": 600, "comment": "" },
        ])
    );
}

#[tokio::test]
async fn apply_leaves_out_empty_lists() {
    let f = fake(vec![], vec![], 50);
    let base = serve(f.clone()).await;
    let mut gone = rec("A", "old.example.com", "192.0.2.9");
    gone.id = "del1".into();
    let report = client(&base)
        .apply(&example_zone(), &[Change::Delete(gone)])
        .await
        .expect("apply");
    assert_eq!(report.applied, 1);
    let batches = seen_for(&f, "POST", BATCH);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].body, json!({ "deletes": [{ "id": "del1" }] }));
}

fn creates(count: usize) -> Vec<Change> {
    (0..count)
        .map(|i| Change::Create(rec("A", &format!("h{i}.example.com"), "192.0.2.1")))
        .collect()
}

#[tokio::test]
async fn apply_splits_large_changes_into_chunks_of_200() {
    let f = fake(vec![], vec![], 50);
    let base = serve(f.clone()).await;
    let report = client(&base)
        .apply(&example_zone(), &creates(450))
        .await
        .expect("apply");
    assert!(report.ok());
    assert_eq!(report.applied, 450);

    let batches = seen_for(&f, "POST", BATCH);
    let sizes: Vec<usize> = batches
        .iter()
        .map(|r| r.body["posts"].as_array().expect("posts").len())
        .collect();
    assert_eq!(sizes, [200, 200, 50]);
    assert_eq!(batches[1].body["posts"][0]["name"], "h200.example.com");
    assert_eq!(batches[2].body["posts"][49]["name"], "h449.example.com");
    assert!(batches.iter().all(|r| r.body.get("deletes").is_none()));
}

#[tokio::test]
async fn a_failed_chunk_is_reported_and_the_next_chunk_still_applies() {
    let f = fake(vec![], vec![], 50);
    script(
        &f,
        &format!("POST {BATCH}"),
        failure(400, 1004, "DNS Validation Error"),
    );
    let base = serve(f.clone()).await;
    let report = client(&base)
        .apply(&example_zone(), &creates(250))
        .await
        .expect("apply");
    assert_eq!(report.applied, 50);
    assert_eq!(report.failed.len(), 200);
    assert_eq!(
        report.failed[0],
        (
            "create A h0.example.com".to_string(),
            "DNS Validation Error (1004)".to_string()
        )
    );
    assert_eq!(report.failed[199].0, "create A h199.example.com");
    assert!(
        report
            .failed
            .iter()
            .all(|(_, why)| why == "DNS Validation Error (1004)")
    );
    assert_eq!(seen_for(&f, "POST", BATCH).len(), 2);
}

#[tokio::test]
async fn a_200_reply_without_success_is_a_failure() {
    let f = fake(vec![], vec![], 50);
    script(
        &f,
        &format!("POST {BATCH}"),
        Canned::new(
            200,
            json!({ "success": false, "errors": [{ "code": 81058, "message": "Record already exists" }] }),
        ),
    );
    let base = serve(f).await;
    let report = client(&base)
        .apply(&example_zone(), &creates(1))
        .await
        .expect("apply");
    assert_eq!(report.applied, 0);
    assert_eq!(
        report.failed,
        [(
            "create A h0.example.com".to_string(),
            "Record already exists (81058)".to_string()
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
async fn an_invalid_srv_or_caa_value_stops_before_anything_is_sent() {
    let f = fake(vec![], vec![], 50);
    let base = serve(f.clone()).await;
    let mut srv = rec(
        "SRV",
        "_sip._tcp.example.com",
        "5 not-a-port sip.example.com",
    );
    srv.priority = Some(10);
    let err = client(&base)
        .apply(
            &example_zone(),
            &creates(1)
                .into_iter()
                .chain([Change::Create(srv)])
                .collect::<Vec<_>>(),
        )
        .await
        .expect_err("bad srv");
    assert!(err.to_string().starts_with("Cloudflare: "), "{err}");
    assert!(err.to_string().contains("SRV"), "{err}");

    let caa = rec("CAA", "example.com", "issue letsencrypt.org");
    let err = client(&base)
        .apply(&example_zone(), &[Change::Create(caa)])
        .await
        .expect_err("bad caa");
    assert!(err.to_string().contains("CAA"), "{err}");
    assert!(seen(&f).is_empty());
}

#[tokio::test]
async fn every_request_carries_the_bearer_token_and_no_error_shows_it() {
    let f = fake(
        vec![zone_json("z1", "example.com", "acc1")],
        record_fixtures(),
        50,
    );
    script(&f, "GET /user/tokens/verify", token_ok(json!({})));
    let base = serve(f.clone()).await;
    let c = client(&base);
    c.verify().await.expect("verify");
    c.list_zones().await.expect("zones");
    c.list_records(&example_zone()).await.expect("records");
    c.apply(&example_zone(), &creates(1)).await.expect("apply");
    let all = seen(&f);
    assert!(all.len() >= 4);
    let want = format!("Bearer {TOKEN}");
    assert!(all.iter().all(|r| r.auth.as_deref() == Some(want.as_str())));
    assert!(!format!("{c:?}").contains(TOKEN));

    let rejected = fake(vec![], vec![], 50);
    script(
        &rejected,
        "GET /zones",
        failure(403, 10000, "Authentication error"),
    );
    let rejected_base = serve(rejected).await;
    let err = client(&rejected_base)
        .list_zones()
        .await
        .expect_err("rejected");
    assert_eq!(
        err.to_string(),
        "Cloudflare (403): Authentication error (10000)"
    );
    assert!(!err.to_string().contains(TOKEN));

    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = closed.local_addr().expect("addr");
    drop(closed);
    let err = client(&format!("http://{addr}"))
        .list_zones()
        .await
        .expect_err("unreachable");
    assert!(err.to_string().starts_with("Cloudflare: "), "{err}");
    assert!(!err.to_string().contains(TOKEN));
}

#[tokio::test]
async fn a_rate_limited_request_is_retried_once() {
    let f = fake(vec![zone_json("z1", "example.com", "acc1")], vec![], 50);
    script(
        &f,
        "GET /zones",
        Canned {
            status: 429,
            body: json!({ "success": false, "errors": [{ "code": 971, "message": "Rate limited" }] }),
            retry_after: Some("0"),
        },
    );
    let base = serve(f.clone()).await;
    let zones = client(&base).list_zones().await.expect("zones");
    assert_eq!(zones.len(), 1);
    assert_eq!(seen_for(&f, "GET", "/zones").len(), 2);
}

#[tokio::test]
async fn a_second_rate_limit_is_reported() {
    let f = fake(vec![], vec![], 50);
    for _ in 0..2 {
        script(
            &f,
            "GET /zones",
            Canned {
                status: 429,
                body: json!({ "success": false, "errors": [{ "code": 971, "message": "Rate limited" }] }),
                retry_after: Some("0"),
            },
        );
    }
    let base = serve(f.clone()).await;
    let err = client(&base).list_zones().await.expect_err("limited");
    assert!(
        err.to_string()
            .starts_with("Cloudflare (429): Rate limited (971)"),
        "{err}"
    );
    assert_eq!(seen_for(&f, "GET", "/zones").len(), 2);
}
