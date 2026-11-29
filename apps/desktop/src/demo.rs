use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use cite_client::ClientError;
use cite_client::{
    AnalyticsStats, ArchiveEntry, ArchiveKind, ArchiveList, CreatedToken, CutReport, DeployRequest,
    NodeInfo, PresetInfo, RequestQuery, RestoreReport, SiteDetail, TokenMeta,
};
use cite_edge::analytics::{Point, SizeBucket, Summary, Timeseries, TopItem, window_from_str};
use cite_edge::bot::BotSummary;
use cite_edge::model::{
    BotPolicy, Cors, DeployAction, Deployment, EdgeSettings, FirewallAction, FirewallRule,
    HeaderMatch, HeaderOp, HeaderOpKind, HeaderTarget, HealthCheck, LogEvent, Maintenance,
    MaintenancePage, Matchers, Redirect, Site, SiteAccess, SiteKind, Slot, Source, Target, TlsMode,
    Upstream, Volume,
};
use cite_edge::presets::presets;
use serde_json::{Map, Value, json};

use crate::archive::{CutSpec, DAY_MS};
use crate::certs::{
    CertItem, CertListing, RangesListing, UploadOutcome, UploadRequest, check_certificate_pem,
    check_key_pem, covered_hosts, is_read_only, valid_cert_id, validate_cert_name,
};
use crate::config::{DesktopConfig, DesktopNode};
use crate::zone::{ZONE_HEADER, ZoneReveal, ZoneStatus};

type Res<T> = Result<T, ClientError>;

// The demo node's database, backup and link services live beside this file; they extend DemoNode.
#[path = "demo_data.rs"]
mod demo_data;

pub const HOUR_MS: i64 = 3_600_000;
const DEMO_ROWS: u64 = 1_284_906;
const DEMO_DB_BYTES: u64 = 436_207_616;
const DEMO_SPAN_DAYS: i64 = 29;

fn status_err(code: u16, message: impl Into<String>) -> ClientError {
    ClientError::Status {
        code,
        message: message.into(),
    }
}

// A blank secret matcher value on a saved rule means keep the stored one, as on the connector.
fn keep_stored_secrets(rule: &mut FirewallRule, old: Option<&FirewallRule>) {
    let Some(old) = old else { return };
    for h in rule
        .matchers
        .headers
        .iter_mut()
        .filter(|h| h.secret && h.equals.as_deref() == Some(""))
    {
        let same = |p: &&HeaderMatch| p.secret && p.name.eq_ignore_ascii_case(&h.name);
        if let Some(prev) = old.matchers.headers.iter().find(same) {
            h.equals = prev.equals.clone();
        }
    }
}

// Formats epoch milliseconds as RFC 3339 without a date crate.
pub fn iso(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// A tiny seeded generator keeps the demo traffic stable between runs.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next() * items.len() as f64) as usize % items.len()]
    }
}

const PATHS: [(&str, u64); 8] = [
    ("/", 30),
    ("/products", 22),
    ("/api/v1/orders", 18),
    ("/static/app.js", 12),
    ("/checkout", 8),
    ("/docs/getting-started", 6),
    ("/wp-login.php", 3),
    ("/.env", 1),
];
const IPS: [&str; 6] = [
    "198.51.100.23",
    "203.0.113.77",
    "192.0.2.14",
    "198.51.100.88",
    "192.0.2.201",
    "2001:db8::7a",
];
const AGENTS: [&str; 5] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "curl/8.4.0",
    "Googlebot/2.1 (+http://www.google.com/bot.html)",
];
const HOSTS: [(&str, &str); 3] = [
    ("shop.example.com", "shop"),
    ("api.example.com", "api"),
    ("docs.example.com", "docs"),
];

// Bucket widths match the connector's own resolution for each window.
fn step_for(window: &str) -> u64 {
    match window {
        "15m" | "1h" => 60,
        "24h" => 900,
        "7d" => 3600,
        _ => 21_600,
    }
}

// Request volume follows a daily curve with seeded noise so every window looks alive.
pub fn demo_series(seed: u64, scale: f64, window: &str, now: i64) -> Timeseries {
    let secs = window_from_str(window).unwrap_or(3600);
    let step = step_for(window);
    let count = (secs / step).max(2);
    let mut rng = Rng(seed ^ secs);
    let points = (0..count)
        .map(|i| {
            let ts = now / 1000 - ((count - 1 - i) * step) as i64;
            let hour = (ts % 86_400) as f64 / 3600.0;
            let curve = 0.55 + 0.45 * ((hour - 9.0) / 24.0 * std::f64::consts::TAU).sin();
            let per_min = 90.0 * scale * curve * (0.8 + 0.4 * rng.next());
            let requests = (per_min * step as f64 / 60.0) as u64;
            Point {
                ts,
                requests,
                bytes_out: requests * 18_000,
                errors: (requests as f64 * (0.02 + 0.03 * rng.next())) as u64,
                blocked: (requests as f64 * (0.01 + 0.03 * rng.next())).ceil() as u64,
                avg_ms: 30.0 + 40.0 * rng.next(),
            }
        })
        .collect();
    Timeseries {
        step_secs: step,
        points,
    }
}

fn top(items: &[(&str, u64)], total: u64, bytes_per: u64) -> Vec<TopItem> {
    let weight: u64 = items.iter().map(|i| i.1).sum();
    items
        .iter()
        .map(|(key, w)| {
            let count = total * w / weight.max(1);
            TopItem {
                key: (*key).to_string(),
                count,
                bytes: count * bytes_per,
            }
        })
        .collect()
}

// Like the API, each bucket counts every response up to its bound and the open-ended bucket holds the total.
pub fn cumulative_sizes(total: u64) -> Vec<SizeBucket> {
    let mut running = 0;
    [
        (Some(1024), 38),
        (Some(10_240), 41),
        (Some(102_400), 16),
        (None, 5),
    ]
    .into_iter()
    .map(|(le, share)| {
        running += total * share / 100;
        SizeBucket { le, count: running }
    })
    .collect()
}

// Totals derive from the series so the cards and the chart always agree.
pub fn demo_summary(seed: u64, scale: f64, window: &str, now: i64) -> Summary {
    let series = demo_series(seed, scale, window, now);
    let total: u64 = series.points.iter().map(|p| p.requests).sum();
    let blocked: u64 = series.points.iter().map(|p| p.blocked).sum();
    let e4 = total * 34 / 1000;
    let e5 = total * 6 / 1000;
    let ok = total.saturating_sub(e4 + e5);
    let ips: Vec<(&str, u64)> = IPS
        .iter()
        .zip([30, 24, 18, 12, 9, 7])
        .map(|(i, w)| (*i, w))
        .collect();
    let agents: Vec<(&str, u64)> = AGENTS
        .iter()
        .zip([40, 28, 18, 9, 5])
        .map(|(a, w)| (*a, w))
        .collect();
    let hosts: Vec<(&str, u64)> = HOSTS
        .iter()
        .zip([55, 35, 10])
        .map(|(h, w)| (h.0, w))
        .collect();
    let mut status = BTreeMap::new();
    status.insert("2xx".to_string(), ok * 94 / 100);
    status.insert("3xx".to_string(), ok - ok * 94 / 100);
    status.insert("4xx".to_string(), e4);
    status.insert("5xx".to_string(), e5);
    let mut methods = BTreeMap::new();
    methods.insert("GET".to_string(), total * 82 / 100);
    methods.insert("POST".to_string(), total * 15 / 100);
    methods.insert("HEAD".to_string(), total * 3 / 100);
    let mut content_types = BTreeMap::new();
    content_types.insert("text/html".to_string(), total * 45 / 100);
    content_types.insert("application/json".to_string(), total * 35 / 100);
    content_types.insert("application/javascript".to_string(), total * 12 / 100);
    content_types.insert("image/png".to_string(), total * 8 / 100);
    let sizes = cumulative_sizes(total);
    Summary {
        requests: total,
        bytes_in: total * 900,
        bytes_out: total * 18_000,
        blocked,
        errors_4xx: e4,
        errors_5xx: e5,
        avg_ms: 48.0,
        p50_ms: 31,
        p95_ms: 142,
        p99_ms: 380,
        status,
        methods,
        content_types,
        sizes,
        top_paths: top(&PATHS, total, 18_000),
        top_ips: top(&ips, total, 0),
        top_user_agents: top(&agents, total, 0),
        top_hosts: top(&hosts, total, 18_000),
        top_blocked: top(
            &[
                ("WordPress login probes", 14),
                ("Dotfile and VCS leaks", 11),
                ("phpMyAdmin scans", 7),
            ],
            blocked,
            0,
        ),
    }
}

// Events are seeded by the current three second slot so the recent list moves on refresh.
pub fn demo_events(seed: u64, now: i64, count: usize) -> Vec<LogEvent> {
    let mut rng = Rng(seed ^ (now / 3000) as u64);
    (0..count)
        .map(|i| {
            let (path, _) = PATHS[(rng.next() * 6.0) as usize];
            let risky = rng.next() < 0.08;
            let path = if risky {
                *rng.pick(&["/wp-login.php", "/.env", "/phpmyadmin"])
            } else {
                path
            };
            let roll = rng.next();
            let (host, site) = *rng.pick(&HOSTS);
            let status = match roll {
                _ if risky => 403,
                r if r < 0.86 => 200,
                r if r < 0.92 => 304,
                r if r < 0.97 => 404,
                _ => 502,
            };
            let ua = ((rng.next() * AGENTS.len() as f64) as usize) % AGENTS.len();
            let total_ms = 5 + (rng.next() * 140.0) as u32;
            let bot = bot_fields(ua, risky, rng.next());
            LogEvent {
                ts_ms: now - (i as i64) * 1700 - (rng.next() * 900.0) as i64,
                client_ip: (*rng.pick(&IPS)).to_string(),
                host: host.to_string(),
                method: (*rng.pick(&["GET", "GET", "GET", "POST"])).to_string(),
                path: path.to_string(),
                query_len: 0,
                status,
                bytes_in: 400,
                bytes_out: if status == 200 {
                    2_000 + (rng.next() * 40_000.0) as u64
                } else {
                    300
                },
                total_ms,
                user_agent: AGENTS[ua].to_string(),
                referer: String::new(),
                content_type: "text/html".into(),
                backend: format!("{site}_blue"),
                server: "s1".into(),
                site: site.to_string(),
                blocked: risky.then(|| "scanner".to_string()),
                http_version: (if bot.modern { "HTTP/2.0" } else { "HTTP/1.1" }).into(),
                accept: bot.accept.into(),
                accept_language: bot.lang.into(),
                accept_encoding: bot.encoding.into(),
                sec_fetch_site: bot.fetch[0].into(),
                sec_fetch_mode: bot.fetch[1].into(),
                sec_fetch_dest: bot.fetch[2].into(),
                sec_ch_ua: bot.ch_ua.into(),
                tls_version: (if risky { "TLSv1.2" } else { "TLSv1.3" }).into(),
                resp_ms: total_ms.saturating_sub(2),
                bot_score: bot.score,
                bot_class: bot.class.into(),
                bot_signals: bot.signals.into(),
            }
        })
        .collect()
}

const BROWSER_ACCEPT: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8";
const CHROME_HINT: &str =
    "\"Chromium\";v=\"130\", \"Google Chrome\";v=\"130\", \"Not?A_Brand\";v=\"99\"";

struct BotFields {
    modern: bool,
    accept: &'static str,
    lang: &'static str,
    encoding: &'static str,
    fetch: [&'static str; 3],
    ch_ua: &'static str,
    score: u8,
    class: &'static str,
    signals: &'static str,
}

// Header sets follow what each client really sends, so the detail view shows believable evidence.
fn bot_fields(ua: usize, risky: bool, shade: f64) -> BotFields {
    let bare = BotFields {
        modern: false,
        accept: "",
        lang: "",
        encoding: "",
        fetch: ["", "", ""],
        ch_ua: "",
        score: 0,
        class: "human",
        signals: "",
    };
    let browser = |ch_ua: &'static str| BotFields {
        modern: true,
        accept: BROWSER_ACCEPT,
        lang: "en-US,en;q=0.9",
        encoding: "gzip, deflate, br",
        fetch: ["same-origin", "navigate", "document"],
        ch_ua,
        score: 3,
        class: "human",
        signals: "",
    };
    if risky {
        return BotFields {
            score: 91,
            class: "bot",
            signals: "missing_accept,missing_accept_language,missing_accept_encoding,no_sec_fetch",
            ..bare
        };
    }
    match ua {
        0 if shade < 0.12 => BotFields {
            fetch: ["", "", ""],
            score: 45,
            class: "suspect",
            signals: "no_sec_fetch,no_sec_ch_ua",
            ..browser("")
        },
        0 => browser(CHROME_HINT),
        1 | 2 => BotFields {
            score: 5,
            ..browser("")
        },
        3 => BotFields {
            accept: "*/*",
            score: 62,
            class: "tool",
            signals: "missing_accept_language,accept_wildcard_only,missing_accept_encoding,ua_curl",
            ..bare
        },
        _ => BotFields {
            accept: "*/*",
            encoding: "gzip, deflate",
            score: 35,
            class: "crawler",
            signals: "missing_accept_language,ua_googlebot",
            ..bare
        },
    }
}

// Class, signal and agent mixes are fixed shares of the window total so they add up with the other cards.
pub fn demo_bot_summary(seed: u64, scale: f64, window: &str, now: i64) -> BotSummary {
    let total: u64 = demo_series(seed, scale, window, now)
        .points
        .iter()
        .map(|p| p.requests)
        .sum();
    let classes = top(
        &[
            ("human", 74),
            ("suspect", 8),
            ("crawler", 7),
            ("tool", 6),
            ("bot", 5),
        ],
        total,
        0,
    );
    let bot_requests: u64 = classes
        .iter()
        .filter(|c| c.key != "human")
        .map(|c| c.count)
        .sum();
    BotSummary {
        total_requests: total,
        bot_requests,
        bot_share_pct: if total == 0 {
            0.0
        } else {
            bot_requests as f64 * 100.0 / total as f64
        },
        classes,
        signals: top(
            &[
                ("missing_accept_language", 40),
                ("no_sec_fetch", 31),
                ("accept_wildcard_only", 24),
                ("ua_curl", 18),
                ("missing_accept_encoding", 15),
                ("ua_googlebot", 12),
                ("no_sec_ch_ua", 9),
                ("http1_modern_browser", 4),
            ],
            bot_requests,
            0,
        ),
        agents: top(
            &[
                ("curl/8.4.0", 30),
                ("Googlebot/2.1 (+http://www.google.com/bot.html)", 24),
                ("python-requests/2.31.0", 18),
                ("Mozilla/5.0 (compatible; bingbot/2.0)", 12),
                ("Go-http-client/2.0", 9),
                ("HeadlessChrome/130.0.0.0", 7),
            ],
            bot_requests,
            0,
        ),
        score_buckets: top(
            &[
                ("0-19", 72),
                ("20-39", 8),
                ("40-59", 8),
                ("60-79", 7),
                ("80-100", 5),
            ],
            total,
            0,
        ),
    }
}

// Each kind returns the same keys the node would, including the fixed lists the summary lacks.
pub fn demo_top(kind: &str, seed: u64, scale: f64, window: &str, now: i64) -> Vec<TopItem> {
    let summary = demo_summary(seed, scale, window, now);
    let from_map = |map: &BTreeMap<String, u64>| {
        let mut items: Vec<TopItem> = map
            .iter()
            .map(|(key, count)| TopItem {
                key: key.clone(),
                count: *count,
                bytes: 0,
            })
            .collect();
        items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
        items
    };
    match kind {
        "paths" => summary.top_paths,
        "hosts" => summary.top_hosts,
        "agents" => summary.top_user_agents,
        "ips" => summary.top_ips,
        "statuses" => from_map(&summary.status),
        "content_types" => from_map(&summary.content_types),
        "referers" => top(
            &[
                ("-", 52),
                ("https://www.google.com/", 21),
                ("https://news.example.org/", 9),
                ("https://shop.example.com/products", 8),
                ("https://duckduckgo.com/", 6),
            ],
            summary.requests,
            0,
        ),
        "languages" => top(
            &[
                ("en-US", 46),
                ("en-GB", 14),
                ("de-DE", 12),
                ("fr-FR", 8),
                ("es-ES", 5),
                ("-", 15),
            ],
            summary.requests,
            0,
        ),
        _ => Vec::new(),
    }
}

fn csv_cell(value: &Value) -> String {
    let text = match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    if text.contains([',', '"', '\n']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

fn render_rows(ndjson: bool, header: &[&str], rows: Vec<Vec<Value>>) -> String {
    let mut out = String::new();
    if !ndjson {
        out.push_str(&header.join(","));
        out.push('\n');
    }
    for row in rows {
        if ndjson {
            let obj: Map<String, Value> =
                header.iter().map(|h| (*h).to_string()).zip(row).collect();
            out.push_str(&Value::Object(obj).to_string());
        } else {
            let cells: Vec<String> = row.iter().map(csv_cell).collect();
            out.push_str(&cells.join(","));
        }
        out.push('\n');
    }
    out
}

// Builds a small file for the validated query pairs so the demo export flow ends in a real file.
pub fn demo_export_body(pairs: &[(&'static str, String)], seed: u64, scale: f64) -> String {
    let get = |name: &str| {
        pairs
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    };
    let ndjson = get("format") == Some("ndjson");
    let now = now_ms();
    match get("kind") {
        Some("hourly") => {
            let rows = demo_series(seed, scale, "7d", now)
                .points
                .iter()
                .map(|p| {
                    vec![
                        json!(p.ts),
                        json!(p.requests),
                        json!(p.bytes_out),
                        json!(p.errors),
                    ]
                })
                .collect();
            render_rows(
                ndjson,
                &["hour_ts", "requests", "bytes_out", "errors"],
                rows,
            )
        }
        Some("bots") => {
            let s = demo_bot_summary(seed, scale, "24h", now);
            let rows = s
                .classes
                .iter()
                .map(|c| vec![json!(c.key), json!(c.count)])
                .collect();
            render_rows(ndjson, &["class", "requests"], rows)
        }
        Some("top") => {
            let kind = get("top").unwrap_or("paths");
            let rows = demo_top(kind, seed, scale, "24h", now)
                .iter()
                .map(|t| vec![json!(t.key), json!(t.count), json!(t.bytes)])
                .collect();
            render_rows(ndjson, &["key", "requests", "bytes"], rows)
        }
        _ => {
            let limit = get("limit").and_then(|l| l.parse().ok()).unwrap_or(200);
            let rows = demo_events(seed, now, 200)
                .into_iter()
                .take(limit)
                .map(|e| {
                    vec![
                        json!(e.ts_ms),
                        json!(e.client_ip),
                        json!(e.host),
                        json!(e.method),
                        json!(e.path),
                        json!(e.status),
                        json!(e.total_ms),
                        json!(e.bot_class),
                        json!(e.bot_score),
                        json!(e.bot_signals),
                    ]
                })
                .collect();
            let header = [
                "ts_ms",
                "client_ip",
                "host",
                "method",
                "path",
                "status",
                "total_ms",
                "bot_class",
                "bot_score",
                "bot_signals",
            ];
            render_rows(ndjson, &header, rows)
        }
    }
}

// The name a node would suggest, so the demo exercises the rename step as well.
pub fn demo_export_name(pairs: &[(&'static str, String)]) -> String {
    let get = |name: &str| {
        pairs
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    };
    let what = match (get("kind"), get("top")) {
        (Some("top"), Some(top)) => format!("top-{top}"),
        (Some(kind), _) => kind.to_string(),
        _ => "requests".to_string(),
    };
    format!("cite-{what}.{}", get("format").unwrap_or("csv"))
}

fn page_html(title: &str, text: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>{title}</title></head>\n<body>\n  <main>\n    <h1>{title}</h1>\n    <p>{text}</p>\n  </main>\n</body>\n</html>\n"
    )
}

fn targets(group: i64, ports: u16, count: usize, base: i64) -> Vec<Target> {
    (0..count)
        .map(|i| Target {
            addr: format!("10.{group}.{}.{}:{ports}", base, 11 + i),
            weight: 100,
        })
        .collect()
}

fn hist(now: i64, rows: &[(i64, Slot, DeployAction, &str)]) -> Vec<Deployment> {
    rows.iter()
        .enumerate()
        .map(|(i, (hours, slot, action, note))| Deployment {
            id: format!("d-{i}-{hours}"),
            at: iso(now - hours * HOUR_MS),
            slot: *slot,
            action: *action,
            note: (*note).to_string(),
        })
        .collect()
}

// Two sites run on both slots; docs carries a repository source and a failed deploy, and the API is built from a Rust repository.
fn seed_sites(node: i64, now: i64) -> Vec<Site> {
    let health = HealthCheck {
        path: "/healthz".into(),
        ..HealthCheck::default()
    };
    let site =
        |id: &str, name: &str, hosts: &[&str], kind, ports, base: i64, active, history| Site {
            id: id.into(),
            name: name.into(),
            hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
            path_regexes: if id == "api" {
                vec!["^/v1/(quote|price)$".to_string()]
            } else {
                Vec::new()
            },
            path_prefixes: if id == "api" {
                vec!["/v2/".to_string()]
            } else {
                Vec::new()
            },
            kind,
            blue: Upstream {
                targets: targets(node, ports, if id == "shop" { 2 } else { 1 }, base * 10 + 1),
                label: (id == "shop").then(|| "v2.14.0".to_string()),
            },
            green: Upstream {
                targets: targets(node, ports, if id == "shop" { 2 } else { 1 }, base * 10 + 2),
                label: (id == "shop").then(|| "v2.13.4".to_string()),
            },
            active,
            maintenance: Maintenance {
                enabled: id == "docs" && node == 1,
                page_id: (id == "docs").then(|| "scheduled".to_string()),
            },
            health: health.clone(),
            source: match id {
                "docs" => Some(Source {
                    repo: "acme/docs".into(),
                    branch: Some("main".into()),
                    runtime: Some("node".into()),
                    node_major: Some(22),
                    poll_interval: Some("5m".into()),
                    ..Default::default()
                }),
                // A single Rust endpoint, so the topology shows an API with its runtime.
                "api" => Some(Source {
                    repo: "acme/api".into(),
                    branch: Some("main".into()),
                    runtime: Some("rust".into()),
                    poll_interval: Some("5m".into()),
                    ..Default::default()
                }),
                _ => None,
            },
            history,
            access: SiteAccess {
                cloudflare_only: id == "api",
                tls: TlsMode::Full,
                bots: if id == "shop" {
                    BotPolicy::BlockBad
                } else {
                    BotPolicy::Allow
                },
                zone_lock: id == "api",
            },
            volumes: if id == "docs" {
                vec![Volume {
                    name: "data".into(),
                    mount_path: "/data".into(),
                }]
            } else {
                Vec::new()
            },
            outbound: true,
            outbound_rules: Default::default(),
            data: Default::default(),
        };
    use DeployAction::{Failed, Promote, Rollback, Switch};
    vec![
        site(
            "shop",
            "Storefront",
            &["shop.example.com", "www.example.com"],
            SiteKind::Site,
            8080,
            1,
            Slot::Blue,
            hist(
                now,
                &[
                    (170, Slot::Green, Promote, "Release 2.13.4"),
                    (52, Slot::Blue, Promote, "Release 2.14.0-rc1"),
                    (51, Slot::Green, Rollback, "Checkout regression"),
                    (6, Slot::Blue, Promote, "Release 2.14.0"),
                ],
            ),
        ),
        site(
            "api",
            "Public API",
            &["api.example.com"],
            SiteKind::Api,
            9000,
            2,
            Slot::Green,
            hist(
                now,
                &[
                    (300, Slot::Blue, Promote, "Initial deploy"),
                    (28, Slot::Green, Promote, "Add pagination to orders"),
                    (27, Slot::Blue, Switch, "Manual flip while testing"),
                    (26, Slot::Green, Switch, "Back to green"),
                ],
            ),
        ),
        site(
            "docs",
            "Documentation",
            &["docs.example.com"],
            SiteKind::Site,
            3000,
            3,
            Slot::Blue,
            hist(
                now,
                &[
                    (400, Slot::Blue, Promote, "Initial deploy"),
                    (
                        120,
                        Slot::Green,
                        Failed,
                        "stack could not be started: image cite-manager:0.3.1-node22 could not be pulled",
                    ),
                    (
                        90,
                        Slot::Green,
                        Failed,
                        "green slot did not pass health checks within 120s (Release 4.2.0)",
                    ),
                ],
            ),
        ),
    ]
}

// Built from parts so the demo data holds no literal that looks like a credential.
fn demo_beta_key() -> String {
    ["beta", "-preview-", "2026"].concat()
}

fn seed_rules() -> Vec<FirewallRule> {
    let rule = |id: &str, name: &str, enabled, action, matchers: Matchers, site: Option<&str>| {
        FirewallRule {
            id: id.into(),
            name: name.into(),
            enabled,
            action: Some(action),
            matchers,
            site: site.map(str::to_string),
            ..FirewallRule::default()
        }
    };
    let effect = |id: &str, name: &str, site: &str, matchers: Matchers| FirewallRule {
        id: id.into(),
        name: name.into(),
        enabled: true,
        matchers,
        site: (!site.is_empty()).then(|| site.to_string()),
        ..FirewallRule::default()
    };
    let m = Matchers::default;
    vec![
        rule(
            "r-wp-login",
            "WordPress login probes",
            true,
            FirewallAction::Deny,
            Matchers {
                path_regexes: vec!["^/wp-(login|admin)".into(), "^/xmlrpc\\.php$".into()],
                ..m()
            },
            None,
        ),
        rule(
            "r-env",
            "Dotfile and VCS leaks",
            true,
            FirewallAction::Deny,
            Matchers {
                path_regexes: vec!["/\\.(env|git)(/|$)".into()],
                ..m()
            },
            None,
        ),
        rule(
            "r-phpmyadmin",
            "phpMyAdmin scans",
            true,
            FirewallAction::Drop,
            Matchers {
                path_prefixes: vec!["/phpmyadmin".into(), "/pma".into()],
                ..m()
            },
            None,
        ),
        rule(
            "r-scanner-ua",
            "Known scanner agents",
            true,
            FirewallAction::Tarpit,
            Matchers {
                user_agent_regexes: vec!["(sqlmap|nikto|masscan)".into(), "(?i)zgrab".into()],
                ..m()
            },
            None,
        ),
        rule(
            "r-trace",
            "Odd HTTP methods",
            true,
            FirewallAction::Deny,
            Matchers {
                methods: vec!["TRACE".into(), "CONNECT".into()],
                ..m()
            },
            None,
        ),
        rule(
            "r-badnet",
            "Abusive network",
            false,
            FirewallAction::Deny,
            Matchers {
                cidrs: vec!["203.0.113.0/24".into()],
                ..m()
            },
            Some("shop"),
        ),
        rule(
            "r-beta-gate",
            "Beta preview gate",
            true,
            FirewallAction::Deny,
            Matchers {
                headers: vec![HeaderMatch {
                    name: "X-Beta-Key".into(),
                    equals: Some(demo_beta_key()),
                    negate: true,
                    secret: true,
                    ..HeaderMatch::default()
                }],
                path_prefixes: vec!["/beta".into()],
                ..m()
            },
            Some("docs"),
        ),
        FirewallRule {
            redirect: Some(Redirect {
                to: "{scheme}://{www_host}{path}{query}".into(),
                status: 301,
            }),
            label: Some("add-www".into()),
            ..effect("r-add-www", "Add www", "shop", m())
        },
        FirewallRule {
            redirect: Some(Redirect {
                to: "/blog".into(),
                status: 301,
            }),
            label: Some("redirect-1".into()),
            ..effect(
                "redirect-1",
                "Redirect /journal",
                "",
                Matchers {
                    path_prefixes: vec!["/journal".into()],
                    ..m()
                },
            )
        },
        FirewallRule {
            redirect: Some(Redirect {
                to: "/blog{path}{query}".into(),
                status: 302,
            }),
            label: Some("redirect-2".into()),
            ..effect(
                "redirect-2",
                "Redirect ^/posts/[0-9]+$",
                "",
                Matchers {
                    path_regexes: vec!["^/posts/[0-9]+$".into()],
                    ..m()
                },
            )
        },
        FirewallRule {
            cors: Some(Cors {
                origins: vec!["https://app.example.com".into()],
                methods: vec!["GET".into(), "POST".into()],
                allow_headers: vec!["Authorization".into(), "Content-Type".into()],
                expose_headers: Vec::new(),
                credentials: true,
                max_age_secs: 600,
            }),
            headers: vec![HeaderOp {
                target: HeaderTarget::Response,
                op: HeaderOpKind::Set,
                name: "X-Content-Type-Options".into(),
                value: Some("nosniff".into()),
            }],
            ..effect("r-api-cors", "API CORS and headers", "api", m())
        },
    ]
}

struct DemoZone {
    secret: String,
    created_at: String,
}

struct DemoState {
    zones: BTreeMap<String, DemoZone>,
    sites: Vec<Site>,
    rules: Vec<FirewallRule>,
    pages: Vec<MaintenancePage>,
    settings: EdgeSettings,
    tokens: Vec<TokenMeta>,
    counter: u64,
    rows: u64,
    oldest_ms: i64,
    archives: Vec<ArchiveEntry>,
    certs: Vec<CertItem>,
    builtin_stamp: String,
    ranges_stamp: String,
    ops: crate::demo_ops::DemoOps,
}

const DEMO_CERT_DAYS: i64 = 90;
const DEMO_SHOP_CERT: &str = "01JC9ZQ7M3X8V4N2B6T5R0WHYA";
const DEMO_API_CERT: &str = "01JC9ZQ7M3X8V4N2B6T5R0WHYB";
const DEMO_MANUAL_CERT: &str = "file:legacy-wildcard.pem";

// Cloudflare's published ranges, so the built-in list looks like the real one.
const DEMO_BUILTIN_RANGES: [&str; 22] = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

// One certificate is close to expiry and docs.example.com has none, so both notes show.
fn seed_certs(now: i64) -> Vec<CertItem> {
    let cert =
        |id: &str, name: &str, host: &str, sans: &[&str], issued: i64, days_left: i64| CertItem {
            id: id.into(),
            name: name.into(),
            subject: format!("CN={host}"),
            sans: sans.iter().map(|s| (*s).to_string()).collect(),
            issuer: "Example Trust CA R3".into(),
            not_before: iso(now - issued * DAY_MS),
            not_after: iso(now + days_left * DAY_MS),
            days_left,
            fingerprint: demo_sha(issued as u64 + 11),
            key_type: "ECDSA P-256".into(),
            created_at: iso(now - issued * DAY_MS),
            covers: Vec::new(),
            source: "api".into(),
            warning: None,
        };
    vec![
        CertItem {
            id: DEMO_MANUAL_CERT.into(),
            source: "manual".into(),
            warning: Some("No private key file sits next to this certificate.".into()),
            ..cert(
                DEMO_MANUAL_CERT,
                "legacy-wildcard",
                "legacy.example.net",
                &["legacy.example.net", "*.legacy.example.net"],
                200,
                40,
            )
        },
        cert(
            DEMO_SHOP_CERT,
            "storefront",
            "shop.example.com",
            &["shop.example.com", "www.example.com"],
            24,
            DEMO_CERT_DAYS - 24,
        ),
        cert(
            DEMO_API_CERT,
            "public-api",
            "api.example.com",
            &["api.example.com"],
            85,
            5,
        ),
    ]
}

// Short stable hex digest stand-in so demo archives show a plausible checksum column.
fn demo_sha(seed: u64) -> String {
    let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = String::with_capacity(64);
    for _ in 0..4 {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        out.push_str(&format!("{:016x}", z ^ (z >> 31)));
    }
    out
}

fn file_stamp(ms: i64) -> String {
    iso(ms)[..16].replace(['-', ':'], "").replace('T', "-")
}

// Rows are spread evenly over the stored span, which is enough for a believable preview.
pub fn demo_rows_before(total: u64, oldest_ms: i64, now: i64, cutoff_ms: i64) -> u64 {
    if cutoff_ms <= oldest_ms || now <= oldest_ms {
        return 0;
    }
    let share = (cutoff_ms - oldest_ms) as f64 / (now - oldest_ms) as f64;
    ((total as f64 * share.min(1.0)) as u64).min(total)
}

fn seed_archives(now: i64) -> Vec<ArchiveEntry> {
    let from = now - 90 * DAY_MS;
    let to = now - 60 * DAY_MS;
    let (a, b) = (file_stamp(from), file_stamp(to));
    vec![
        ArchiveEntry {
            name: format!("cite-archive-{}-{}.ndjson.gz", &a[..8], &b[..8]),
            kind: ArchiveKind::Archive,
            bytes: 38_421_907,
            created_ms: now - 35 * DAY_MS,
            sha256: demo_sha(1),
            rows: Some(412_330),
            from_ms: Some(from),
            to_ms: Some(to),
        },
        ArchiveEntry {
            name: format!("cite-backup-{}.db", file_stamp(now - 3 * DAY_MS)),
            kind: ArchiveKind::Backup,
            bytes: DEMO_DB_BYTES,
            created_ms: now - 3 * DAY_MS,
            sha256: demo_sha(2),
            rows: None,
            from_ms: None,
            to_ms: None,
        },
    ]
}

pub struct DemoNode {
    name: String,
    index: i64,
    started: Instant,
    state: Mutex<DemoState>,
    // Locked after `state` is released, never while it is held.
    data: Mutex<demo_data::DemoData>,
}

impl DemoNode {
    fn new(name: &str, index: i64) -> Self {
        let now = now_ms();
        let page = |id: &str, name: &str, title: &str, text: &str| MaintenancePage {
            id: id.into(),
            name: name.into(),
            html: page_html(title, text),
            status: 503,
        };
        let settings = EdgeSettings {
            https_port: Some(443),
            ..EdgeSettings::default()
        };
        let token = |id: &str, name: &str, days: i64, used: Option<i64>| TokenMeta {
            id: id.into(),
            name: name.into(),
            created_at: iso(now - days * 24 * HOUR_MS),
            last_used_at: used.map(|h| iso(now - h * HOUR_MS)),
        };
        Self {
            name: name.into(),
            index,
            started: Instant::now(),
            state: Mutex::new(DemoState {
                zones: BTreeMap::from([(
                    "api".to_string(),
                    DemoZone {
                        secret: demo_zone_secret(0, "api"),
                        created_at: iso(now - 9 * DAY_MS),
                    },
                )]),
                sites: seed_sites(index, now),
                rules: seed_rules(),
                pages: vec![
                    page(
                        "scheduled",
                        "Scheduled maintenance",
                        "Back soon",
                        "We are upgrading our systems and will be back in a few minutes.",
                    ),
                    page(
                        "incident",
                        "Incident notice",
                        "We are on it",
                        "Something went wrong on our side. Engineers are already working on a fix.",
                    ),
                ],
                settings,
                tokens: vec![
                    token("t-1", "ci-deploy", 40, Some(3)),
                    token("t-2", "grafana-readonly", 12, None),
                ],
                counter: 0,
                rows: DEMO_ROWS,
                oldest_ms: now - DEMO_SPAN_DAYS * DAY_MS,
                archives: seed_archives(now),
                certs: seed_certs(now),
                builtin_stamp: iso(now - 12 * DAY_MS),
                ranges_stamp: iso(now - 12 * DAY_MS),
                ops: crate::demo_ops::DemoOps::seeded(),
            }),
            data: Mutex::new(demo_data::DemoData::seeded(now)),
        }
    }

    fn st(&self) -> MutexGuard<'_, DemoState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn seed(&self) -> u64 {
        0xC17E ^ ((self.index as u64 + 1) * 7919)
    }

    fn scale(&self) -> f64 {
        if self.index == 0 { 1.0 } else { 0.55 }
    }

    pub fn info(&self) -> Res<NodeInfo> {
        let st = self.st();
        let mut extra = Map::new();
        let uptime =
            (if self.index == 0 { 26 } else { 9 }) * 86_400 + self.started.elapsed().as_secs();
        extra.insert("uptime_secs".into(), json!(uptime));
        extra.insert("sites".into(), json!(st.sites.len()));
        extra.insert("firewall_rules".into(), json!(st.rules.len()));
        extra.insert(
            "haproxy".into(),
            json!({"running": true, "last_reload_ok": true}),
        );
        Ok(NodeInfo {
            name: self.name.clone(),
            version: if self.index == 0 { "0.5.0" } else { "0.3.1" }.into(),
            // The second node plays a release from before the capability list, so the new cards stay hidden there.
            capabilities: if self.index == 0 {
                let mut caps: Vec<String> = cite_edge::status::CAPABILITIES
                    .iter()
                    .map(|c| c.to_string())
                    .collect();
                for extra_cap in [crate::siteops::CAP_VOLUMES, crate::siteops::CAP_OUTBOUND] {
                    if !caps.iter().any(|c| c == extra_cap) {
                        caps.push(extra_cap.to_string());
                    }
                }
                caps
            } else {
                Vec::new()
            },
            // Node 0 has CITE_GITHUB_TOKEN set and node 1 does not, so both token flows can be tried.
            github: Some(cite_client::GithubInfo {
                token_configured: self.index == 0,
                source: if self.index == 0 { "env" } else { "none" }.into(),
                api_host: (self.index == 0).then(|| "api.github.com".to_string()),
            }),
            doppler: (self.index == 0).then(|| cite_client::DopplerInfo {
                configured: true,
                source: "env".into(),
            }),
            executor_egress: (self.index == 0).then_some(true),
            egress_mode: (self.index == 0).then(|| "filtered".to_string()),
            extra,
        })
    }

    // The window the generators know, how much of the traffic the filter keeps, and the clock used for the whole call.
    fn an_parts(&self, q: &cite_client::AnalyticsQuery) -> (&'static str, f64, i64) {
        let now = now_ms();
        let (from, to) = crate::analyticsq::export_range(q, now);
        let window = crate::demo_analytics::preset_for(((to - from) / 1000).max(1) as u64);
        let sites = self.st().sites.len();
        (window, crate::demo_analytics::selectivity(q, sites), now)
    }

    // The second node plays a release from before filtering and reports nothing beyond the numbers.
    fn an_meta(&self, q: &cite_client::AnalyticsQuery, now: i64) -> cite_client::AnalyticsMeta {
        if self.index != 0 {
            return cite_client::AnalyticsMeta::default();
        }
        let (from, to) = crate::analyticsq::export_range(q, now);
        cite_client::AnalyticsMeta {
            filters: None,
            partial: to - from > 14 * DAY_MS,
            scanned: Some(DEMO_ROWS),
            from_ms: Some(from),
            to_ms: Some(to),
            source: Some("demo".into()),
        }
    }

    pub fn an_summary(&self, q: &cite_client::AnalyticsQuery) -> Res<cite_client::SummaryReport> {
        let (window, f, now) = self.an_parts(q);
        let base = demo_summary(self.seed(), self.scale(), window, now);
        Ok(cite_client::SummaryReport {
            summary: crate::demo_analytics::narrow_summary(&base, q, f),
            meta: self.an_meta(q, now),
        })
    }

    pub fn an_series(&self, q: &cite_client::AnalyticsQuery) -> Res<cite_client::TimeseriesReport> {
        let (window, f, now) = self.an_parts(q);
        let base = demo_series(self.seed(), self.scale(), window, now);
        Ok(cite_client::TimeseriesReport {
            series: crate::demo_analytics::narrow_series(&base, q, f),
            meta: self.an_meta(q, now),
        })
    }

    pub fn an_bots(&self, q: &cite_client::AnalyticsQuery) -> Res<cite_client::BotReport> {
        let (window, f, now) = self.an_parts(q);
        let base = demo_bot_summary(self.seed(), self.scale(), window, now);
        Ok(cite_client::BotReport {
            bots: crate::demo_analytics::narrow_bots(&base, q, f),
            meta: self.an_meta(q, now),
        })
    }

    pub fn an_top(
        &self,
        kind: &str,
        q: &cite_client::AnalyticsQuery,
        limit: Option<usize>,
        sort: cite_client::TopSort,
    ) -> Res<cite_client::TopReport> {
        let (window, f, now) = self.an_parts(q);
        let base = demo_top(kind, self.seed(), self.scale(), window, now);
        let mut items = crate::demo_analytics::scale_top(&base, f);
        if sort == cite_client::TopSort::Bytes {
            items.sort_by_key(|t| std::cmp::Reverse(t.bytes));
        }
        items.truncate(limit.unwrap_or(10));
        Ok(cite_client::TopReport {
            items,
            meta: self.an_meta(q, now),
        })
    }

    // Paging is by offset into a list that is stable for a minute, which is all a demo needs.
    pub fn an_requests(
        &self,
        q: &cite_client::AnalyticsQuery,
        limit: Option<usize>,
        cursor: Option<&cite_client::RequestCursor>,
    ) -> Res<cite_client::RequestsPage> {
        let now = now_ms();
        let (from, to) = crate::analyticsq::export_range(q, now);
        let events = demo_events(self.seed(), now / 60_000 * 60_000, 900);
        let matched: Vec<LogEvent> = crate::demo_analytics::spread_events(events, from, to)
            .into_iter()
            .filter(|e| crate::analyticsq::event_matches(q, e, now))
            .collect();
        let start = cursor.map_or(0, |c| usize::try_from(c.before_id).unwrap_or(0));
        let items: Vec<LogEvent> = matched
            .iter()
            .skip(start)
            .take(limit.unwrap_or(50).min(1000))
            .cloned()
            .collect();
        let end = start + items.len();
        let next_cursor = (end < matched.len()).then(|| cite_client::RequestCursor {
            before_ts: items.last().map_or(0, |e| e.ts_ms),
            before_id: end as i64,
        });
        Ok(cite_client::RequestsPage {
            items,
            next_cursor,
            meta: self.an_meta(q, now),
        })
    }

    pub fn an_facets(&self, q: &cite_client::AnalyticsQuery) -> Res<cite_client::Facets> {
        let (window, f, now) = self.an_parts(q);
        let total = demo_summary(self.seed(), self.scale(), window, now).requests;
        // Each node carries its own mix of sites, and a site in maintenance takes no traffic.
        let (sites, shares): (Vec<(String, Vec<String>)>, Vec<f64>) = self
            .st()
            .sites
            .iter()
            .map(|s| {
                (
                    (s.id.clone(), s.hosts.clone()),
                    crate::demo_analytics::site_share(self.index, &s.id, s.maintenance.enabled),
                )
            })
            .unzip();
        let mut facets =
            crate::demo_analytics::facets_with((total as f64 * f) as u64, &sites, &shares);
        facets.meta = self.an_meta(q, now);
        Ok(facets)
    }

    pub fn an_compare(&self, q: &cite_client::AnalyticsQuery) -> Res<cite_client::Compare> {
        let current = self.an_summary(q)?;
        let previous = cite_client::SummaryReport {
            summary: crate::demo_analytics::previous_of(&current.summary),
            meta: current.meta.clone(),
        };
        Ok(cite_client::Compare {
            against: "previous".into(),
            delta: crate::demo_analytics::compare_delta(&current.summary, &previous.summary),
            current,
            previous,
        })
    }

    fn require_ops(&self) -> Res<()> {
        if self.index == 0 {
            Ok(())
        } else {
            Err(status_err(404, "not found"))
        }
    }

    pub fn site_status(&self, id: &str) -> Res<cite_edge::status::SiteStatus> {
        self.require_ops()?;
        let st = self.st();
        Ok(crate::demo_ops::status_for(find(&st.sites, id)?, now_ms()))
    }

    pub fn site_logs(
        &self,
        id: &str,
        query: &cite_client::LogsQuery,
    ) -> Res<cite_edge::status::LogsResponse> {
        self.require_ops()?;
        let st = self.st();
        let site = find(&st.sites, id)?;
        let total = crate::demo_ops::log_total(self.started.elapsed().as_secs());
        Ok(crate::demo_ops::logs_for(
            crate::demo_ops::is_failing(site),
            &query.source,
            query.tail,
            query.since.as_deref(),
            total,
        ))
    }

    pub fn github_token_status(&self, id: &str) -> Res<cite_client::TokenStatus> {
        self.require_ops()?;
        let st = self.st();
        find(&st.sites, id)?;
        Ok(st.ops.token_status(id, self.index == 0))
    }

    pub fn github_token_set(&self, id: &str, token: &str) -> Res<cite_client::TokenStatus> {
        self.require_ops()?;
        if token.trim().is_empty() {
            return Err(status_err(400, "the GitHub token is empty"));
        }
        let mut st = self.st();
        find(&st.sites, id)?;
        st.ops.set_token(id);
        Ok(st.ops.token_status(id, self.index == 0))
    }

    pub fn github_token_clear(&self, id: &str) -> Res<()> {
        self.require_ops()?;
        let mut st = self.st();
        find(&st.sites, id)?;
        st.ops.clear_token(id);
        Ok(())
    }

    pub fn env_names(&self, id: &str, runtime: bool) -> Res<Vec<String>> {
        self.require_ops()?;
        let st = self.st();
        find(&st.sites, id)?;
        Ok(st.ops.names(id, runtime))
    }

    pub fn env_patch(
        &self,
        id: &str,
        runtime: bool,
        patch: &cite_client::EnvPatch,
    ) -> Res<Vec<String>> {
        self.require_ops()?;
        let mut st = self.st();
        find(&st.sites, id)?;
        Ok(st.ops.patch(id, runtime, patch))
    }

    pub fn deploy_async(&self, id: &str, git_ref: Option<&str>, note: Option<&str>) -> Res<String> {
        self.require_ops()?;
        let label = match (git_ref, note) {
            (Some(r), _) => format!("Deploy of {r}"),
            (None, Some(n)) => n.to_string(),
            (None, None) => String::new(),
        };
        let req = DeployRequest {
            targets: Vec::new(),
            note: Some(label),
        };
        self.deploy(id, &req).map(|d| d.id)
    }

    // The same bodies the node returns: one backend per site and slot, one server per target.
    pub fn haproxy_stats(&self) -> Res<Value> {
        let st = self.st();
        let backends: Vec<Value> = st
            .sites
            .iter()
            .flat_map(|site| {
                [(Slot::Blue, &site.blue), (Slot::Green, &site.green)].map(|(slot, up)| {
                    let failing = crate::demo_ops::is_failing(site) && slot != site.active;
                    let servers: Vec<Value> = up
                        .targets
                        .iter()
                        .enumerate()
                        .map(|(i, t)| {
                            let down = failing || (self.index == 1 && t.addr.ends_with(".22:8080"));
                            json!({"name": format!("t{}", i + 1), "status": if down { "DOWN" } else { "UP" }, "check": "L7OK"})
                        })
                        .collect();
                    json!({
                        "name": format!("be_{}_{}", site.id, slot.as_str()),
                        "status": if failing { "DOWN" } else { "UP" },
                        "sessions": 0, "bytes_in": 0, "bytes_out": 0,
                        "servers": servers,
                    })
                })
            })
            .collect();
        Ok(json!({ "backends": backends }))
    }

    pub fn list_sites(&self) -> Res<Vec<Site>> {
        Ok(self.st().sites.clone())
    }

    // One target on the second node reports DOWN so the health states are visible.
    pub fn get_site(&self, id: &str) -> Res<SiteDetail> {
        let st = self.st();
        let site = find(&st.sites, id)?.clone();
        let down = |t: &Target| t.addr.ends_with(".22:8080") && self.index == 1;
        let state = |ts: &[Target], failing: bool| -> Vec<Value> {
            ts.iter()
                .map(|t| {
                    let bad = failing || down(t);
                    json!({"addr": t.addr, "status": if bad { "DOWN" } else { "UP" }})
                })
                .collect()
        };
        // The source-built docs site never got its green stack healthy, so the failed-deploy banner has real data.
        let stuck = site.id == "docs";
        let live = json!({
            "blue": state(&site.blue.targets, false),
            "green": state(&site.green.targets, stuck),
        });
        Ok(SiteDetail {
            site,
            live: Some(live),
        })
    }

    // A source-built site needs a token from the request or the node, then gets a stack in its live slot.
    pub fn create_site(&self, site: &Site, github_token: Option<&str>) -> Res<Site> {
        check_access(site)?;
        let mut site = site.clone();
        let node_token = self.index == 0;
        if site.source.is_some() {
            if github_token.is_none_or(str::is_empty) && !node_token {
                return Err(status_err(
                    400,
                    "No GitHub token: set CITE_GITHUB_TOKEN on the connector (or pass github_token for this site)",
                ));
            }
            let live = match site.active {
                Slot::Blue => &mut site.blue,
                Slot::Green => &mut site.green,
            };
            if live.targets.is_empty() {
                live.targets.push(Target {
                    addr: "127.0.0.1:3100".into(),
                    weight: 100,
                });
            }
        }
        let mut st = self.st();
        if st.sites.iter().any(|s| s.id == site.id) {
            return Err(status_err(409, format!("site {} already exists", site.id)));
        }
        st.sites.push(site.clone());
        sync_zone(&mut st, &site);
        Ok(site)
    }

    // Like the node: slots, the active choice, maintenance, history and the stored token name move only through their own calls.
    pub fn update_site(&self, id: &str, site: &Site) -> Res<Site> {
        check_access(site)?;
        let mut st = self.st();
        let existing = find(&st.sites, id)?.clone();
        let rules = &site.outbound_rules;
        if rules.mode == cite_client::OutboundMode::Allowlist && rules.allow.is_empty() {
            return Err(status_err(
                400,
                "the allowlist mode needs at least one allow entry",
            ));
        }
        let mut next = site.clone();
        next.history = existing.history;
        next.active = existing.active;
        next.blue = existing.blue;
        next.green = existing.green;
        next.maintenance = existing.maintenance;
        if let Some(source) = next.source.as_mut() {
            source.secret = existing.source.and_then(|s| s.secret);
        }
        cite_edge::validate::validate_site_strict(&next)
            .map_err(|e| status_err(400, e.to_string()))?;
        *find_mut(&mut st.sites, id)? = next.clone();
        st.ops.declare_volumes(id, &next.volumes, now_ms());
        sync_zone(&mut st, &next);
        Ok(next)
    }

    pub fn volumes(&self, id: &str) -> Res<Vec<cite_client::VolumeInfo>> {
        self.require_ops()?;
        let st = self.st();
        let declared = find(&st.sites, id)?.volumes.clone();
        Ok(st.ops.volume_infos(id, &declared))
    }

    pub fn volume_delete(&self, id: &str, name: &str) -> Res<()> {
        self.require_ops()?;
        let mut st = self.st();
        let declared = find(&st.sites, id)?.volumes.clone();
        st.ops
            .delete_volume(id, &declared, name)
            .map_err(|e| status_err(409, e))
    }

    pub fn delete_site(&self, id: &str) -> Res<()> {
        let mut st = self.st();
        find(&st.sites, id)?;
        st.sites.retain(|s| s.id != id);
        st.zones.remove(id);
        Ok(())
    }

    pub fn zone_secret(&self, site_id: &str) -> Res<ZoneStatus> {
        self.require_zone()?;
        let st = self.st();
        find(&st.sites, site_id)?;
        let zone = st.zones.get(site_id);
        Ok(ZoneStatus {
            configured: zone.is_some(),
            readable: true,
            header: ZONE_HEADER.to_string(),
            created_at: zone.map(|z| z.created_at.clone()),
            fingerprint: zone.map(|z| zone_fingerprint(&z.secret)),
        })
    }

    // Like the node, a rotation needs the lock to be on and returns the new secret exactly once.
    pub fn rotate_zone_secret(&self, node: &str, site_id: &str) -> Res<ZoneReveal> {
        self.require_zone()?;
        let mut st = self.st();
        if !find(&st.sites, site_id)?.access.zone_lock {
            return Err(status_err(409, "zone lock is not enabled for this site"));
        }
        st.counter += 1;
        let secret = demo_zone_secret(st.counter, site_id);
        let created_at = iso(now_ms());
        let print = zone_fingerprint(&secret);
        st.zones.insert(
            site_id.to_string(),
            DemoZone {
                secret: secret.clone(),
                created_at: created_at.clone(),
            },
        );
        Ok(ZoneReveal::new(
            node,
            site_id,
            secret,
            ZONE_HEADER,
            Some(created_at),
            Some(print),
        ))
    }

    // The second node plays a release from before the zone lock.
    fn require_zone(&self) -> Res<()> {
        if self.index == 0 {
            Ok(())
        } else {
            Err(status_err(404, "not found"))
        }
    }

    // Every mutation appends a deployment entry just as the real connector does.
    fn record(
        &self,
        st: &mut DemoState,
        id: &str,
        slot: Slot,
        action: DeployAction,
        note: &str,
    ) -> Res<Deployment> {
        st.counter += 1;
        let dep = Deployment {
            id: format!("d-live-{}", st.counter),
            at: iso(now_ms()),
            slot,
            action,
            note: note.into(),
        };
        find_mut(&mut st.sites, id)?.history.push(dep.clone());
        Ok(dep)
    }

    pub fn deploy(&self, id: &str, req: &DeployRequest) -> Res<Deployment> {
        let mut st = self.st();
        let idle = find(&st.sites, id)?.active.other();
        let site = find_mut(&mut st.sites, id)?;
        // A source-built site ignores the targets and gets a stack in the idle slot, as on the node.
        let orchestrated = site.source.is_some();
        let slot = match idle {
            Slot::Blue => &mut site.blue,
            Slot::Green => &mut site.green,
        };
        if !orchestrated {
            slot.targets = req.targets.clone();
        } else if slot.targets.is_empty() {
            slot.targets.push(Target {
                addr: "127.0.0.1:3100".into(),
                weight: 100,
            });
        }
        site.active = idle;
        let note = req.note.clone().unwrap_or_default();
        self.record(&mut st, id, idle, DeployAction::Promote, &note)
    }

    pub fn switch(&self, id: &str, slot: Slot) -> Res<Deployment> {
        let mut st = self.st();
        find_mut(&mut st.sites, id)?.active = slot;
        self.record(&mut st, id, slot, DeployAction::Switch, "Manual switch")
    }

    pub fn rollback(&self, id: &str) -> Res<Deployment> {
        let mut st = self.st();
        let site = find_mut(&mut st.sites, id)?;
        let back = site.active.other();
        site.active = back;
        self.record(&mut st, id, back, DeployAction::Rollback, "Rolled back")
    }

    pub fn maintenance(&self, id: &str, enabled: bool, page_id: Option<&str>) -> Res<Site> {
        let mut st = self.st();
        let site = find_mut(&mut st.sites, id)?;
        site.maintenance = Maintenance {
            enabled,
            page_id: page_id.map(str::to_string),
        };
        Ok(site.clone())
    }

    pub fn list_pages(&self) -> Res<Vec<MaintenancePage>> {
        Ok(self.st().pages.clone())
    }

    pub fn create_page(&self, page: &MaintenancePage) -> Res<MaintenancePage> {
        let mut st = self.st();
        if st.pages.iter().any(|p| p.id == page.id) {
            return Err(status_err(409, format!("page {} already exists", page.id)));
        }
        st.pages.push(page.clone());
        Ok(page.clone())
    }

    pub fn update_page(&self, id: &str, page: &MaintenancePage) -> Res<MaintenancePage> {
        let mut st = self.st();
        match st.pages.iter_mut().find(|p| p.id == id) {
            Some(slot) => {
                *slot = page.clone();
                Ok(page.clone())
            }
            None => Err(status_err(404, format!("page {id} not found"))),
        }
    }

    pub fn delete_page(&self, id: &str) -> Res<()> {
        let mut st = self.st();
        if st
            .sites
            .iter()
            .any(|s| s.maintenance.page_id.as_deref() == Some(id))
        {
            return Err(status_err(409, "page is in use by a site"));
        }
        st.pages.retain(|p| p.id != id);
        Ok(())
    }

    // Like a real node, a listing never carries a secret matcher value.
    pub fn list_rules(&self) -> Res<Vec<FirewallRule>> {
        let mut rules = self.st().rules.clone();
        for rule in &mut rules {
            for h in rule.matchers.headers.iter_mut().filter(|h| h.secret) {
                h.equals = Some(String::new());
            }
        }
        Ok(rules)
    }

    pub fn create_rule(&self, rule: &FirewallRule) -> Res<FirewallRule> {
        cite_edge::validate::validate_rule(rule).map_err(|e| status_err(400, e.to_string()))?;
        self.st().rules.push(rule.clone());
        Ok(rule.clone())
    }

    pub fn update_rule(&self, id: &str, rule: &FirewallRule) -> Res<FirewallRule> {
        let mut st = self.st();
        let Some(at) = st.rules.iter().position(|r| r.id == id) else {
            return Err(status_err(404, format!("rule {id} not found")));
        };
        let mut next = rule.clone();
        keep_stored_secrets(&mut next, Some(&st.rules[at]));
        cite_edge::validate::validate_rule(&next).map_err(|e| status_err(400, e.to_string()))?;
        st.rules[at] = next.clone();
        Ok(next)
    }

    pub fn delete_rule(&self, id: &str) -> Res<()> {
        self.st().rules.retain(|r| r.id != id);
        Ok(())
    }

    pub fn list_presets(&self) -> Res<Vec<PresetInfo>> {
        Ok(presets()
            .into_iter()
            .map(|p| PresetInfo {
                name: p.name.into(),
                title: p.title.into(),
                description: p.description.into(),
                rules: p.rules,
            })
            .collect())
    }

    pub fn apply_preset(&self, name: &str) -> Res<Vec<FirewallRule>> {
        let preset = cite_edge::presets::preset(name)
            .ok_or_else(|| status_err(404, format!("preset {name} not found")))?;
        let mut st = self.st();
        let fresh: Vec<FirewallRule> = preset
            .rules
            .into_iter()
            .filter(|r| !st.rules.iter().any(|e| e.id == r.id))
            .collect();
        st.rules.extend(fresh.clone());
        Ok(fresh)
    }

    pub fn summary(&self, window: &str) -> Res<Summary> {
        Ok(demo_summary(self.seed(), self.scale(), window, now_ms()))
    }

    pub fn series(&self, window: &str) -> Res<Timeseries> {
        Ok(demo_series(self.seed(), self.scale(), window, now_ms()))
    }

    pub fn requests(&self, site: Option<&str>, filter: &RequestQuery) -> Res<Vec<LogEvent>> {
        let mut events = demo_events(self.seed(), now_ms(), 60);
        events.retain(|e| {
            site.is_none_or(|s| e.site == s) && filter.status.is_none_or(|s| e.status == s)
        });
        events.truncate(filter.limit.unwrap_or(60));
        Ok(events)
    }

    pub fn bots(&self, window: &str) -> Res<BotSummary> {
        Ok(demo_bot_summary(
            self.seed(),
            self.scale(),
            window,
            now_ms(),
        ))
    }

    pub fn top(&self, kind: &str, window: &str, limit: Option<usize>) -> Res<Vec<TopItem>> {
        let mut items = demo_top(kind, self.seed(), self.scale(), window, now_ms());
        items.truncate(limit.unwrap_or(items.len()));
        Ok(items)
    }

    // The second node plays an older release so the missing-endpoint path is visible in screenshots.
    pub fn stats(&self) -> Res<AnalyticsStats> {
        if self.index != 0 {
            return Err(status_err(404, "not found"));
        }
        let st = self.st();
        Ok(AnalyticsStats {
            rows: st.rows,
            db_bytes: DEMO_DB_BYTES,
            oldest_ts_ms: Some(st.oldest_ms),
            newest_ts_ms: Some(now_ms()),
            write_batches: 48_211,
            write_errors: 0,
        })
    }

    fn require_archives(&self) -> Res<()> {
        if self.index == 0 {
            Ok(())
        } else {
            Err(status_err(404, "not found"))
        }
    }

    pub fn archives(&self) -> Res<ArchiveList> {
        self.require_archives()?;
        let mut items = self.st().archives.clone();
        items.sort_by_key(|e| std::cmp::Reverse(e.created_ms));
        let dir_bytes = items.iter().map(|e| e.bytes).sum();
        Ok(ArchiveList { items, dir_bytes })
    }

    pub fn backup(&self) -> Res<ArchiveEntry> {
        self.require_archives()?;
        let now = now_ms();
        let mut st = self.st();
        st.counter += 1;
        let entry = ArchiveEntry {
            name: format!("cite-backup-{}-{}.db", file_stamp(now), st.counter),
            kind: ArchiveKind::Backup,
            bytes: DEMO_DB_BYTES,
            created_ms: now,
            sha256: demo_sha(now as u64 ^ st.counter),
            rows: None,
            from_ms: None,
            to_ms: None,
        };
        st.archives.push(entry.clone());
        Ok(entry)
    }

    pub fn cut(&self, spec: &CutSpec, dry_run: bool) -> Res<CutReport> {
        self.require_archives()?;
        let now = now_ms();
        let cutoff = spec.cutoff_ms(now);
        let mut st = self.st();
        let oldest = st.oldest_ms;
        let rows = demo_rows_before(st.rows, oldest, now, cutoff);
        let mut report = CutReport {
            dry_run,
            cutoff_ms: cutoff,
            rows,
            oldest_ms: (rows > 0).then_some(oldest),
            archived_rows: 0,
            files: Vec::new(),
            archive: spec.archive,
        };
        if dry_run || rows == 0 {
            return Ok(report);
        }
        if spec.archive {
            let name = format!(
                "cite-archive-{}-{}.ndjson.gz",
                &file_stamp(oldest)[..8],
                &file_stamp(cutoff)[..8]
            );
            st.counter += 1;
            let entry = ArchiveEntry {
                name: name.clone(),
                kind: ArchiveKind::Archive,
                bytes: rows * 30,
                created_ms: now,
                sha256: demo_sha(cutoff as u64 ^ st.counter),
                rows: Some(rows),
                from_ms: Some(oldest),
                to_ms: Some(cutoff),
            };
            st.archives.push(entry);
            report.archived_rows = rows;
            report.files.push(name);
        }
        st.rows -= rows;
        st.oldest_ms = cutoff;
        Ok(report)
    }

    pub fn restore(&self, name: &str) -> Res<RestoreReport> {
        self.require_archives()?;
        let mut st = self.st();
        let Some(entry) = st.archives.iter().find(|e| e.name == name).cloned() else {
            return Err(status_err(400, "no such archive"));
        };
        if entry.kind == ArchiveKind::Backup {
            return Ok(RestoreReport { rows: st.rows });
        }
        let rows = entry.rows.unwrap_or(0);
        st.rows += rows;
        if let Some(from) = entry.from_ms {
            st.oldest_ms = st.oldest_ms.min(from);
        }
        Ok(RestoreReport { rows })
    }

    pub fn delete_archive(&self, name: &str) -> Res<()> {
        self.require_archives()?;
        let mut st = self.st();
        let before = st.archives.len();
        st.archives.retain(|e| e.name != name);
        if st.archives.len() == before {
            return Err(status_err(400, "no such archive"));
        }
        Ok(())
    }

    pub fn archive_body(&self, name: &str) -> Res<String> {
        self.require_archives()?;
        if !self.st().archives.iter().any(|e| e.name == name) {
            return Err(status_err(400, "no such archive"));
        }
        Ok(format!("demo file for {name}\n"))
    }

    pub fn export_body(&self, pairs: &[(&'static str, String)]) -> String {
        demo_export_body(pairs, self.seed(), self.scale())
    }

    pub fn get_settings(&self) -> Res<EdgeSettings> {
        Ok(self.st().settings.clone())
    }

    // The ranges stamp moves only when the list changes, and returns to the built-in date when it is cleared.
    pub fn put_settings(&self, settings: &EdgeSettings) -> Res<EdgeSettings> {
        let mut st = self.st();
        if settings.cloudflare_ranges.is_empty() {
            st.ranges_stamp = st.builtin_stamp.clone();
        } else if settings.cloudflare_ranges != st.settings.cloudflare_ranges {
            st.ranges_stamp = iso(now_ms());
        }
        st.settings = settings.clone();
        Ok(settings.clone())
    }

    fn require_certs(&self) -> Res<()> {
        if self.index == 0 {
            Ok(())
        } else {
            Err(status_err(404, "not found"))
        }
    }

    pub fn certificates(&self) -> Res<CertListing> {
        self.require_certs()?;
        let st = self.st();
        let hosts = site_hosts(&st.sites, true);
        let items: Vec<CertItem> = st
            .certs
            .iter()
            .map(|c| CertItem {
                covers: covered_hosts(&hosts, &c.sans),
                ..c.clone()
            })
            .collect();
        let uncovered_hosts = site_hosts(&st.sites, false)
            .into_iter()
            .filter(|h| !items.iter().any(|c| c.covers.contains(h)))
            .collect();
        Ok(CertListing {
            items,
            https_port: st.settings.https_port,
            dir_ready: true,
            uncovered_hosts,
        })
    }

    // The demo checks the same PEM rules as the app and derives the names from the certificate name.
    fn check_upload(&self, st: &DemoState, req: &UploadRequest, own: Option<&str>) -> Res<()> {
        let name = validate_cert_name(&req.name).map_err(|m| status_err(400, m))?;
        check_certificate_pem(&req.certificate).map_err(|m| status_err(400, m))?;
        check_key_pem(&req.private_key).map_err(|m| status_err(400, m))?;
        if st
            .certs
            .iter()
            .any(|c| c.name == name && Some(c.id.as_str()) != own)
        {
            return Err(status_err(
                409,
                format!("a certificate named {name} already exists"),
            ));
        }
        Ok(())
    }

    fn fresh_validity(item: &mut CertItem, fingerprint: String) {
        let now = now_ms();
        item.not_before = iso(now);
        item.not_after = iso(now + DEMO_CERT_DAYS * DAY_MS);
        item.days_left = DEMO_CERT_DAYS;
        item.fingerprint = fingerprint;
    }

    fn outcome(st: &DemoState, item: CertItem) -> UploadOutcome {
        let hosts = site_hosts(&st.sites, true);
        let covers = covered_hosts(&hosts, &item.sans);
        let warning = covers
            .is_empty()
            .then(|| "This certificate does not cover any site host on this node.".to_string());
        UploadOutcome {
            cert: CertItem { covers, ..item },
            warning,
        }
    }

    pub fn certificate_upload(&self, req: &UploadRequest) -> Res<UploadOutcome> {
        self.require_certs()?;
        let mut st = self.st();
        self.check_upload(&st, req, None)?;
        st.counter += 1;
        let name = req.name.trim().to_string();
        let host = if name.contains('.') {
            name.to_lowercase()
        } else {
            format!("{}.example.com", name.to_lowercase().replace(' ', "-"))
        };
        let mut item = CertItem {
            id: format!("01JD{:022}", st.counter),
            name,
            subject: format!("CN={host}"),
            sans: vec![host],
            issuer: "Example Trust CA R3".into(),
            not_before: String::new(),
            not_after: String::new(),
            days_left: 0,
            fingerprint: String::new(),
            key_type: "ECDSA P-256".into(),
            created_at: iso(now_ms()),
            covers: Vec::new(),
            source: "api".into(),
            warning: None,
        };
        let print = demo_sha(st.counter ^ req.certificate.len() as u64);
        Self::fresh_validity(&mut item, print);
        st.certs.push(item.clone());
        Ok(Self::outcome(&st, item))
    }

    pub fn certificate_replace(&self, id: &str, req: &UploadRequest) -> Res<UploadOutcome> {
        self.require_certs()?;
        check_managed_id(id)?;
        let mut st = self.st();
        if !st.certs.iter().any(|c| c.id == id) {
            return Err(status_err(404, format!("certificate {id} not found")));
        }
        self.check_upload(&st, req, Some(id))?;
        st.counter += 1;
        let print = demo_sha(st.counter ^ req.certificate.len() as u64);
        let name = req.name.trim().to_string();
        let Some(slot) = st.certs.iter_mut().find(|c| c.id == id) else {
            return Err(status_err(404, format!("certificate {id} not found")));
        };
        slot.name = name;
        Self::fresh_validity(slot, print);
        let item = slot.clone();
        Ok(Self::outcome(&st, item))
    }

    pub fn certificate_delete(&self, id: &str) -> Res<()> {
        self.require_certs()?;
        check_managed_id(id)?;
        let mut st = self.st();
        let before = st.certs.len();
        st.certs.retain(|c| c.id != id);
        if st.certs.len() == before {
            return Err(status_err(404, format!("certificate {id} not found")));
        }
        Ok(())
    }

    pub fn cloudflare_ranges(&self) -> Res<RangesListing> {
        self.require_certs()?;
        let st = self.st();
        let custom = &st.settings.cloudflare_ranges;
        Ok(if custom.is_empty() {
            RangesListing {
                source: "builtin".into(),
                updated: st.ranges_stamp.clone(),
                ranges: DEMO_BUILTIN_RANGES
                    .iter()
                    .map(|r| (*r).to_string())
                    .collect(),
            }
        } else {
            RangesListing {
                source: "custom".into(),
                updated: st.ranges_stamp.clone(),
                ranges: custom.clone(),
            }
        })
    }

    pub fn list_tokens(&self) -> Res<Vec<TokenMeta>> {
        Ok(self.st().tokens.clone())
    }

    pub fn create_token(&self, name: &str) -> Res<CreatedToken> {
        let mut st = self.st();
        st.counter += 1;
        let id = format!("t-new-{}", st.counter);
        st.tokens.push(TokenMeta {
            id: id.clone(),
            name: name.into(),
            created_at: iso(now_ms()),
            last_used_at: None,
        });
        Ok(CreatedToken {
            id,
            name: name.into(),
            token: format!("cite_demo_{}", st.counter),
        })
    }

    pub fn delete_token(&self, id: &str) -> Res<()> {
        self.st().tokens.retain(|t| t.id != id);
        Ok(())
    }
}

// Hand-placed files are listed but not addressable: the node answers 404 for them.
fn check_managed_id(id: &str) -> Res<()> {
    if is_read_only("", id) {
        return Err(status_err(404, format!("certificate {id} not found")));
    }
    check_id(id)
}

fn check_id(id: &str) -> Res<()> {
    if valid_cert_id(id) {
        Ok(())
    } else {
        Err(status_err(
            400,
            "certificate id must be 26 characters of 0-9 and A-Z",
        ))
    }
}

fn check_access(site: &Site) -> Res<()> {
    if site.access.zone_lock && !site.access.cloudflare_only {
        return Err(status_err(400, "zone_lock requires cloudflare_only"));
    }
    Ok(())
}

// The node generates a secret when the lock is switched on and drops it when the lock goes off.
fn sync_zone(st: &mut DemoState, site: &Site) {
    if !site.access.zone_lock {
        st.zones.remove(&site.id);
    } else if !st.zones.contains_key(&site.id) {
        st.counter += 1;
        let secret = demo_zone_secret(st.counter, &site.id);
        st.zones.insert(
            site.id.clone(),
            DemoZone {
                secret,
                created_at: iso(now_ms()),
            },
        );
    }
}

fn demo_zone_secret(counter: u64, site_id: &str) -> String {
    let mix = site_id.bytes().fold(counter, |a, b| {
        a.wrapping_mul(31).wrapping_add(u64::from(b))
    });
    demo_sha(mix)[..40].to_string()
}

fn zone_fingerprint(secret: &str) -> String {
    demo_sha(
        secret
            .bytes()
            .fold(7u64, |a, b| a.wrapping_mul(131).wrapping_add(u64::from(b))),
    )[..16]
        .to_string()
}

// Hosts that need a certificate leave out sites whose origin speaks plain HTTP behind Cloudflare.
fn site_hosts(sites: &[Site], all: bool) -> Vec<String> {
    let mut hosts: Vec<String> = sites
        .iter()
        .filter(|s| all || s.access.tls != TlsMode::Flexible)
        .flat_map(|s| s.hosts.iter().cloned())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

fn find<'a>(sites: &'a [Site], id: &str) -> Res<&'a Site> {
    sites
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| status_err(404, format!("site {id} not found")))
}

fn find_mut<'a>(sites: &'a mut [Site], id: &str) -> Res<&'a mut Site> {
    sites
        .iter_mut()
        .find(|s| s.id == id)
        .ok_or_else(|| status_err(404, format!("site {id} not found")))
}

// The third demo node is configured but never answers, so pages show how an unreachable node looks.
const DEMO_OFFLINE_NODE: &str = "edge-ams";
const DEMO_OFFLINE_REASON: &str = "connection timed out";

pub fn demo_config() -> DesktopConfig {
    let node = |name: &str, url: &str| DesktopNode {
        name: name.into(),
        url: url.into(),
        ca_pem: None,
        insecure_http: false,
    };
    DesktopConfig {
        version: crate::config::CONFIG_VERSION,
        nodes: vec![
            node("edge-fra", "https://fra.edge.example.com:7443"),
            node("edge-iad", "https://iad.edge.example.com:7443"),
            node(DEMO_OFFLINE_NODE, "https://ams.edge.example.com:7443"),
        ],
        analytics_presets: Vec::new(),
        dns: crate::demo_dns::demo_dns_config(),
    }
}

// The configured demo nodes that have no client, with the reason a connection attempt would give.
pub fn demo_offline() -> Vec<(String, String)> {
    vec![(
        DEMO_OFFLINE_NODE.to_string(),
        DEMO_OFFLINE_REASON.to_string(),
    )]
}

// Each demo node keeps its own mutable state so switches and edits persist while the app runs.
pub fn demo_nodes() -> Vec<(String, std::sync::Arc<DemoNode>)> {
    demo_config()
        .nodes
        .iter()
        .filter(|n| n.name != DEMO_OFFLINE_NODE)
        .enumerate()
        .map(|(i, n)| {
            (
                n.name.clone(),
                std::sync::Arc::new(DemoNode::new(&n.name, i as i64)),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cite_edge::validate::{validate_rule, validate_site};

    #[test]
    fn dataset_matches_the_brief() {
        let nodes = demo_nodes();
        assert_eq!(nodes.len(), 2);
        let node = &nodes[0].1;
        assert_eq!(node.list_sites().expect("sites").len(), 3);
        assert!(node.list_rules().expect("rules").len() >= 5);
        assert_eq!(node.list_pages().expect("pages").len(), 2);
        assert!(!node.list_presets().expect("presets").is_empty());
    }

    #[test]
    fn seeded_sites_and_rules_pass_connector_validation() {
        let node = &demo_nodes()[1].1;
        for site in node.list_sites().expect("sites") {
            validate_site(&site).unwrap_or_else(|e| panic!("{}: {e}", site.id));
        }
        for mut rule in node.list_rules().expect("rules") {
            // listings hide secret values, so a stand-in goes where the stored one would be
            for header in &mut rule.matchers.headers {
                if header.secret && header.equals.as_deref() == Some("") {
                    header.equals = Some("stand-in-value".into());
                }
            }
            validate_rule(&rule).unwrap_or_else(|e| panic!("{}: {e}", rule.id));
        }
    }

    #[test]
    fn summary_is_consistent_with_series() {
        let now = 1_700_000_000_000;
        for window in ["15m", "1h", "24h", "7d", "30d"] {
            let series = demo_series(1, 1.0, window, now);
            let summary = demo_summary(1, 1.0, window, now);
            let total: u64 = series.points.iter().map(|p| p.requests).sum();
            assert_eq!(summary.requests, total, "{window}");
            assert!(summary.requests > 0, "{window}");
            assert!(summary.errors_4xx + summary.errors_5xx < summary.requests);
            let classes: u64 = summary.status.values().sum();
            assert!(classes <= summary.requests);
        }
    }

    #[test]
    fn series_points_are_ordered_and_end_now() {
        let now = 1_700_000_000_000;
        let s = demo_series(3, 1.0, "1h", now);
        assert!(s.points.windows(2).all(|w| w[0].ts < w[1].ts));
        assert_eq!(s.points.last().map(|p| p.ts), Some(now / 1000));
    }

    #[test]
    fn events_are_newest_first_and_deterministic() {
        let a = demo_events(5, 9_000_000, 20);
        assert_eq!(a, demo_events(5, 9_000_000, 20));
        assert!(a.windows(2).all(|w| w[0].ts_ms >= w[1].ts_ms));
    }

    #[test]
    fn events_carry_bot_verdicts_and_headers() {
        let events = demo_events(5, 9_000_000, 120);
        let class = |c: &str| events.iter().filter(|e| e.bot_class == c).count();
        assert!(events.iter().all(|e| !e.bot_class.is_empty()));
        for c in ["human", "tool", "crawler", "bot"] {
            assert!(class(c) > 0, "{c}");
        }
        let human = events
            .iter()
            .find(|e| e.bot_class == "human")
            .expect("human");
        assert!(human.bot_score < 20 && !human.accept_language.is_empty());
        let tool = events.iter().find(|e| e.bot_class == "tool").expect("tool");
        assert!(tool.bot_signals.contains("ua_curl") && tool.accept_language.is_empty());
    }

    #[test]
    fn bot_summary_adds_up() {
        let s = demo_bot_summary(1, 1.0, "24h", 1_700_000_000_000);
        assert!(s.total_requests > 0 && s.bot_requests < s.total_requests);
        let classes: u64 = s.classes.iter().map(|c| c.count).sum();
        assert!(classes <= s.total_requests);
        assert!(
            (s.bot_share_pct - s.bot_requests as f64 * 100.0 / s.total_requests as f64).abs()
                < 1e-9
        );
        assert_eq!(s.score_buckets.len(), 5);
        assert!(!s.signals.is_empty() && !s.agents.is_empty());
    }

    #[test]
    fn every_top_kind_has_demo_rows() {
        for kind in cite_client::TOP_KINDS {
            let rows = demo_top(kind, 1, 1.0, "24h", 1_700_000_000_000);
            assert!(!rows.is_empty(), "{kind}");
        }
    }

    #[test]
    fn older_demo_node_has_no_storage_stats() {
        let nodes = demo_nodes();
        assert!(nodes[0].1.stats().expect("stats").rows > 0);
        let err = nodes[1].1.stats().expect_err("old node");
        assert_eq!(err.status_code(), Some(404));
    }

    #[test]
    fn older_demo_node_has_no_archive_routes() {
        let nodes = demo_nodes();
        let old = &nodes[1].1;
        assert_eq!(old.archives().expect_err("old").status_code(), Some(404));
        assert_eq!(old.backup().expect_err("old").status_code(), Some(404));
    }

    #[test]
    fn demo_rows_before_scales_with_the_cutoff() {
        assert_eq!(demo_rows_before(1000, 100, 200, 100), 0);
        assert_eq!(demo_rows_before(1000, 100, 200, 150), 500);
        assert_eq!(demo_rows_before(1000, 100, 200, 900), 1000);
        assert_eq!(demo_rows_before(1000, 200, 200, 300), 0);
    }

    #[test]
    fn demo_archives_back_up_cut_restore_and_delete() {
        let nodes = demo_nodes();
        let node = &nodes[0].1;
        let start = node.archives().expect("list").items.len();
        let backup = node.backup().expect("backup");
        assert_eq!(backup.kind, ArchiveKind::Backup);
        assert_eq!(node.archives().expect("list").items.len(), start + 1);

        let spec = CutSpec {
            cutoff: crate::archive::Cutoff::Days(10),
            archive: true,
        };
        let rows_before = node.stats().expect("stats").rows;
        let preview = node.cut(&spec, true).expect("preview");
        assert!(preview.dry_run && preview.rows > 0 && preview.files.is_empty());
        assert_eq!(node.stats().expect("stats").rows, rows_before);

        let done = node.cut(&spec, false).expect("cut");
        assert_eq!(done.rows, done.archived_rows);
        assert_eq!(done.files.len(), 1);
        assert_eq!(node.stats().expect("stats").rows, rows_before - done.rows);

        let restored = node.restore(&done.files[0]).expect("restore");
        assert_eq!(restored.rows, done.rows);
        assert_eq!(node.stats().expect("stats").rows, rows_before);

        node.delete_archive(&done.files[0]).expect("delete");
        assert!(node.delete_archive(&done.files[0]).is_err());
        assert!(node.archive_body(&done.files[0]).is_err());
    }

    #[test]
    fn a_demo_cut_without_archiving_keeps_no_file() {
        let nodes = demo_nodes();
        let node = &nodes[0].1;
        let start = node.archives().expect("list").items.len();
        let spec = CutSpec {
            cutoff: crate::archive::Cutoff::Days(5),
            archive: false,
        };
        let done = node.cut(&spec, false).expect("cut");
        assert!(done.rows > 0 && done.files.is_empty() && done.archived_rows == 0);
        assert_eq!(node.archives().expect("list").items.len(), start);
    }

    #[test]
    fn export_bodies_follow_the_requested_format() {
        let csv = demo_export_body(
            &[("kind", "requests".into()), ("limit", "3".into())],
            1,
            1.0,
        );
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("ts_ms,client_ip"));
        let nd = demo_export_body(
            &[
                ("kind", "top".into()),
                ("top", "paths".into()),
                ("format", "ndjson".into()),
            ],
            1,
            1.0,
        );
        let first: Value = serde_json::from_str(nd.lines().next().expect("line")).expect("json");
        assert!(first["key"].is_string() && first["requests"].is_u64());
        assert_eq!(
            demo_export_name(&[
                ("kind", "top".into()),
                ("top", "agents".into()),
                ("format", "ndjson".into())
            ]),
            "cite-top-agents.ndjson"
        );
    }

    #[test]
    fn mutations_are_visible_afterwards() {
        let node = &demo_nodes()[0].1;
        let before = node.get_site("shop").expect("site").site.active;
        node.switch("shop", before.other()).expect("switch");
        assert_eq!(
            node.get_site("shop").expect("site").site.active,
            before.other()
        );
        node.rollback("shop").expect("rollback");
        assert_eq!(node.get_site("shop").expect("site").site.active, before);
        node.maintenance("shop", true, Some("incident"))
            .expect("maintenance");
        assert!(
            node.get_site("shop")
                .expect("site")
                .site
                .maintenance
                .enabled
        );
        assert!(node.get_site("nope").is_err());
    }

    #[test]
    fn pages_in_use_cannot_be_deleted_and_presets_apply_once() {
        let node = &demo_nodes()[0].1;
        assert!(node.delete_page("scheduled").is_err());
        let name = node.list_presets().expect("presets")[0].name.clone();
        let first = node.apply_preset(&name).expect("apply");
        assert!(!first.is_empty());
        assert!(node.apply_preset(&name).expect("again").is_empty());
    }

    fn upload(name: &str) -> UploadRequest {
        UploadRequest {
            name: name.into(),
            certificate: crate::testkit::cert(),
            private_key: crate::testkit::key(),
        }
    }

    #[test]
    fn older_demo_node_has_no_certificate_routes() {
        let nodes = demo_nodes();
        let old = &nodes[1].1;
        let code = |e: ClientError| e.status_code();
        assert_eq!(code(old.certificates().expect_err("old")), Some(404));
        assert_eq!(code(old.cloudflare_ranges().expect_err("old")), Some(404));
        assert_eq!(
            code(old.certificate_upload(&upload("x")).expect_err("old")),
            Some(404)
        );
        assert_eq!(
            code(
                old.certificate_replace(DEMO_SHOP_CERT, &upload("x"))
                    .expect_err("old")
            ),
            Some(404)
        );
        assert_eq!(
            code(old.certificate_delete(DEMO_SHOP_CERT).expect_err("old")),
            Some(404)
        );
    }

    #[test]
    fn demo_certificates_show_an_expiring_one_and_an_uncovered_host() {
        let node = &demo_nodes()[0].1;
        let list = node.certificates().expect("list");
        assert_eq!(list.items.len(), 3);
        assert_eq!(list.https_port, Some(443));
        assert!(list.dir_ready);
        assert_eq!(list.uncovered_hosts, vec!["docs.example.com".to_string()]);
        let levels: Vec<_> = list
            .items
            .iter()
            .map(|c| crate::certs::classify_expiry(c.days_left))
            .collect();
        assert!(levels.contains(&crate::certs::Expiry::Urgent));
        assert!(levels.contains(&crate::certs::Expiry::Fine));
        let shop = list
            .items
            .iter()
            .find(|c| c.id == DEMO_SHOP_CERT)
            .expect("shop");
        assert!(
            list.items
                .iter()
                .filter(|c| !c.read_only())
                .all(|c| crate::certs::valid_cert_id(&c.id))
        );
        assert_eq!(shop.covers, vec!["shop.example.com", "www.example.com"]);
    }

    #[test]
    fn a_hand_placed_certificate_is_listed_but_cannot_be_changed() {
        let node = &demo_nodes()[0].1;
        let list = node.certificates().expect("list");
        let manual = list
            .items
            .iter()
            .find(|c| c.id == DEMO_MANUAL_CERT)
            .expect("manual");
        assert!(manual.read_only() && manual.source == "manual");
        assert!(manual.warning.is_some());
        let managed = list.items.iter().filter(|c| !c.read_only()).count();
        assert_eq!(managed, 2);
        let code = |e: ClientError| e.status_code();
        assert_eq!(
            code(
                node.certificate_replace(DEMO_MANUAL_CERT, &upload("legacy"))
                    .expect_err("read-only")
            ),
            Some(404)
        );
        assert_eq!(
            code(
                node.certificate_delete(DEMO_MANUAL_CERT)
                    .expect_err("read-only")
            ),
            Some(404)
        );
        assert_eq!(node.certificates().expect("list").items.len(), 3);
    }

    #[test]
    fn demo_certificates_upload_replace_and_delete() {
        let node = &demo_nodes()[0].1;
        let done = node
            .certificate_upload(&upload("docs.example.com"))
            .expect("upload");
        assert!(done.warning.is_none());
        assert_eq!(done.cert.covers, vec!["docs.example.com"]);
        let list = node.certificates().expect("list");
        assert_eq!(list.items.len(), 4);
        assert!(list.uncovered_hosts.is_empty());

        let before = done.cert.fingerprint.clone();
        let replaced = node
            .certificate_replace(&done.cert.id, &upload("docs.example.com"))
            .expect("replace");
        assert_eq!(replaced.cert.id, done.cert.id);
        assert_ne!(replaced.cert.fingerprint, before);
        assert_eq!(node.certificates().expect("list").items.len(), 4);

        node.certificate_delete(&done.cert.id).expect("delete");
        let list = node.certificates().expect("list");
        assert_eq!(list.items.len(), 3);
        assert_eq!(list.uncovered_hosts, vec!["docs.example.com".to_string()]);
        let gone = node.certificate_delete(&done.cert.id).expect_err("gone");
        assert_eq!(gone.status_code(), Some(404));
        let missing = node
            .certificate_replace("01JC9ZQ7M3X8V4N2B6T5R0WHZZ", &upload("x"))
            .expect_err("unknown");
        assert_eq!(missing.status_code(), Some(404));
        let malformed = node
            .certificate_replace("nope", &upload("x"))
            .expect_err("malformed");
        assert_eq!(malformed.status_code(), Some(400));
        assert_eq!(
            node.certificate_delete("c-1")
                .expect_err("malformed")
                .status_code(),
            Some(400)
        );
    }

    #[test]
    fn demo_uploads_warn_about_uncovered_names_and_refuse_bad_input() {
        let node = &demo_nodes()[0].1;
        let done = node.certificate_upload(&upload("blog")).expect("upload");
        assert!(done.warning.expect("warning").contains("does not cover"));
        let dup = node
            .certificate_upload(&upload("blog"))
            .expect_err("duplicate");
        assert_eq!(dup.status_code(), Some(409));
        let mut swapped = upload("other");
        std::mem::swap(&mut swapped.certificate, &mut swapped.private_key);
        let bad = node.certificate_upload(&swapped).expect_err("swapped");
        assert_eq!(bad.status_code(), Some(400));
        let unnamed = node.certificate_upload(&upload(" ")).expect_err("name");
        assert_eq!(unnamed.status_code(), Some(400));
        let taken = node
            .certificate_replace(DEMO_SHOP_CERT, &upload("public-api"))
            .expect_err("taken name");
        assert_eq!(taken.status_code(), Some(409));
    }

    #[test]
    fn demo_https_port_follows_the_settings() {
        let node = &demo_nodes()[0].1;
        let mut settings = node.get_settings().expect("settings");
        settings.https_port = None;
        node.put_settings(&settings).expect("put");
        assert_eq!(node.certificates().expect("list").https_port, None);
    }

    #[test]
    fn demo_cloudflare_ranges_switch_between_builtin_and_custom() {
        let node = &demo_nodes()[0].1;
        let builtin = node.cloudflare_ranges().expect("ranges");
        assert_eq!(builtin.source, "builtin");
        assert!(builtin.ranges.len() > 10);
        assert_eq!(
            crate::certs::parse_range_list(&crate::certs::ranges_text(&builtin.ranges))
                .expect("valid"),
            builtin.ranges
        );

        let mut settings = node.get_settings().expect("settings");
        settings.cloudflare_ranges = vec!["203.0.113.0/24".into()];
        node.put_settings(&settings).expect("put");
        let custom = node.cloudflare_ranges().expect("ranges");
        assert_eq!(custom.source, "custom");
        assert_eq!(custom.ranges, vec!["203.0.113.0/24"]);
        assert_ne!(custom.updated, builtin.updated);

        settings.cloudflare_ranges.clear();
        node.put_settings(&settings).expect("put");
        let back = node.cloudflare_ranges().expect("ranges");
        assert_eq!(back.source, "builtin");
        assert_eq!(back.updated, builtin.updated);
    }

    #[test]
    fn demo_sites_carry_access_and_pass_validation() {
        let node = &demo_nodes()[0].1;
        let sites = node.list_sites().expect("sites");
        let api = sites.iter().find(|s| s.id == "api").expect("api");
        assert!(api.access.cloudflare_only);
        assert_eq!(api.access.tls, TlsMode::Full);
        for site in &sites {
            validate_site(site).unwrap_or_else(|e| panic!("{}: {e}", site.id));
        }
    }

    #[test]
    fn flexible_sites_need_no_certificate() {
        let node = &demo_nodes()[0].1;
        let mut docs = node.get_site("docs").expect("docs").site;
        docs.access = SiteAccess {
            cloudflare_only: true,
            tls: TlsMode::Flexible,
            ..SiteAccess::default()
        };
        node.update_site("docs", &docs).expect("update");
        assert!(
            node.certificates()
                .expect("list")
                .uncovered_hosts
                .is_empty()
        );
    }

    #[test]
    fn demo_rules_include_block_redirect_and_effect_shapes() {
        let node = &demo_nodes()[0].1;
        let rules = node.list_rules().expect("rules");
        let kind =
            |id: &str| crate::rules::rule_kind(rules.iter().find(|r| r.id == id).expect("rule"));
        assert_eq!(kind("r-wp-login"), crate::rules::RuleKind::Block);
        assert_eq!(kind("r-add-www"), crate::rules::RuleKind::Redirect);
        assert_eq!(kind("r-api-cors"), crate::rules::RuleKind::Effects);
        let gate = rules.iter().find(|r| r.id == "r-beta-gate").expect("gate");
        assert!(gate.matchers.headers.iter().all(|h| h.secret));
        assert!(gate.matchers.headers.len() == 1);
        assert!(
            gate.matchers.headers[0].equals.as_deref() == Some(""),
            "the listing never carries the secret"
        );
        let listed = crate::model::matcher_summary(&gate.matchers).join(" ");
        assert!(!listed.contains(demo_beta_key().as_str()), "{listed}");
    }

    #[test]
    fn demo_presets_include_the_redirect_presets_and_apply_once() {
        let node = &demo_nodes()[0].1;
        let names: Vec<String> = node
            .list_presets()
            .expect("presets")
            .into_iter()
            .map(|p| p.name)
            .collect();
        for wanted in ["redirect-to-www", "redirect-to-apex", "force-https"] {
            assert!(names.iter().any(|n| n == wanted), "{wanted}");
        }
        let first = node.apply_preset("force-https").expect("apply");
        assert_eq!(first.len(), 1);
        assert!(first[0].redirect.is_some() && first[0].action.is_none());
        assert!(node.apply_preset("force-https").expect("again").is_empty());
    }

    #[test]
    fn demo_refuses_rules_the_connector_would_refuse() {
        let node = &demo_nodes()[0].1;
        let bad = FirewallRule {
            id: "bad".into(),
            name: "Bad".into(),
            enabled: true,
            cors: Some(Cors {
                origins: vec!["*".into()],
                credentials: true,
                ..Cors::default()
            }),
            ..FirewallRule::default()
        };
        assert_eq!(
            node.create_rule(&bad).expect_err("bad").status_code(),
            Some(400)
        );
        assert_eq!(
            node.update_rule("r-api-cors", &bad)
                .expect_err("bad")
                .status_code(),
            Some(400)
        );
    }

    #[test]
    fn demo_rules_keep_a_blank_secret_matcher_on_save() {
        let node = &demo_nodes()[0].1;
        let mut gate = node
            .list_rules()
            .expect("rules")
            .into_iter()
            .find(|r| r.id == "r-beta-gate")
            .expect("gate");
        gate.name = "Renamed gate".into();
        node.update_rule("r-beta-gate", &gate).expect("kept");
        let secret = demo_beta_key();
        let stored = node
            .st()
            .rules
            .iter()
            .find(|r| r.id == "r-beta-gate")
            .cloned()
            .expect("gate");
        assert!(
            stored.matchers.headers[0].equals.as_deref() == Some(secret.as_str()),
            "stored secret changed"
        );
    }

    #[test]
    fn demo_sites_and_rules_use_the_list_shapes() {
        let node = &demo_nodes()[0].1;
        let api = node.get_site("api").expect("api").site;
        assert_eq!((api.path_regexes.len(), api.path_prefixes.len()), (1, 1));
        let rules = node.list_rules().expect("rules");
        let wp = rules.iter().find(|r| r.id == "r-wp-login").expect("wp");
        assert_eq!(wp.matchers.path_regexes.len(), 2);
        assert!(rules.iter().filter(|r| r.redirect.is_some()).count() >= 3);
    }

    #[test]
    fn the_demo_api_is_one_rust_endpoint_behind_a_path_pattern() {
        let node = &demo_nodes()[0].1;
        let api = node.get_site("api").expect("api").site;
        assert_eq!(api.kind, SiteKind::Api);
        assert_eq!(api.path_regexes, vec!["^/v1/(quote|price)$".to_string()]);
        let source = api.source.expect("source");
        assert_eq!(source.runtime.as_deref(), Some("rust"));
    }

    #[test]
    fn demo_facets_differ_by_node_and_leave_out_a_site_in_maintenance() {
        let q = cite_client::AnalyticsQuery::new().window("15m");
        let nodes = demo_nodes();
        let first = nodes[0].1.an_facets(&q).expect("facets");
        let second = nodes[1].1.an_facets(&q).expect("facets");
        assert_eq!(first.site[0].key, "shop");
        assert_eq!(second.site[0].key, "api");
        assert!(second.site.iter().all(|v| v.key != "docs"));
        assert!(first.site.iter().any(|v| v.key == "docs"));
        assert!(first.site[0].count > 0 && second.site[0].count > 0);
    }

    #[test]
    fn the_third_demo_node_is_configured_but_has_no_client() {
        let configured: Vec<String> = demo_config().nodes.into_iter().map(|n| n.name).collect();
        assert_eq!(configured.len(), 3);
        let live: Vec<String> = demo_nodes().into_iter().map(|(n, _)| n).collect();
        assert_eq!(live, vec!["edge-fra".to_string(), "edge-iad".to_string()]);
        let offline = demo_offline();
        assert_eq!(offline.len(), 1);
        assert!(configured.contains(&offline[0].0));
        assert!(!live.contains(&offline[0].0));
        assert!(!offline[0].1.is_empty());
    }

    #[test]
    fn demo_docs_site_shows_an_unhealthy_source_build_with_a_failed_deploy() {
        let node = &demo_nodes()[0].1;
        let detail = node.get_site("docs").expect("docs");
        let banner = crate::diagnose::banner(&detail.site, detail.live.as_ref()).expect("banner");
        let failure = banner.failure.expect("failure");
        assert!(
            failure
                .note
                .contains("did not pass health checks within 120s")
        );
        assert_eq!(failure.slot, Slot::Green);
        assert_eq!(banner.logs_slot, Slot::Green);
        let green = banner
            .slots
            .iter()
            .find(|s| s.slot == Slot::Green)
            .expect("green");
        assert_eq!(green.state, crate::diagnose::SlotState::Down);
        let source = detail.site.source.expect("source");
        assert_eq!(source.repo, "acme/docs");
        assert_eq!(source.runtime.as_deref(), Some("node"));
        let shop = node.get_site("shop").expect("shop");
        assert!(crate::diagnose::banner(&shop.site, shop.live.as_ref()).is_none());
    }

    #[test]
    fn demo_update_keeps_what_the_node_keeps() {
        let node = &demo_nodes()[0].1;
        let mut docs = node.get_site("docs").expect("docs").site;
        let (history, blue, active) = (docs.history.clone(), docs.blue.clone(), docs.active);
        docs.name = "Docs renamed".into();
        docs.history.clear();
        docs.blue.targets.clear();
        docs.active = docs.active.other();
        docs.source.as_mut().expect("source").branch = Some("release".into());
        let saved = node.update_site("docs", &docs).expect("update");
        assert_eq!(saved.name, "Docs renamed");
        assert_eq!(saved.history, history);
        assert_eq!(saved.blue, blue);
        assert_eq!(saved.active, active);
        assert_eq!(
            saved.source.expect("source").branch.as_deref(),
            Some("release")
        );
        let mut bad = node.get_site("docs").expect("docs").site;
        bad.hosts.clear();
        assert_eq!(
            node.update_site("docs", &bad)
                .expect_err("bad")
                .status_code(),
            Some(400)
        );
    }

    #[test]
    fn demo_redeploy_of_a_source_site_ignores_the_targets() {
        let node = &demo_nodes()[0].1;
        let before = node.get_site("docs").expect("docs").site;
        let idle = before.active.other();
        let req = crate::model::source_deploy_request(Some("rebuild".into()));
        let done = node.deploy("docs", &req).expect("deploy");
        assert_eq!(done.slot, idle);
        let after = node.get_site("docs").expect("docs").site;
        let slot = |s: &Site| match idle {
            Slot::Blue => s.blue.clone(),
            Slot::Green => s.green.clone(),
        };
        assert_eq!(slot(&after), slot(&before));
        assert!(slot(&after).targets.iter().all(|t| t.addr != "192.0.2.1:1"));
    }

    #[test]
    fn demo_zone_status_reports_a_secret_without_revealing_it() {
        let node = &demo_nodes()[0].1;
        let status = node.zone_secret("api").expect("status");
        assert!(status.configured && status.header == "X-Cite-Origin-Secret");
        assert!(status.created_at.is_some() && status.fingerprint.is_some());
        assert!(!format!("{status:?}").contains(demo_zone_secret(0, "api").as_str()));
        assert!(status.readable);
        let none = node.zone_secret("docs").expect("status");
        assert!(!none.configured && none.fingerprint.is_none());
        assert_eq!(
            node.zone_secret("nope").expect_err("site").status_code(),
            Some(404)
        );
    }

    #[test]
    fn demo_rotation_returns_a_new_secret_once() {
        let node = &demo_nodes()[0].1;
        let before = node.zone_secret("api").expect("status").fingerprint;
        let first = node.rotate_zone_secret("edge-fra", "api").expect("rotate");
        assert_eq!(first.secret().len(), 40);
        assert!(first.is_for("edge-fra", "api"));
        assert!(crate::zone::reveal_meta(&first).contains("edge-fra"));
        let after = node.zone_secret("api").expect("status").fingerprint;
        assert_ne!(before, after);
        assert_eq!(first.fingerprint, after);
        let second = node.rotate_zone_secret("edge-fra", "api").expect("rotate");
        assert!(first.secret() != second.secret(), "values match");
        assert!(!format!("{first:?}").contains(first.secret()));
    }

    #[test]
    fn demo_zone_locks_follow_the_site_access() {
        let node = &demo_nodes()[0].1;
        assert_eq!(
            node.rotate_zone_secret("n", "shop")
                .expect_err("no lock")
                .status_code(),
            Some(409)
        );
        let mut shop = node.get_site("shop").expect("shop").site;
        shop.access.zone_lock = true;
        assert_eq!(
            node.update_site("shop", &shop)
                .expect_err("needs cloudflare")
                .status_code(),
            Some(400)
        );
        shop.access.cloudflare_only = true;
        node.update_site("shop", &shop).expect("update");
        assert!(node.zone_secret("shop").expect("status").configured);
        assert!(node.rotate_zone_secret("n", "shop").is_ok());
        shop.access.zone_lock = false;
        node.update_site("shop", &shop).expect("update");
        assert!(!node.zone_secret("shop").expect("status").configured);
    }

    #[test]
    fn older_demo_node_has_no_zone_secret_routes() {
        let old = &demo_nodes()[1].1;
        assert_eq!(
            old.zone_secret("api").expect_err("old").status_code(),
            Some(404)
        );
        assert_eq!(
            old.rotate_zone_secret("n", "api")
                .expect_err("old")
                .status_code(),
            Some(404)
        );
    }

    #[test]
    fn iso_round_trips_through_the_model_parser() {
        let ms = 1_700_000_123_000;
        assert_eq!(crate::model::parse_rfc3339_ms(&iso(ms)), Some(ms));
    }
}
