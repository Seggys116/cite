// what the DNS page does: load, edit, provider and sync actions; rendering lives in the sibling files

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use cite_client::ClientError;
use cite_client::dns::plan::{
    ItemKind, Plan, PlanOptions, ProxyPolicy, SiteHost, ZoneInput, build_plan,
};
use cite_client::dns::{
    ApplyReport, Change, DnsClient, EDITABLE_TYPES, ProviderKind, Record, TTL_AUTO, Verified, Zone,
    check_credential, full_name, join_pair, normalize_name, relative_name, validate_record,
};
use cite_edge::model::Site;
use gpui::{Context, Entity};

use super::{Account, Editor, SyncData, SyncReport, Tab, ZoneEntry, ZonesData};
use crate::api::NodeHandle;
use crate::app::{Confirm, Console, Load, new_input};
use crate::config::{DesktopConfig, DnsConfig, DnsNodeAddr, DnsProviderMeta, DnsProxy};
use crate::demo_dns::DemoDns;
use crate::dnsapi::DnsHandle;
use crate::dnsstore::DnsCredentialStore;
use crate::theme::Tone;
use crate::ui::input::TextInput;

const MISSING_CREDENTIAL: &str =
    "The credential is missing from the keychain. Reconnect this provider.";
const NOT_CONNECTED: &str =
    "This zone's provider is not connected. Reconnect it on the Providers tab.";
const PARALLEL: usize = 8;
const NAMES_SHOWN: usize = 5;
const WARNINGS_SHOWN: usize = 3;
const MIN_DEFAULT_TTL: u32 = 30;
const MAX_DEFAULT_TTL: u32 = 86_400;
const TYPE_ORDER: [&str; 9] = [
    "A", "AAAA", "CNAME", "ALIAS", "MX", "TXT", "NS", "SRV", "CAA",
];
const BASE36: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

static ID_COUNTER: AtomicU64 = AtomicU64::new(0);

// one in-memory provider per demo account for the life of the process, so edits survive a reload.
static DEMO_ACCOUNTS: Mutex<BTreeMap<String, Arc<DemoDns>>> = Mutex::new(BTreeMap::new());

fn demo_account(id: &str, kind: ProviderKind) -> Arc<DemoDns> {
    let mut accounts = DEMO_ACCOUNTS.lock().unwrap_or_else(PoisonError::into_inner);
    accounts
        .entry(id.to_string())
        .or_insert_with(|| Arc::new(DemoDns::new(kind)))
        .clone()
}

pub fn visible_records<'a>(
    records: &'a [Record],
    filter: &str,
    type_filter: Option<&str>,
) -> Vec<&'a Record> {
    let needle = filter.trim().to_lowercase();
    records
        .iter()
        .filter(|r| type_filter.is_none_or(|t| r.rtype == t))
        .filter(|r| needle.is_empty() || record_matches(r, &needle))
        .collect()
}

fn record_matches(r: &Record, needle: &str) -> bool {
    [&r.name, &r.content, &r.comment, &r.rtype]
        .iter()
        .any(|field| field.to_lowercase().contains(needle))
        || r.tags.iter().any(|tag| tag.to_lowercase().contains(needle))
}

pub fn record_types(records: &[Record]) -> Vec<String> {
    let present: BTreeSet<&str> = records.iter().map(|r| r.rtype.as_str()).collect();
    let mut out: Vec<String> = TYPE_ORDER
        .iter()
        .filter(|t| present.contains(*t))
        .map(|t| (*t).to_string())
        .collect();
    out.extend(
        present
            .iter()
            .filter(|t| !TYPE_ORDER.contains(*t))
            .map(|t| (*t).to_string()),
    );
    out
}

pub fn short_name(full: &str, zone: &str) -> String {
    relative_name(full, zone)
}

// empty or "auto" is the provider's automatic TTL; anything else is seconds within the provider's range.
pub fn parse_ttl(text: &str, kind: ProviderKind) -> Result<u32, String> {
    let caps = kind.capabilities();
    parse_ttl_range(text, caps.min_ttl, caps.max_ttl)
}

fn parse_ttl_range(text: &str, min: u32, max: u32) -> Result<u32, String> {
    let text = text.trim();
    if text.is_empty() || text.eq_ignore_ascii_case("auto") {
        return Ok(TTL_AUTO);
    }
    let bad = || format!("The TTL must be auto or a whole number of seconds from {min} to {max}.");
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    text.parse::<u32>()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(bad)
}

// default TTL for proposed records, which the config keeps between 30 seconds and a day
fn parse_plan_ttl(text: &str) -> Result<u32, String> {
    parse_ttl_range(text, MIN_DEFAULT_TTL, MAX_DEFAULT_TTL)
}

fn ttl_text(ttl: u32) -> String {
    if ttl == TTL_AUTO {
        "auto".into()
    } else {
        ttl.to_string()
    }
}

fn editor_ttl_text(ttl: u32) -> String {
    if ttl == TTL_AUTO {
        String::new()
    } else {
        ttl.to_string()
    }
}

fn proxy_type(rtype: &str) -> bool {
    matches!(rtype, "A" | "AAAA" | "CNAME")
}

pub struct EditorFields<'a> {
    pub kind: ProviderKind,
    pub zone: &'a str,
    pub max_comment: Option<usize>,
    pub rtype: &'a str,
    pub proxied: bool,
    pub name: &'a str,
    pub content: &'a str,
    pub priority: &'a str,
    pub ttl: &'a str,
    pub comment: &'a str,
    pub tags: &'a str,
}

pub fn editor_record(original: Option<&Record>, f: &EditorFields) -> Result<Record, String> {
    let caps = f.kind.capabilities();
    let rtype = f.rtype.trim().to_ascii_uppercase();
    if !EDITABLE_TYPES.contains(&rtype.as_str()) {
        return Err(format!(
            "{rtype} records cannot be created or changed here."
        ));
    }
    let content = f.content.trim().to_string();
    if content.is_empty() {
        return Err("Enter the value of the record.".into());
    }
    let priority = if matches!(rtype.as_str(), "MX" | "SRV") {
        Some(parse_priority(f.priority, &rtype)?)
    } else {
        None
    };
    let proxied = f.proxied && caps.proxy && proxy_type(&rtype);
    let ttl = if proxied {
        TTL_AUTO
    } else {
        parse_ttl(f.ttl, f.kind)?
    };
    let comment = f.comment.trim().to_string();
    if let Some(max) = f.max_comment {
        let used = comment.chars().count();
        if used > max {
            return Err(format!(
                "A comment can be at most {max} characters here; this one is {used}."
            ));
        }
    }
    let tags: Vec<String> = f
        .tags
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    let proxiable = match original {
        Some(o) if o.rtype == rtype => o.proxiable,
        _ => caps.proxy && proxy_type(&rtype),
    };
    Ok(Record {
        id: original.map(|o| o.id.clone()).unwrap_or_default(),
        name: full_name(f.name, f.zone),
        rtype,
        content,
        ttl,
        priority,
        proxied,
        proxiable,
        comment,
        tags,
    })
}

fn parse_priority(text: &str, rtype: &str) -> Result<u16, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("{rtype} records need a priority from 0 to 65535."));
    }
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("The priority must be a whole number from 0 to 65535.".into());
    }
    text.parse::<u16>()
        .map_err(|_| "The priority must be a whole number from 0 to 65535.".to_string())
}

fn build_credential(kind: ProviderKind, key: &str, secret: &str) -> String {
    if kind.credential_is_pair() {
        join_pair(key, secret)
    } else {
        key.trim().to_string()
    }
}

fn credential_placeholders(kind: ProviderKind) -> (&'static str, &'static str) {
    if kind.credential_is_pair() {
        ("Paste the API key", "Secret API key")
    } else {
        ("Paste the token", "Secret key")
    }
}

fn provider_id(
    kind: ProviderKind,
    nanos: u128,
    counter: u64,
    taken: impl Fn(&str) -> bool,
) -> String {
    let mut counter = counter;
    loop {
        let id = format!("{}-{}", kind.slug(), id_suffix(nanos, counter));
        if !taken(&id) {
            return id;
        }
        counter = counter.wrapping_add(1);
    }
}

// eight base 36 characters from a splitmix64 step over the time and a counter.
fn id_suffix(nanos: u128, counter: u64) -> String {
    let mut x =
        (nanos as u64) ^ ((nanos >> 64) as u64) ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    let mut n = x % 36u64.pow(8);
    let mut out = ['0'; 8];
    for slot in out.iter_mut().rev() {
        *slot = BASE36[(n % 36) as usize] as char;
        n /= 36;
    }
    out.iter().collect()
}

fn probe_provider(dns: &DnsConfig, meta: &DnsProviderMeta) -> Result<(), String> {
    dns.clone()
        .add_provider(meta.clone())
        .map_err(|e| e.to_string())
}

// the keychain write comes first, and a config that cannot be saved takes the credential out again
fn store_provider(
    store: &dyn DnsCredentialStore,
    config: &mut DesktopConfig,
    path: &Path,
    meta: DnsProviderMeta,
    credential: &str,
) -> Result<(), String> {
    let mut next = config.dns.clone();
    next.add_provider(meta.clone()).map_err(|e| e.to_string())?;
    store
        .set(&meta.id, credential)
        .map_err(|e| format!("Could not store the credential in the keychain: {e}"))?;
    let previous = std::mem::replace(&mut config.dns, next);
    if let Err(e) = config.save(path) {
        config.dns = previous;
        let _ = store.delete(&meta.id);
        return Err(format!("Could not save the config: {e}"));
    }
    Ok(())
}

fn proxy_policy(proxy: DnsProxy) -> ProxyPolicy {
    match proxy {
        DnsProxy::Follow => ProxyPolicy::Follow,
        DnsProxy::Always => ProxyPolicy::Always,
        DnsProxy::Never => ProxyPolicy::Never,
    }
}

fn make_plan(
    config: &DnsConfig,
    hosts: &[SiteHost],
    zones: &[ZoneEntry],
    records: &[Vec<Record>],
) -> Plan {
    let inputs: Vec<ZoneInput> = zones
        .iter()
        .zip(records)
        .map(|(entry, recs)| ZoneInput {
            key: entry.key(),
            kind: entry.kind,
            zone: &entry.zone,
            records: recs,
        })
        .collect();
    build_plan(
        hosts,
        &config.node_addresses(),
        &inputs,
        &PlanOptions {
            proxy: proxy_policy(config.proxy),
            ttl: config.ttl,
        },
    )
}

fn site_hosts(node: &str, sites: &[Site]) -> Vec<SiteHost> {
    sites
        .iter()
        .flat_map(|site| {
            site.hosts.iter().map(move |host| SiteHost {
                host: host.clone(),
                site_id: site.id.clone(),
                node: node.to_string(),
                cloudflare_only: site.access.cloudflare_only,
            })
        })
        .collect()
}

fn distinct_hosts(hosts: &[SiteHost]) -> usize {
    hosts
        .iter()
        .map(|h| normalize_name(&h.host))
        .filter(|h| !h.is_empty())
        .collect::<BTreeSet<_>>()
        .len()
}

// the ticked changes with their zone, one group per zone in the order the plan first names it.
fn group_ticked(plan: &Plan, ticked: &BTreeSet<usize>) -> Vec<(String, Vec<Change>)> {
    let mut groups: Vec<(String, Vec<Change>)> = Vec::new();
    for index in ticked {
        let Some(item) = plan.items.get(*index) else {
            continue;
        };
        let Some(change) = &item.change else { continue };
        if item.zone_key.is_empty() {
            continue;
        }
        match groups.iter_mut().find(|(key, _)| *key == item.zone_key) {
            Some((_, changes)) => changes.push(change.clone()),
            None => groups.push((item.zone_key.clone(), vec![change.clone()])),
        }
    }
    groups
}

fn count_changes(groups: &[(String, Vec<Change>)]) -> (usize, usize, usize) {
    let (mut creates, mut updates, mut deletes) = (0, 0, 0);
    for (_, changes) in groups {
        for change in changes {
            match change {
                Change::Create(_) => creates += 1,
                Change::Update { .. } => updates += 1,
                Change::Delete(_) => deletes += 1,
            }
        }
    }
    (creates, updates, deletes)
}

fn records_word(n: usize) -> &'static str {
    if n == 1 { "record" } else { "records" }
}

fn join_words(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [head @ .., last] => format!("{} and {last}", head.join(", ")),
    }
}

fn apply_message(creates: usize, updates: usize, deletes: usize, zones: &[String]) -> String {
    let mut parts = Vec::new();
    if creates > 0 {
        parts.push(format!("create {creates} {}", records_word(creates)));
    }
    if updates > 0 {
        parts.push(format!("update {updates} {}", records_word(updates)));
    }
    if deletes > 0 {
        parts.push(format!("delete {deletes} {}", records_word(deletes)));
    }
    let mut text = format!("This will {} in {}.", join_words(&parts), name_list(zones));
    if deletes > 0 {
        text.push_str(" Deleted records are removed at the provider and cannot be restored here.");
    }
    text
}

// up to five names, then how many more there are
fn name_list(names: &[String]) -> String {
    if names.len() <= NAMES_SHOWN {
        names.join(", ")
    } else {
        format!(
            "{} and {} more",
            names[..NAMES_SHOWN].join(", "),
            names.len() - NAMES_SHOWN
        )
    }
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!("{}...", text.chars().take(max).collect::<String>())
    }
}

fn record_label(r: &Record, zone: &str) -> String {
    format!("{} {}", r.rtype, short_name(&r.name, zone))
}

fn change_summary(applied: usize, failed: &[(String, String)], skipped: usize) -> String {
    let mut parts = vec![format!("{applied} changed")];
    if !failed.is_empty() {
        parts.push(format!("{} failed", failed.len()));
    }
    if skipped > 0 {
        parts.push(format!("{skipped} skipped"));
    }
    let mut text = parts.join(", ");
    if let Some((_, reason)) = failed.first() {
        text.push_str(&format!(". First failure: {reason}"));
    }
    text
}

// a single failed change reads best as its own reason
fn failure_text(applied: usize, failed: &[(String, String)]) -> String {
    match failed {
        [(_, reason)] if applied == 0 => reason.clone(),
        _ => change_summary(applied, failed, 0),
    }
}

fn report_tone(applied: usize, failed: usize) -> Tone {
    if failed == 0 {
        Tone::Ok
    } else if applied > 0 {
        Tone::Warn
    } else {
        Tone::Bad
    }
}

fn merge_reports(runs: Vec<(String, Result<ApplyReport, String>)>) -> SyncReport {
    let mut out = SyncReport {
        applied: 0,
        failed: Vec::new(),
        warnings: Vec::new(),
    };
    for (zone, run) in runs {
        match run {
            Ok(report) => {
                out.applied += report.applied;
                out.failed.extend(
                    report
                        .failed
                        .into_iter()
                        .map(|(what, why)| (format!("{zone}: {what}"), why)),
                );
                for warning in report.warnings {
                    if !out.warnings.contains(&warning) {
                        out.warnings.push(warning);
                    }
                }
            }
            Err(why) => out.failed.push((zone, why)),
        }
    }
    out
}

// the same checks the provider client runs, done first so nothing is sent when one change is bad
fn check_changes(kind: ProviderKind, changes: &[Change]) -> Result<(), String> {
    for change in changes {
        let record = match change {
            Change::Create(r) | Change::Delete(r) => r,
            Change::Update { after, .. } => after,
        };
        validate_record(kind, record).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn proxy_changes(kind: ProviderKind, picked: &[Record], on: bool) -> (Vec<Change>, usize) {
    let can = kind.capabilities().proxy;
    let mut changes = Vec::new();
    let mut skipped = 0;
    for r in picked {
        if r.proxied == on {
            continue;
        }
        if !(can && r.editable() && r.proxy_type() && r.proxiable) {
            skipped += 1;
            continue;
        }
        let mut after = r.clone();
        after.proxied = on;
        if on {
            after.ttl = TTL_AUTO;
        }
        changes.push(Change::Update {
            before: r.clone(),
            after,
        });
    }
    (changes, skipped)
}

// a proxied record keeps its automatic TTL, so it is skipped
fn ttl_changes(picked: &[Record], ttl: u32) -> (Vec<Change>, usize) {
    let mut changes = Vec::new();
    let mut skipped = 0;
    for r in picked {
        if !r.editable() || r.proxied {
            skipped += 1;
            continue;
        }
        if r.ttl == ttl {
            continue;
        }
        let mut after = r.clone();
        after.ttl = ttl;
        changes.push(Change::Update {
            before: r.clone(),
            after,
        });
    }
    (changes, skipped)
}

fn comment_changes(picked: &[Record], comment: &str) -> (Vec<Change>, usize) {
    let mut changes = Vec::new();
    let mut skipped = 0;
    for r in picked {
        if !r.editable() {
            skipped += 1;
            continue;
        }
        if r.comment == comment {
            continue;
        }
        let mut after = r.clone();
        after.comment = comment.to_string();
        changes.push(Change::Update {
            before: r.clone(),
            after,
        });
    }
    (changes, skipped)
}

// runs the jobs on the io runtime, at most PARALLEL at once, and returns their results in job order
async fn run_all<T, F>(jobs: Vec<F>) -> Vec<Result<T, String>>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let mut out = Vec::with_capacity(jobs.len());
    let mut pending = jobs.into_iter();
    loop {
        let batch: Vec<_> = pending.by_ref().take(PARALLEL).map(tokio::spawn).collect();
        if batch.is_empty() {
            return out;
        }
        for task in batch {
            out.push(
                task.await
                    .map_err(|e| format!("A background request stopped: {e}")),
            );
        }
    }
}

struct ZoneJob {
    id: String,
    label: String,
    kind: ProviderKind,
}

async fn list_all_zones(handles: Vec<DnsHandle>) -> Vec<Result<Vec<Zone>, String>> {
    let jobs: Vec<_> = handles
        .into_iter()
        .map(|handle| async move { handle.list_zones().await.map_err(|e| e.to_string()) })
        .collect();
    run_all(jobs)
        .await
        .into_iter()
        .map(|r| r.and_then(|inner| inner))
        .collect()
}

fn zones_data(
    jobs: &[ZoneJob],
    rows: Vec<Result<Vec<Zone>, String>>,
    mut failed: BTreeMap<String, String>,
) -> ZonesData {
    let mut entries = Vec::new();
    for (job, row) in jobs.iter().zip(rows) {
        match row {
            Ok(zones) => entries.extend(zones.into_iter().map(|zone| ZoneEntry {
                account: job.id.clone(),
                kind: job.kind,
                provider_label: job.label.clone(),
                zone,
            })),
            Err(why) => {
                failed.insert(job.id.clone(), why);
            }
        }
    }
    ZonesData { entries, failed }
}

struct ScanAccount {
    id: String,
    label: String,
    kind: ProviderKind,
    handle: DnsHandle,
}

struct Scan {
    zones: Vec<ZoneEntry>,
    // the records of each zone, by position in `zones`
    records: Vec<Vec<Record>>,
    hosts: Vec<SiteHost>,
    failed_nodes: Vec<(String, String)>,
    // zones or accounts that could not be read, as sentences for a toast
    notes: Vec<String>,
}

async fn scan_zones(accounts: Vec<ScanAccount>) -> (Vec<ZoneEntry>, Vec<Vec<Record>>, Vec<String>) {
    let mut notes = Vec::new();
    let listings: Vec<_> = accounts
        .iter()
        .map(|a| {
            let handle = a.handle.clone();
            async move { handle.list_zones().await.map_err(|e| e.to_string()) }
        })
        .collect();
    let listed = run_all(listings).await;
    let mut found: Vec<(ZoneEntry, DnsHandle)> = Vec::new();
    for (account, row) in accounts.iter().zip(listed) {
        match row.and_then(|inner| inner) {
            Ok(zones) => found.extend(zones.into_iter().map(|zone| {
                let entry = ZoneEntry {
                    account: account.id.clone(),
                    kind: account.kind,
                    provider_label: account.label.clone(),
                    zone,
                };
                (entry, account.handle.clone())
            })),
            Err(why) => notes.push(format!(
                "Could not list the zones of {}: {why}",
                account.label
            )),
        }
    }
    let reads: Vec<_> = found
        .iter()
        .map(|(entry, handle)| {
            let (handle, zone) = (handle.clone(), entry.zone.clone());
            async move { handle.list_records(&zone).await.map_err(|e| e.to_string()) }
        })
        .collect();
    let read = run_all(reads).await;
    let mut zones = Vec::new();
    let mut records = Vec::new();
    for ((entry, _), row) in found.into_iter().zip(read) {
        match row.and_then(|inner| inner) {
            Ok(recs) => {
                zones.push(entry);
                records.push(recs);
            }
            Err(why) => notes.push(format!(
                "Could not read the records of {}: {why}",
                entry.zone.name
            )),
        }
    }
    (zones, records, notes)
}

async fn scan_nodes(nodes: Vec<(String, NodeHandle)>) -> (Vec<SiteHost>, Vec<(String, String)>) {
    let jobs: Vec<_> = nodes
        .iter()
        .map(|(_, handle)| {
            let handle = handle.clone();
            async move { handle.list_sites().await.map_err(|e| e.to_string()) }
        })
        .collect();
    let listed = run_all(jobs).await;
    let mut hosts = Vec::new();
    let mut failed = Vec::new();
    for ((name, _), row) in nodes.iter().zip(listed) {
        match row.and_then(|inner| inner) {
            Ok(sites) => hosts.extend(site_hosts(name, &sites)),
            Err(why) => failed.push((name.clone(), why)),
        }
    }
    (hosts, failed)
}

async fn scan(accounts: Vec<ScanAccount>, nodes: Vec<(String, NodeHandle)>) -> Scan {
    let ((zones, records, notes), (hosts, failed_nodes)) =
        tokio::join!(scan_zones(accounts), scan_nodes(nodes));
    Scan {
        zones,
        records,
        hosts,
        failed_nodes,
        notes,
    }
}

fn typed(input: &Entity<TextInput>, cx: &Context<Console>) -> String {
    input.read(cx).text().trim().to_string()
}

// only touches the input when the text differs, so a reload does not repaint or move the cursor.
fn fill(input: &Entity<TextInput>, text: &str, cx: &mut Context<Console>) {
    if input.read(cx).text() != text {
        input.update(cx, |i, cx| i.set_text(text, cx));
    }
}

fn clear(input: &Entity<TextInput>, cx: &mut Context<Console>) {
    fill(input, "", cx);
}

impl Console {
    pub fn load_dns(&mut self, cx: &mut Context<Self>) {
        let accounts: Vec<Account> = self
            .config
            .dns
            .providers
            .iter()
            .filter_map(|meta| self.act_build_account(meta))
            .collect();
        self.dns.accounts = accounts;
        self.act_sync_forms(cx);
        self.act_load_zones(cx);
        if self.dns.shown_tab() == Tab::Sync {
            self.act_sync_scan(false, cx);
        } else {
            self.act_invalidate_sync();
        }
        cx.notify();
    }

    pub fn dns_reload(&mut self, cx: &mut Context<Self>) {
        self.load_dns(cx);
    }

    // runs on every view change, so it only touches what holds something
    pub fn dns_leave(&mut self, cx: &mut Context<Self>) {
        clear(&self.dns.form.key, cx);
        clear(&self.dns.form.secret, cx);
        self.dns.form.result = None;
        self.dns.editor = None;
        self.dns.error = None;
        self.dns.picked.clear();
    }

    pub fn dns_select_tab(&mut self, tab: Tab, cx: &mut Context<Self>) {
        self.dns.tab = tab;
        self.dns.error = None;
        match tab {
            Tab::Records => {
                if self.dns.zone.is_none() {
                    self.dns.zone = self.act_first_zone();
                }
                if let Some(key) = self.dns.zone.clone() {
                    self.dns_load_records(key, cx);
                }
            }
            Tab::Sync => {
                if matches!(self.dns.sync.load, Load::Idle | Load::Failed(_)) {
                    self.dns_sync_load(cx);
                }
            }
            Tab::Zones | Tab::Providers => {}
        }
        cx.notify();
    }

    pub fn dns_open_zone(&mut self, key: String, cx: &mut Context<Self>) {
        self.dns.zone = Some(key.clone());
        self.dns.tab = Tab::Records;
        self.dns.picked.clear();
        self.dns.type_filter = None;
        self.dns.editor = None;
        self.dns.error = None;
        clear(&self.dns.filter, cx);
        self.dns_load_records(key, cx);
        cx.notify();
    }

    pub fn dns_load_records(&mut self, key: String, cx: &mut Context<Self>) {
        let Some((entry, handle)) = self.act_zone_target(&key) else {
            self.dns
                .records
                .insert(key, Load::Failed(NOT_CONNECTED.to_string()));
            cx.notify();
            return;
        };
        if !matches!(self.dns.records.get(&key), Some(Load::Ready(_))) {
            self.dns.records.insert(key.clone(), Load::Loading);
        }
        let seq = self.dns.record_seq.issue();
        let zone = entry.zone;
        self.fetch(
            cx,
            async move { handle.list_records(&zone).await },
            move |this, res, cx| {
                // only the newest answer for the zone on screen counts; others are keyed by zone
                let open = this.dns.zone.as_deref() == Some(key.as_str());
                if open && !this.dns.record_seq.accept(seq) {
                    return;
                }
                match res {
                    Ok(records) => {
                        if open {
                            this.dns
                                .picked
                                .retain(|id| records.iter().any(|r| &r.id == id));
                        }
                        this.dns.records.insert(key, Load::Ready(records));
                    }
                    Err(e) => {
                        let kept = matches!(this.dns.records.get(&key), Some(Load::Ready(_)));
                        if !kept {
                            this.dns.records.insert(key, Load::Failed(e.to_string()));
                        } else if open {
                            this.dns.error = Some(e.to_string());
                        }
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    fn act_build_account(&self, meta: &DnsProviderMeta) -> Option<Account> {
        let kind = ProviderKind::parse(&meta.kind)?;
        let (handle, problem) = if self.demo {
            (Some(DnsHandle::Demo(demo_account(&meta.id, kind))), None)
        } else {
            match self.dns_creds.get(&meta.id) {
                Ok(Some(mut credential)) => {
                    let built = DnsClient::new(kind, &credential);
                    crate::certs::wipe(&mut credential);
                    match built {
                        Ok(client) => (Some(DnsHandle::Live(client)), None),
                        Err(e) => (None, Some(e.to_string())),
                    }
                }
                Ok(None) => (None, Some(MISSING_CREDENTIAL.to_string())),
                Err(e) => (
                    None,
                    Some(format!(
                        "Could not read the credential from the keychain: {e}"
                    )),
                ),
            }
        };
        Some(Account {
            meta: meta.clone(),
            kind,
            handle,
            problem,
        })
    }

    fn act_sync_forms(&mut self, cx: &mut Context<Self>) {
        let names: Vec<String> = self.config.nodes.iter().map(|n| n.name.clone()).collect();
        self.dns.addrs.retain(|name, _| names.contains(name));
        for name in &names {
            if !self.dns.addrs.contains_key(name) {
                let form = super::NodeForm {
                    ipv4: new_input(cx, "203.0.113.10", |i| i.mono()),
                    ipv6: new_input(cx, "2001:db8::10", |i| i.mono()),
                    cname: new_input(cx, "edge.example.com", |i| i.mono()),
                };
                self.dns.addrs.insert(name.clone(), form);
            }
            let addr = self.config.dns.nodes.get(name).cloned().unwrap_or_else(|| {
                self.config
                    .node(name)
                    .and_then(|n| suggested_address(&n.url))
                    .unwrap_or_default()
            });
            if let Some(form) = self.dns.addrs.get(name) {
                fill(&form.ipv4, addr.ipv4.as_deref().unwrap_or(""), cx);
                fill(&form.ipv6, addr.ipv6.as_deref().unwrap_or(""), cx);
                fill(&form.cname, addr.cname.as_deref().unwrap_or(""), cx);
            }
        }
        fill(&self.dns.ttl_input, &ttl_text(self.config.dns.ttl), cx);
    }

    fn act_load_zones(&mut self, cx: &mut Context<Self>) {
        let mut failed = BTreeMap::new();
        let mut jobs = Vec::new();
        let mut handles = Vec::new();
        for account in &self.dns.accounts {
            match &account.handle {
                Some(handle) => {
                    jobs.push(ZoneJob {
                        id: account.meta.id.clone(),
                        label: account.meta.label.clone(),
                        kind: account.kind,
                    });
                    handles.push(handle.clone());
                }
                None => {
                    let why = account
                        .problem
                        .clone()
                        .unwrap_or_else(|| "This provider is not connected.".to_string());
                    failed.insert(account.meta.id.clone(), why);
                }
            }
        }
        let seq = self.dns.zone_seq.issue();
        if jobs.is_empty() {
            self.dns.zone_seq.accept(seq);
            self.act_apply_zones(
                ZonesData {
                    entries: Vec::new(),
                    failed,
                },
                cx,
            );
            return;
        }
        if !matches!(self.dns.zones, Load::Ready(_)) {
            self.dns.zones = Load::Loading;
        }
        self.fetch(
            cx,
            async move { Ok::<_, ClientError>(list_all_zones(handles).await) },
            move |this, res, cx| {
                if !this.dns.zone_seq.accept(seq) {
                    return;
                }
                match res {
                    Ok(rows) => this.act_apply_zones(zones_data(&jobs, rows, failed), cx),
                    Err(e) => this.dns.zones = Load::Failed(e.to_string()),
                }
                cx.notify();
            },
        );
    }

    fn act_apply_zones(&mut self, data: ZonesData, cx: &mut Context<Self>) {
        self.dns.records.retain(|key, _| data.entry(key).is_some());
        if let Some(key) = self.dns.zone.clone()
            && data.entry(&key).is_none()
        {
            self.dns.zone = None;
            self.dns.picked.clear();
            self.dns.editor = None;
        }
        self.dns.zones = Load::Ready(data);
        if self.dns.shown_tab() == Tab::Records && self.dns.zone.is_none() {
            self.dns.zone = self.act_first_zone();
        }
        if self.dns.shown_tab() == Tab::Records
            && let Some(key) = self.dns.zone.clone()
        {
            self.dns_load_records(key, cx);
        }
        cx.notify();
    }

    fn act_first_zone(&self) -> Option<String> {
        self.dns.zones.ready()?.entries.first().map(ZoneEntry::key)
    }

    fn act_zone_target(&self, key: &str) -> Option<(ZoneEntry, DnsHandle)> {
        let entry = self.dns.zones.ready()?.entry(key)?.clone();
        let handle = self.dns.account(&entry.account)?.handle.clone()?;
        Some((entry, handle))
    }

    fn act_zone_name(&self, key: &str) -> String {
        self.dns
            .zones
            .ready()
            .and_then(|z| z.entry(key))
            .map(|e| e.zone.name.clone())
            .unwrap_or_default()
    }

    fn act_persist(&self) -> Result<(), String> {
        if self.demo {
            return Ok(());
        }
        self.config
            .save(&self.config_path)
            .map_err(|e| e.to_string())
    }

    fn act_warn(&mut self, warnings: &[String]) {
        for warning in warnings.iter().take(WARNINGS_SHOWN) {
            self.say(warning.clone(), Tone::Warn);
        }
    }

    pub fn dns_toggle_pick(&mut self, id: String, cx: &mut Context<Self>) {
        if !self.dns.picked.remove(&id) {
            self.dns.picked.insert(id);
        }
        cx.notify();
    }

    pub fn dns_pick_all(&mut self, ids: Vec<String>, cx: &mut Context<Self>) {
        self.dns.picked = ids.into_iter().collect();
        cx.notify();
    }

    pub fn dns_clear_picks(&mut self, cx: &mut Context<Self>) {
        self.dns.picked.clear();
        cx.notify();
    }

    pub fn dns_set_type_filter(&mut self, filter: Option<String>, cx: &mut Context<Self>) {
        self.dns.type_filter = filter;
        cx.notify();
    }

    pub fn dns_new_record(&mut self, cx: &mut Context<Self>) {
        let Some(key) = self.dns.zone.clone() else {
            return;
        };
        for input in [
            &self.dns.ed_name,
            &self.dns.ed_content,
            &self.dns.ed_ttl,
            &self.dns.ed_priority,
            &self.dns.ed_comment,
            &self.dns.ed_tags,
        ] {
            clear(input, cx);
        }
        self.dns.error = None;
        self.dns.editor = Some(Editor {
            zone_key: key,
            original: None,
            rtype: "A".to_string(),
            proxied: false,
        });
        cx.notify();
    }

    pub fn dns_edit_record(&mut self, rec: Record, cx: &mut Context<Self>) {
        let Some(key) = self.dns.zone.clone() else {
            return;
        };
        if !rec.editable() {
            self.dns.error = Some(format!("{} records are read only here", rec.rtype));
            cx.notify();
            return;
        }
        let zone = self.act_zone_name(&key);
        fill(&self.dns.ed_name, &short_name(&rec.name, &zone), cx);
        fill(&self.dns.ed_content, &rec.content, cx);
        fill(&self.dns.ed_ttl, &editor_ttl_text(rec.ttl), cx);
        let priority = rec.priority.map(|p| p.to_string()).unwrap_or_default();
        fill(&self.dns.ed_priority, &priority, cx);
        fill(&self.dns.ed_comment, &rec.comment, cx);
        fill(&self.dns.ed_tags, &rec.tags.join(", "), cx);
        self.dns.error = None;
        self.dns.editor = Some(Editor {
            zone_key: key,
            rtype: rec.rtype.clone(),
            proxied: rec.proxied,
            original: Some(rec),
        });
        cx.notify();
    }

    pub fn dns_close_editor(&mut self, cx: &mut Context<Self>) {
        self.dns.editor = None;
        self.dns.error = None;
        cx.notify();
    }

    pub fn dns_editor_type(&mut self, rtype: String, cx: &mut Context<Self>) {
        let Some(editor) = &mut self.dns.editor else {
            return;
        };
        if !proxy_type(&rtype) {
            editor.proxied = false;
        }
        editor.rtype = rtype;
        cx.notify();
    }

    pub fn dns_editor_proxy(&mut self, on: bool, cx: &mut Context<Self>) {
        let allowed = self
            .dns
            .editor
            .as_ref()
            .and_then(|e| self.dns.zones.ready()?.entry(&e.zone_key))
            .is_some_and(|entry| entry.kind.capabilities().proxy);
        let Some(editor) = &mut self.dns.editor else {
            return;
        };
        editor.proxied = on && allowed && proxy_type(&editor.rtype);
        if editor.proxied {
            clear(&self.dns.ed_ttl, cx);
        }
        cx.notify();
    }

    pub fn dns_save_editor(&mut self, cx: &mut Context<Self>) {
        if self.dns.busy {
            return;
        }
        let Some(editor) = &self.dns.editor else {
            return;
        };
        let key = editor.zone_key.clone();
        let original = editor.original.clone();
        let rtype = editor.rtype.clone();
        let proxied = editor.proxied;
        let Some((entry, _)) = self.act_zone_target(&key) else {
            self.dns.error = Some(NOT_CONNECTED.to_string());
            cx.notify();
            return;
        };
        let (name, content, priority) = (
            typed(&self.dns.ed_name, cx),
            typed(&self.dns.ed_content, cx),
            typed(&self.dns.ed_priority, cx),
        );
        let (ttl, comment, tags) = (
            typed(&self.dns.ed_ttl, cx),
            typed(&self.dns.ed_comment, cx),
            typed(&self.dns.ed_tags, cx),
        );
        let fields = EditorFields {
            kind: entry.kind,
            zone: &entry.zone.name,
            max_comment: entry.zone.max_comment(entry.kind),
            rtype: &rtype,
            proxied,
            name: &name,
            content: &content,
            priority: &priority,
            ttl: &ttl,
            comment: &comment,
            tags: &tags,
        };
        let built = editor_record(original.as_ref(), &fields).and_then(|record| {
            validate_record(entry.kind, &record)
                .map(|()| record)
                .map_err(|e| e.to_string())
        });
        let record = match built {
            Ok(record) => record,
            Err(e) => {
                self.dns.error = Some(e);
                cx.notify();
                return;
            }
        };
        let shown = short_name(&record.name, &entry.zone.name);
        let created = original.is_none();
        let change = match original {
            Some(before) => {
                if before.same_settings(&record) {
                    self.say("Nothing changed", Tone::Muted);
                    self.dns_close_editor(cx);
                    return;
                }
                Change::Update {
                    before,
                    after: record,
                }
            }
            None => Change::Create(record),
        };
        self.act_run_changes(key, vec![change], cx, move |this, report, _| {
            if report.ok() {
                let verb = if created { "Created" } else { "Saved" };
                this.say(format!("{verb} {shown}"), Tone::Ok);
                this.dns.editor = None;
            }
        });
    }

    // the one path every record write takes: checked first, sent in a single call, then the zone is read again
    fn act_run_changes(
        &mut self,
        key: String,
        changes: Vec<Change>,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, &ApplyReport, &mut Context<Self>) + 'static,
    ) {
        if self.dns.busy {
            return;
        }
        let Some((entry, handle)) = self.act_zone_target(&key) else {
            self.dns.error = Some(NOT_CONNECTED.to_string());
            cx.notify();
            return;
        };
        if let Err(e) = check_changes(entry.kind, &changes) {
            self.dns.error = Some(e);
            cx.notify();
            return;
        }
        self.dns.busy = true;
        self.dns.error = None;
        let zone = entry.zone;
        self.fetch(
            cx,
            async move { handle.apply(&zone, &changes).await },
            move |this, res, cx| {
                this.dns.busy = false;
                match res {
                    Ok(report) => {
                        this.dns.error =
                            (!report.ok()).then(|| failure_text(report.applied, &report.failed));
                        this.act_warn(&report.warnings);
                        this.dns_load_records(key, cx);
                        done(this, &report, cx);
                    }
                    Err(e) => this.dns.error = Some(e.to_string()),
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    fn act_report_toast(&mut self, done: &str, report: &ApplyReport, skipped: usize) {
        let text = if report.ok() && skipped == 0 {
            format!("{done} {} {}", report.applied, records_word(report.applied))
        } else {
            change_summary(report.applied, &report.failed, skipped)
        };
        self.say(text, report_tone(report.applied, report.failed.len()));
    }

    pub fn dns_delete_record(&mut self, rec: Record, cx: &mut Context<Self>) {
        let Some(key) = self.dns.zone.clone() else {
            return;
        };
        if !rec.editable() {
            self.dns.error = Some(format!("{} records are read only here", rec.rtype));
            cx.notify();
            return;
        }
        let zone = self.act_zone_name(&key);
        self.ask(Confirm {
            title: "Delete record".into(),
            message: format!(
                "Delete {} ({})? It is removed at the provider and cannot be restored here.",
                record_label(&rec, &zone),
                clip(&rec.content, 60)
            ),
            label: "Delete".into(),
            danger: true,
            action: Box::new(move |this, cx| this.act_delete(key, vec![rec], 0, cx)),
        });
        cx.notify();
    }

    pub fn dns_delete_picked(&mut self, cx: &mut Context<Self>) {
        let Some((key, _, picked)) = self.act_picked(cx) else {
            return;
        };
        let (deletable, other): (Vec<Record>, Vec<Record>) =
            picked.into_iter().partition(Record::editable);
        if deletable.is_empty() {
            self.dns.error = Some("None of the ticked records can be deleted here.".to_string());
            cx.notify();
            return;
        }
        let zone = self.act_zone_name(&key);
        let names: Vec<String> = deletable.iter().map(|r| record_label(r, &zone)).collect();
        let skipped = other.len();
        let mut message = format!(
            "Delete {} {} from {zone}: {}?",
            deletable.len(),
            records_word(deletable.len()),
            name_list(&names)
        );
        if skipped > 0 {
            message.push_str(&format!(
                " {skipped} read only {} will stay.",
                records_word(skipped)
            ));
        }
        message.push_str(" They are removed at the provider and cannot be restored here.");
        self.ask(Confirm {
            title: "Delete records".into(),
            message,
            label: "Delete".into(),
            danger: true,
            action: Box::new(move |this, cx| this.act_delete(key, deletable, skipped, cx)),
        });
        cx.notify();
    }

    fn act_delete(
        &mut self,
        key: String,
        recs: Vec<Record>,
        skipped: usize,
        cx: &mut Context<Self>,
    ) {
        let changes: Vec<Change> = recs.iter().cloned().map(Change::Delete).collect();
        self.act_run_changes(key, changes, cx, move |this, report, _| {
            for r in &recs {
                this.dns.picked.remove(&r.id);
            }
            this.act_report_toast("Deleted", report, skipped);
        });
    }

    // the zone on screen, its provider and the records ticked in it, in list order
    fn act_picked(
        &mut self,
        cx: &mut Context<Self>,
    ) -> Option<(String, ProviderKind, Vec<Record>)> {
        let key = self.dns.zone.clone()?;
        let kind = self.dns.zones.ready()?.entry(&key)?.kind;
        let picked: Vec<Record> = match self.dns.records.get(&key) {
            Some(Load::Ready(records)) => records
                .iter()
                .filter(|r| self.dns.picked.contains(&r.id))
                .cloned()
                .collect(),
            _ => Vec::new(),
        };
        if picked.is_empty() {
            self.dns.error = Some("Tick the records to change first.".to_string());
            cx.notify();
            return None;
        }
        Some((key, kind, picked))
    }

    fn act_bulk(
        &mut self,
        key: String,
        changes: Vec<Change>,
        skipped: usize,
        verb: &'static str,
        cx: &mut Context<Self>,
    ) {
        if changes.is_empty() {
            let mut text = "None of the ticked records needs that change.".to_string();
            if skipped > 0 {
                text.push_str(&format!(" {skipped} cannot be changed this way."));
            }
            self.dns.error = Some(text);
            cx.notify();
            return;
        }
        self.act_run_changes(key, changes, cx, move |this, report, _| {
            this.dns.picked.clear();
            this.act_report_toast(verb, report, skipped);
        });
    }

    pub fn dns_bulk_proxy(&mut self, on: bool, cx: &mut Context<Self>) {
        let Some((key, kind, picked)) = self.act_picked(cx) else {
            return;
        };
        let (changes, skipped) = proxy_changes(kind, &picked, on);
        self.act_bulk(
            key,
            changes,
            skipped,
            if on { "Proxied" } else { "Unproxied" },
            cx,
        );
    }

    pub fn dns_bulk_ttl(&mut self, cx: &mut Context<Self>) {
        let text = typed(&self.dns.bulk_ttl, cx);
        let Some((key, kind, picked)) = self.act_picked(cx) else {
            return;
        };
        if text.is_empty() {
            self.dns.error = Some("Enter a TTL in seconds, or auto.".to_string());
            cx.notify();
            return;
        }
        let ttl = match parse_ttl(&text, kind) {
            Ok(ttl) => ttl,
            Err(e) => {
                self.dns.error = Some(e);
                cx.notify();
                return;
            }
        };
        let (changes, skipped) = ttl_changes(&picked, ttl);
        self.act_bulk(key, changes, skipped, "Updated", cx);
    }

    pub fn dns_bulk_comment(&mut self, cx: &mut Context<Self>) {
        let comment = typed(&self.dns.bulk_comment, cx);
        let Some((key, kind, picked)) = self.act_picked(cx) else {
            return;
        };
        if !kind.capabilities().comments {
            self.dns.error = Some(format!("{} keeps no comments.", kind.label()));
            cx.notify();
            return;
        }
        if comment.contains(['\n', '\r']) {
            self.dns.error = Some("A comment is one line.".to_string());
            cx.notify();
            return;
        }
        let max = self
            .dns
            .zones
            .ready()
            .and_then(|z| z.entry(&key))
            .and_then(|e| e.zone.max_comment(e.kind));
        let used = comment.chars().count();
        if let Some(max) = max
            && used > max
        {
            self.dns.error = Some(format!(
                "A comment can be at most {max} characters here; this one is {used}."
            ));
            cx.notify();
            return;
        }
        let (changes, skipped) = comment_changes(&picked, &comment);
        if !comment.is_empty() || changes.is_empty() {
            self.act_bulk(key, changes, skipped, "Updated", cx);
            return;
        }
        let count = changes.len();
        self.ask(Confirm {
            title: "Clear comments".into(),
            message: format!(
                "Remove the comment from {count} {}? A comment that marks a record as managed by DNS sync goes with it, and sync then leaves that record alone.",
                records_word(count)
            ),
            label: "Clear comments".into(),
            danger: true,
            action: Box::new(move |this, cx| this.act_bulk(key, changes, skipped, "Updated", cx)),
        });
        cx.notify();
    }

    pub fn dns_pick_kind(&mut self, kind: ProviderKind, cx: &mut Context<Self>) {
        self.dns.form.kind = kind;
        self.dns.form.result = None;
        self.dns.form.opened_link = false;
        clear(&self.dns.form.key, cx);
        clear(&self.dns.form.secret, cx);
        let (key_hint, secret_hint) = credential_placeholders(kind);
        self.dns
            .form
            .key
            .update(cx, |i, cx| i.set_placeholder(key_hint, cx));
        self.dns
            .form
            .secret
            .update(cx, |i, cx| i.set_placeholder(secret_hint, cx));
        cx.notify();
    }

    // only the compile-time link of the chosen provider is ever opened
    pub fn dns_open_token_page(&mut self, cx: &mut Context<Self>) {
        cx.open_url(self.dns.form.kind.token_url());
        self.dns.form.opened_link = true;
        cx.notify();
    }

    pub fn dns_connect(&mut self, cx: &mut Context<Self>) {
        if self.dns.form.busy {
            return;
        }
        if self.demo {
            self.dns.form.result =
                Some(Err("Adding providers is disabled in demo mode.".to_string()));
            cx.notify();
            return;
        }
        let kind = self.dns.form.kind;
        let typed_label = typed(&self.dns.form.label, cx);
        let label = if typed_label.is_empty() {
            kind.label().to_string()
        } else {
            typed_label
        };
        let mut key = self.dns.form.key.read(cx).text().to_string();
        let mut secret = self.dns.form.secret.read(cx).text().to_string();
        let mut credential = build_credential(kind, &key, &secret);
        crate::certs::wipe(&mut key);
        crate::certs::wipe(&mut secret);
        let probe = DnsProviderMeta {
            id: "probe".to_string(),
            kind: kind.slug().to_string(),
            label: label.clone(),
        };
        let prepared = check_credential(kind, &credential)
            .and_then(|()| DnsClient::new(kind, &credential))
            .map_err(|e| e.to_string())
            .and_then(|client| probe_provider(&self.config.dns, &probe).map(|()| client));
        let client = match prepared {
            Ok(client) => client,
            Err(e) => {
                crate::certs::wipe(&mut credential);
                self.dns.form.result = Some(Err(e));
                cx.notify();
                return;
            }
        };
        self.dns.form.busy = true;
        self.dns.form.result = None;
        let handle = DnsHandle::Live(client);
        self.fetch(
            cx,
            async move { handle.verify().await },
            move |this, res, cx| {
                this.dns.form.busy = false;
                match res {
                    Ok(verified) => this.act_finish_connect(kind, label, &credential, verified, cx),
                    Err(e) => this.dns.form.result = Some(Err(e.to_string())),
                }
                crate::certs::wipe(&mut credential);
                cx.notify();
            },
        );
        cx.notify();
    }

    fn act_finish_connect(
        &mut self,
        kind: ProviderKind,
        label: String,
        credential: &str,
        verified: Verified,
        cx: &mut Context<Self>,
    ) {
        let id = provider_id(
            kind,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
            ID_COUNTER.fetch_add(1, Ordering::Relaxed),
            |candidate| self.config.dns.provider(candidate).is_some(),
        );
        let meta = DnsProviderMeta {
            id,
            kind: kind.slug().to_string(),
            label: label.clone(),
        };
        let stored = store_provider(
            &*self.dns_creds,
            &mut self.config,
            &self.config_path,
            meta,
            credential,
        );
        if let Err(e) = stored {
            self.dns.form.result = Some(Err(e));
            return;
        }
        clear(&self.dns.form.label, cx);
        clear(&self.dns.form.key, cx);
        clear(&self.dns.form.secret, cx);
        let warnings = verified.warnings.clone();
        self.dns.form.result = Some(Ok(verified));
        self.say(format!("Connected {label}"), Tone::Ok);
        self.act_warn(&warnings);
        self.act_invalidate_sync();
        self.load_dns(cx);
    }

    pub fn dns_remove_provider(&mut self, id: String, cx: &mut Context<Self>) {
        let Some(label) = self.config.dns.provider(&id).map(|p| p.label.clone()) else {
            return;
        };
        self.ask(Confirm {
            title: "Remove provider".into(),
            message: format!(
                "Remove {label}? Its credential is deleted from the keychain here. Nothing changes at the provider, and its zones and records stay as they are."
            ),
            label: "Remove".into(),
            danger: true,
            action: Box::new(move |this, cx| this.act_remove_provider(id, cx)),
        });
        cx.notify();
    }

    fn act_remove_provider(&mut self, id: String, cx: &mut Context<Self>) {
        let previous = self.config.dns.clone();
        let Some(meta) = self.config.dns.remove_provider(&id) else {
            return;
        };
        if let Err(e) = self.act_persist() {
            self.config.dns = previous;
            self.dns.error = Some(format!("Could not save the config: {e}"));
            cx.notify();
            return;
        }
        if let Err(e) = self.dns_creds.delete(&id) {
            self.say(
                format!(
                    "The credential of {} could not be removed from the keychain: {e}",
                    meta.label
                ),
                Tone::Warn,
            );
        }
        let prefix = format!("{id}/");
        self.dns.records.retain(|key, _| !key.starts_with(&prefix));
        if self
            .dns
            .zone
            .as_deref()
            .is_some_and(|z| z.starts_with(&prefix))
        {
            self.dns.zone = None;
            self.dns.picked.clear();
            self.dns.editor = None;
        }
        if let Load::Ready(zones) = &mut self.dns.zones {
            zones.entries.retain(|e| e.account != id);
            zones.failed.remove(&id);
        }
        self.act_invalidate_sync();
        self.say(format!("Removed {}", meta.label), Tone::Ok);
        self.load_dns(cx);
    }

    pub fn dns_recheck_provider(&mut self, id: String, cx: &mut Context<Self>) {
        let Some(meta) = self.config.dns.provider(&id).cloned() else {
            return;
        };
        let Some(account) = self.act_build_account(&meta) else {
            return;
        };
        let label = meta.label;
        let handle = account.handle.clone();
        let was_down = self.dns.account(&id).is_some_and(|a| a.handle.is_none());
        match self.dns.accounts.iter_mut().find(|a| a.meta.id == id) {
            Some(slot) => *slot = account,
            None => self.dns.accounts.push(account),
        }
        let Some(handle) = handle else {
            let why = self
                .dns
                .account(&id)
                .and_then(|a| a.problem.clone())
                .unwrap_or_default();
            self.say(format!("{label}: {why}"), Tone::Bad);
            cx.notify();
            return;
        };
        self.fetch(
            cx,
            async move { handle.verify().await },
            move |this, res, cx| {
                let problem = res.as_ref().err().map(|e| e.to_string());
                if let Some(account) = this.dns.accounts.iter_mut().find(|a| a.meta.id == id) {
                    account.problem = problem;
                }
                match res {
                    Ok(verified) => {
                        let text = if verified.summary.is_empty() {
                            format!("{label} is working")
                        } else {
                            format!("{label}: {}", verified.summary)
                        };
                        this.say(text, Tone::Ok);
                        this.act_warn(&verified.warnings);
                        if was_down {
                            this.act_load_zones(cx);
                        }
                    }
                    Err(e) => this.say(format!("{label}: {e}"), Tone::Bad),
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub fn dns_save_node(&mut self, node: String, cx: &mut Context<Self>) {
        let Some(form) = self.dns.addrs.get(&node) else {
            return;
        };
        let read = |input: &Entity<TextInput>| Some(typed(input, cx)).filter(|t| !t.is_empty());
        let addr = DnsNodeAddr {
            ipv4: read(&form.ipv4),
            ipv6: read(&form.ipv6),
            cname: read(&form.cname),
        };
        let previous = self.config.dns.clone();
        if let Err(e) = self.config.dns.set_node_addr(&node, addr) {
            self.dns.error = Some(e.to_string());
            cx.notify();
            return;
        }
        if let Err(e) = self.act_persist() {
            self.config.dns = previous;
            self.dns.error = Some(format!("Could not save the config: {e}"));
            cx.notify();
            return;
        }
        self.dns.error = None;
        self.say(format!("Saved the public address of {node}"), Tone::Ok);
        if self.dns.sync.load.ready().is_some() {
            self.dns_sync_load(cx);
        }
        cx.notify();
    }

    pub fn dns_set_proxy(&mut self, policy: DnsProxy, cx: &mut Context<Self>) {
        if self.config.dns.proxy == policy {
            return;
        }
        let previous = self.config.dns.clone();
        self.config.dns.proxy = policy;
        self.act_after_default_change(previous, cx);
    }

    pub fn dns_save_ttl(&mut self, cx: &mut Context<Self>) {
        let text = typed(&self.dns.ttl_input, cx);
        let ttl = match parse_plan_ttl(&text) {
            Ok(ttl) => ttl,
            Err(e) => {
                self.dns.error = Some(e);
                cx.notify();
                return;
            }
        };
        fill(&self.dns.ttl_input, &ttl_text(ttl), cx);
        if self.config.dns.ttl == ttl {
            return;
        }
        let previous = self.config.dns.clone();
        self.config.dns.ttl = ttl;
        self.act_after_default_change(previous, cx);
    }

    // the saved default changes what sync proposes, so the scan is dropped and rebuilt
    fn act_after_default_change(&mut self, previous: DnsConfig, cx: &mut Context<Self>) {
        if let Err(e) = self.act_persist() {
            self.config.dns = previous;
            self.dns.error = Some(format!("Could not save the config: {e}"));
            cx.notify();
            return;
        }
        self.dns.error = None;
        self.act_invalidate_sync();
        if self.dns.shown_tab() == Tab::Sync {
            self.dns_sync_load(cx);
        }
        cx.notify();
    }

    pub fn dns_sync_load(&mut self, cx: &mut Context<Self>) {
        self.act_sync_scan(false, cx);
    }

    // drops what was scanned and any answer still on its way
    fn act_invalidate_sync(&mut self) {
        let seq = self.dns.sync.seq.issue();
        self.dns.sync.seq.accept(seq);
        self.dns.sync.load = Load::Idle;
        self.dns.sync.ticked.clear();
        self.dns.sync.report = None;
    }

    fn act_sync_scan(&mut self, keep_report: bool, cx: &mut Context<Self>) {
        let accounts: Vec<ScanAccount> = self
            .dns
            .accounts
            .iter()
            .filter_map(|a| {
                Some(ScanAccount {
                    id: a.meta.id.clone(),
                    label: a.meta.label.clone(),
                    kind: a.kind,
                    handle: a.handle.clone()?,
                })
            })
            .collect();
        let nodes: Vec<(String, NodeHandle)> = self
            .handles
            .iter()
            .map(|h| (h.name().to_string(), h.clone()))
            .collect();
        let down: Vec<(String, String)> = self
            .connect_errors
            .iter()
            .map(|(name, why)| (name.clone(), why.clone()))
            .collect();
        if !matches!(self.dns.sync.load, Load::Ready(_)) {
            self.dns.sync.load = Load::Loading;
        }
        let seq = self.dns.sync.seq.issue();
        self.fetch(
            cx,
            async move { Ok::<_, ClientError>(scan(accounts, nodes).await) },
            move |this, res, cx| {
                if !this.dns.sync.seq.accept(seq) {
                    return;
                }
                match res {
                    Ok(found) => this.act_finish_scan(found, down, keep_report),
                    Err(e) => this.dns.sync.load = Load::Failed(e.to_string()),
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    // the plan is built here, not in the background, so it uses the addresses and defaults as they are now
    fn act_finish_scan(
        &mut self,
        found: Scan,
        mut failed_nodes: Vec<(String, String)>,
        keep_report: bool,
    ) {
        let Scan {
            zones,
            records,
            hosts,
            failed_nodes: unreadable,
            notes,
        } = found;
        let plan = make_plan(&self.config.dns, &hosts, &zones, &records);
        failed_nodes.extend(unreadable);
        self.dns.sync.ticked = plan
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| item.selected && item.change.is_some())
            .map(|(index, _)| index)
            .collect();
        if !keep_report {
            self.dns.sync.report = None;
        }
        for note in notes.iter().take(WARNINGS_SHOWN) {
            self.say(note.clone(), Tone::Warn);
        }
        self.dns.sync.load = Load::Ready(SyncData {
            plan,
            zones,
            hosts: distinct_hosts(&hosts),
            failed_nodes,
        });
    }

    pub fn dns_sync_toggle(&mut self, index: usize, cx: &mut Context<Self>) {
        if self.dns.sync.applying {
            return;
        }
        let Load::Ready(data) = &self.dns.sync.load else {
            return;
        };
        if !data
            .plan
            .items
            .get(index)
            .is_some_and(|i| i.change.is_some())
        {
            return;
        }
        if !self.dns.sync.ticked.remove(&index) {
            self.dns.sync.ticked.insert(index);
        }
        cx.notify();
    }

    pub fn dns_sync_tick_all(&mut self, kind: Option<ItemKind>, on: bool, cx: &mut Context<Self>) {
        if self.dns.sync.applying {
            return;
        }
        let Load::Ready(data) = &self.dns.sync.load else {
            return;
        };
        let indexes: Vec<usize> = data
            .plan
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| item.change.is_some() && kind.is_none_or(|k| item.kind == k))
            .map(|(index, _)| index)
            .collect();
        for index in indexes {
            if on {
                self.dns.sync.ticked.insert(index);
            } else {
                self.dns.sync.ticked.remove(&index);
            }
        }
        cx.notify();
    }

    pub fn dns_sync_only(&mut self, kind: Option<ItemKind>, cx: &mut Context<Self>) {
        self.dns.sync.only = kind;
        cx.notify();
    }

    pub fn dns_sync_apply(&mut self, cx: &mut Context<Self>) {
        if self.dns.sync.applying {
            return;
        }
        let Load::Ready(data) = &self.dns.sync.load else {
            return;
        };
        let groups = group_ticked(&data.plan, &self.dns.sync.ticked);
        if groups.is_empty() {
            self.dns.error = Some("Tick at least one change first.".to_string());
            cx.notify();
            return;
        }
        let mut names = Vec::new();
        for (key, changes) in &groups {
            let entry = data.zones.iter().find(|z| z.key() == *key);
            let name = entry.map_or_else(|| key.clone(), |e| e.zone.name.clone());
            if let Some(entry) = entry
                && let Err(e) = check_changes(entry.kind, changes)
            {
                self.dns.error = Some(format!("{name}: {e}"));
                cx.notify();
                return;
            }
            names.push(name);
        }
        let (creates, updates, deletes) = count_changes(&groups);
        self.dns.error = None;
        self.ask(Confirm {
            title: "Apply DNS changes".into(),
            message: apply_message(creates, updates, deletes, &names),
            label: "Apply".into(),
            danger: deletes > 0,
            action: Box::new(move |this, cx| this.act_sync_run(groups, cx)),
        });
        cx.notify();
    }

    fn act_sync_zone(&self, key: &str) -> Option<ZoneEntry> {
        match &self.dns.sync.load {
            Load::Ready(data) => data.zones.iter().find(|z| z.key() == key).cloned(),
            _ => None,
        }
    }

    fn act_sync_run(&mut self, groups: Vec<(String, Vec<Change>)>, cx: &mut Context<Self>) {
        let mut jobs: Vec<(String, Zone, DnsHandle, Vec<Change>)> = Vec::new();
        let mut runs: Vec<(String, Result<ApplyReport, String>)> = Vec::new();
        let mut keys = Vec::new();
        for (key, changes) in groups {
            let entry = self.act_sync_zone(&key);
            let handle = entry
                .as_ref()
                .and_then(|e| self.dns.account(&e.account))
                .and_then(|a| a.handle.clone());
            keys.push(key.clone());
            match (entry, handle) {
                (Some(e), Some(h)) => jobs.push((e.zone.name.clone(), e.zone, h, changes)),
                (e, _) => runs.push((
                    e.map_or(key, |e| e.zone.name),
                    Err(NOT_CONNECTED.to_string()),
                )),
            }
        }
        self.dns.sync.applying = true;
        self.dns.sync.report = None;
        let names: Vec<String> = jobs.iter().map(|job| job.0.clone()).collect();
        let work: Vec<_> = jobs
            .into_iter()
            .map(|(_, zone, handle, changes)| async move {
                handle
                    .apply(&zone, &changes)
                    .await
                    .map_err(|e| e.to_string())
            })
            .collect();
        self.fetch(
            cx,
            async move { Ok::<_, ClientError>(run_all(work).await) },
            move |this, res, cx| {
                this.dns.sync.applying = false;
                match res {
                    Ok(done) => {
                        for (name, run) in names.into_iter().zip(done) {
                            runs.push((name, run.and_then(|inner| inner)));
                        }
                    }
                    Err(e) => {
                        for name in names {
                            runs.push((name, Err(e.to_string())));
                        }
                    }
                }
                let report = merge_reports(runs);
                let text = if report.failed.is_empty() {
                    format!(
                        "Applied {} DNS {}",
                        report.applied,
                        changes_word(report.applied)
                    )
                } else {
                    change_summary(report.applied, &report.failed, 0)
                };
                this.say(text, report_tone(report.applied, report.failed.len()));
                this.act_warn(&report.warnings);
                // the cached records of these zones are out of date now
                for key in &keys {
                    this.dns.records.remove(key);
                }
                this.dns.sync.report = Some(report);
                this.act_sync_scan(true, cx);
                cx.notify();
            },
        );
        cx.notify();
    }
}

fn changes_word(n: usize) -> &'static str {
    if n == 1 { "change" } else { "changes" }
}

// a node's connector address, when it is a public IP literal, is a fair first guess for where its sites are served
pub fn suggested_address(url: &str) -> Option<DnsNodeAddr> {
    let rest = url.trim().split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    match host.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(ip) => {
            let public = !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]));
            public.then(|| DnsNodeAddr {
                ipv4: Some(ip.to_string()),
                ..DnsNodeAddr::default()
            })
        }
        std::net::IpAddr::V6(ip) => {
            let public = !(ip.is_loopback()
                || ip.is_unspecified()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80);
            public.then(|| DnsNodeAddr {
                ipv6: Some(ip.to_string()),
                ..DnsNodeAddr::default()
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use cite_client::dns::plan::{ItemKind, PlanItem};

    use super::*;
    use crate::dnsstore::MemoryDnsStore;

    fn rec(rtype: &str, name: &str, content: &str) -> Record {
        Record {
            id: format!("id-{rtype}-{name}"),
            rtype: rtype.into(),
            name: name.into(),
            content: content.into(),
            ..Record::default()
        }
    }

    fn fields(kind: ProviderKind) -> EditorFields<'static> {
        EditorFields {
            kind,
            zone: "example.com",
            max_comment: None,
            rtype: "A",
            proxied: false,
            name: "www",
            content: "192.0.2.1",
            priority: "",
            ttl: "",
            comment: "",
            tags: "",
        }
    }

    fn meta(id: &str, label: &str) -> DnsProviderMeta {
        DnsProviderMeta {
            id: id.into(),
            kind: "cloudflare".into(),
            label: label.into(),
        }
    }

    #[test]
    fn the_filter_matches_name_value_comment_tag_and_type() {
        let mut tagged = rec("CNAME", "status.example.com", "stats.upstream.example");
        tagged.tags = vec!["Team:Ops".into()];
        let mut noted = rec("A", "api.example.com", "203.0.113.10");
        noted.comment = "Managed by Cite".into();
        let records = vec![
            rec("A", "www.example.com", "203.0.113.99"),
            rec("MX", "example.com", "mail.example.com"),
            tagged,
            noted,
        ];
        let names = |filter: &str, chip: Option<&str>| -> Vec<String> {
            visible_records(&records, filter, chip)
                .iter()
                .map(|r| r.name.clone())
                .collect()
        };
        assert_eq!(names("", None).len(), 4);
        assert_eq!(names("  WWW ", None), vec!["www.example.com"]);
        assert_eq!(
            names("203.0.113", None),
            vec!["www.example.com", "api.example.com"]
        );
        assert_eq!(names("managed", None), vec!["api.example.com"]);
        assert_eq!(names("team:ops", None), vec!["status.example.com"]);
        assert_eq!(names("cname", None), vec!["status.example.com"]);
        assert_eq!(
            names("", Some("A")),
            vec!["www.example.com", "api.example.com"]
        );
        assert_eq!(names("api", Some("A")), vec!["api.example.com"]);
        assert!(names("api", Some("MX")).is_empty());
        assert!(names("", Some("a")).is_empty());
        assert!(names("nothing like this", None).is_empty());
    }

    #[test]
    fn record_types_read_in_the_usual_order_then_the_rest() {
        let records = vec![
            rec("TXT", "a", "x"),
            rec("SOA", "b", "x"),
            rec("A", "c", "x"),
            rec("HTTPS", "d", "x"),
            rec("MX", "e", "x"),
            rec("A", "f", "x"),
            rec("CAA", "g", "x"),
            rec("AAAA", "h", "x"),
        ];
        assert_eq!(
            record_types(&records),
            vec!["A", "AAAA", "MX", "TXT", "CAA", "HTTPS", "SOA"]
        );
        assert!(record_types(&[]).is_empty());
    }

    #[test]
    fn names_show_relative_to_their_zone() {
        assert_eq!(short_name("example.com", "example.com"), "@");
        assert_eq!(short_name("www.example.com", "example.com"), "www");
        assert_eq!(short_name("a.b.example.com.", "Example.com"), "a.b");
        assert_eq!(short_name("other.net", "example.com"), "other.net");
    }

    #[test]
    fn a_ttl_is_auto_or_seconds_within_the_provider_range() {
        let cf = ProviderKind::Cloudflare;
        assert_eq!(parse_ttl("", cf), Ok(TTL_AUTO));
        assert_eq!(parse_ttl("  AUTO ", cf), Ok(TTL_AUTO));
        assert_eq!(parse_ttl("auto", ProviderKind::Hetzner), Ok(TTL_AUTO));
        assert_eq!(parse_ttl(" 300 ", cf), Ok(300));
        assert_eq!(parse_ttl("60", cf), Ok(60));
        assert_eq!(parse_ttl("86400", cf), Ok(86_400));
        assert!(parse_ttl("59", cf).is_err());
        assert!(parse_ttl("86401", cf).is_err());
        assert!(parse_ttl("1", cf).is_err());
        assert!(parse_ttl("abc", cf).is_err());
        assert!(parse_ttl("-5", cf).is_err());
        assert!(parse_ttl("1e3", cf).is_err());
        assert!(parse_ttl("5 minutes", cf).is_err());
        assert!(parse_ttl("99999999999999999999", cf).is_err());
        assert_eq!(
            parse_ttl("2147483647", ProviderKind::Hetzner),
            Ok(2_147_483_647)
        );
        assert!(parse_ttl("2147483648", ProviderKind::Hetzner).is_err());
        assert_eq!(parse_ttl("30", ProviderKind::DigitalOcean), Ok(30));
        assert!(parse_ttl("29", ProviderKind::DigitalOcean).is_err());
        assert!(parse_ttl("599", ProviderKind::Porkbun).is_err());
        let text = parse_ttl("5", cf).expect_err("below the range");
        assert!(text.contains("60") && text.contains("86400"), "{text}");
    }

    #[test]
    fn the_default_ttl_is_auto_or_thirty_seconds_to_a_day() {
        assert_eq!(parse_plan_ttl("auto"), Ok(TTL_AUTO));
        assert_eq!(parse_plan_ttl(""), Ok(TTL_AUTO));
        assert_eq!(parse_plan_ttl("30"), Ok(30));
        assert_eq!(parse_plan_ttl("86400"), Ok(86_400));
        assert!(parse_plan_ttl("29").is_err());
        assert!(parse_plan_ttl("86401").is_err());
        assert!(parse_plan_ttl("soon").is_err());
        assert_eq!(ttl_text(TTL_AUTO), "auto");
        assert_eq!(ttl_text(300), "300");
        assert_eq!(editor_ttl_text(TTL_AUTO), "");
        assert_eq!(editor_ttl_text(300), "300");
    }

    #[test]
    fn a_new_record_is_built_from_what_was_typed() {
        let mut f = fields(ProviderKind::Cloudflare);
        f.ttl = "300";
        f.content = "  192.0.2.7 ";
        f.comment = " front door ";
        f.tags = "team:web, env:prod ,, ";
        let r = editor_record(None, &f).expect("record");
        assert_eq!(r.name, "www.example.com");
        assert_eq!(r.rtype, "A");
        assert_eq!(r.content, "192.0.2.7");
        assert_eq!(r.ttl, 300);
        assert_eq!(r.comment, "front door");
        assert_eq!(r.tags, vec!["team:web", "env:prod"]);
        assert_eq!(r.priority, None);
        assert!(r.id.is_empty());
        assert!(!r.proxied);
        assert!(r.proxiable);
    }

    #[test]
    fn the_apex_is_written_as_at_or_left_empty() {
        for typed_name in ["@", "", "  ", "example.com", "EXAMPLE.com."] {
            let mut f = fields(ProviderKind::Cloudflare);
            f.name = typed_name;
            assert_eq!(
                editor_record(None, &f).expect("record").name,
                "example.com",
                "{typed_name:?}"
            );
        }
        let mut f = fields(ProviderKind::Cloudflare);
        f.name = "www.example.com";
        assert_eq!(
            editor_record(None, &f).expect("record").name,
            "www.example.com"
        );
        f.name = "*";
        assert_eq!(
            editor_record(None, &f).expect("record").name,
            "*.example.com"
        );
    }

    #[test]
    fn mx_and_srv_need_a_priority_and_other_types_drop_it() {
        let mut f = fields(ProviderKind::Cloudflare);
        f.rtype = "MX";
        f.content = "mail.example.com";
        assert!(editor_record(None, &f).is_err());
        f.priority = "ten";
        assert!(editor_record(None, &f).is_err());
        f.priority = "70000";
        assert!(editor_record(None, &f).is_err());
        f.priority = " 10 ";
        assert_eq!(editor_record(None, &f).expect("mx").priority, Some(10));
        f.priority = "0";
        assert_eq!(editor_record(None, &f).expect("mx").priority, Some(0));
        f.rtype = "SRV";
        f.content = "5 5060 sip.example.com";
        f.priority = "";
        assert!(editor_record(None, &f).is_err());
        f.rtype = "A";
        f.content = "192.0.2.1";
        f.priority = "10";
        assert_eq!(editor_record(None, &f).expect("a").priority, None);
    }

    #[test]
    fn a_record_that_cannot_be_proxied_is_never_proxied() {
        let mut f = fields(ProviderKind::Cloudflare);
        f.rtype = "TXT";
        f.content = "v=spf1 -all";
        f.proxied = true;
        assert!(!editor_record(None, &f).expect("txt").proxied);
        f.rtype = "A";
        f.content = "192.0.2.1";
        assert!(editor_record(None, &f).expect("a").proxied);
        let mut h = fields(ProviderKind::Hetzner);
        h.proxied = true;
        let r = editor_record(None, &h).expect("hetzner");
        assert!(!r.proxied);
        assert!(!r.proxiable);
    }

    #[test]
    fn a_proxied_record_has_an_automatic_ttl() {
        let mut f = fields(ProviderKind::Cloudflare);
        f.proxied = true;
        f.ttl = "300";
        let r = editor_record(None, &f).expect("proxied");
        assert!(r.proxied);
        assert_eq!(r.ttl, TTL_AUTO);
        f.proxied = false;
        assert_eq!(editor_record(None, &f).expect("plain").ttl, 300);
        f.ttl = "";
        assert_eq!(editor_record(None, &f).expect("auto").ttl, TTL_AUTO);
    }

    #[test]
    fn editing_keeps_the_record_id() {
        let mut before = rec("A", "www.example.com", "192.0.2.1");
        before.id = "abc123".into();
        before.proxiable = true;
        let mut f = fields(ProviderKind::Cloudflare);
        f.content = "192.0.2.2";
        let after = editor_record(Some(&before), &f).expect("record");
        assert_eq!(after.id, "abc123");
        assert_eq!(after.content, "192.0.2.2");
        assert!(after.proxiable);
    }

    #[test]
    fn the_editor_rejects_bad_input_in_plain_sentences() {
        let mut f = fields(ProviderKind::Cloudflare);
        f.content = "   ";
        assert_eq!(
            editor_record(None, &f),
            Err("Enter the value of the record.".into())
        );
        f.content = "192.0.2.1";
        f.rtype = "SOA";
        assert!(editor_record(None, &f).expect_err("soa").contains("SOA"));
        f.rtype = "A";
        f.ttl = "10";
        assert!(editor_record(None, &f).expect_err("ttl").contains("60"));
        f.ttl = "";
        f.max_comment = Some(5);
        f.comment = "too long";
        assert!(
            editor_record(None, &f)
                .expect_err("comment")
                .contains("at most 5")
        );
        f.comment = "short";
        assert!(editor_record(None, &f).is_ok());
    }

    #[test]
    fn credentials_are_joined_for_providers_that_take_a_pair() {
        assert_eq!(
            build_credential(ProviderKind::Porkbun, " pk1_a ", " sk1_b "),
            "pk1_a:sk1_b"
        );
        assert_eq!(
            build_credential(ProviderKind::Cloudflare, "  tok  ", "ignored"),
            "tok"
        );
        assert_eq!(
            credential_placeholders(ProviderKind::Porkbun),
            ("Paste the API key", "Secret API key")
        );
        for kind in [
            ProviderKind::Cloudflare,
            ProviderKind::Hetzner,
            ProviderKind::DigitalOcean,
        ] {
            assert_eq!(credential_placeholders(kind).0, "Paste the token");
        }
    }

    #[test]
    fn provider_ids_are_valid_and_never_repeat() {
        let nanos = 1_700_000_000_123_456_789u128;
        let mut seen = BTreeSet::new();
        for counter in 0..1000u64 {
            let id = provider_id(ProviderKind::Cloudflare, nanos, counter, |id| {
                seen.contains(id)
            });
            assert!(seen.insert(id), "repeated id at {counter}");
        }
        for id in &seen {
            assert!(id.starts_with("cloudflare-"), "{id}");
            let suffix = &id["cloudflare-".len()..];
            assert_eq!(suffix.len(), 8, "{id}");
            assert!(
                suffix
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()),
                "{id}"
            );
        }
        let id = seen.iter().next().expect("an id").clone();
        let mut config = DnsConfig::default();
        let mut m = meta(&id, "First");
        m.kind = "cloudflare".into();
        assert!(config.add_provider(m).is_ok());
    }

    #[test]
    fn an_id_that_is_taken_is_skipped() {
        let nanos = 42u128;
        let first = provider_id(ProviderKind::Hetzner, nanos, 7, |_| false);
        let next = provider_id(ProviderKind::Hetzner, nanos, 7, |id| id == first);
        assert_ne!(first, next);
        assert!(next.starts_with("hetzner-"));
        assert_ne!(
            provider_id(ProviderKind::Hetzner, 1, 0, |_| false),
            provider_id(ProviderKind::Hetzner, 2, 0, |_| false)
        );
    }

    #[test]
    fn a_provider_is_stored_with_its_credential() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("desktop.json");
        let store = MemoryDnsStore::default();
        let mut config = DesktopConfig::default();
        store_provider(
            &store,
            &mut config,
            &path,
            meta("cloudflare-aaaa1111", "Personal"),
            "tok_abc",
        )
        .expect("stored");
        assert_eq!(config.dns.providers.len(), 1);
        assert_eq!(
            store.get("cloudflare-aaaa1111").expect("get").as_deref(),
            Some("tok_abc")
        );
        assert_eq!(DesktopConfig::load(&path).expect("load"), config);
    }

    #[test]
    fn a_config_that_cannot_be_saved_takes_the_credential_back_out() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"not a directory").expect("write");
        let path = blocker.join("desktop.json");
        let store = MemoryDnsStore::default();
        let mut config = DesktopConfig::default();
        let before = config.clone();
        let err = store_provider(
            &store,
            &mut config,
            &path,
            meta("cloudflare-aaaa1111", "Personal"),
            "tok_abc",
        )
        .expect_err("save fails");
        assert!(!err.is_empty());
        assert_eq!(config, before);
        assert_eq!(store.get("cloudflare-aaaa1111").expect("get"), None);
    }

    #[test]
    fn a_duplicate_name_is_refused_before_the_keychain_is_touched() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("desktop.json");
        let store = MemoryDnsStore::default();
        let mut config = DesktopConfig::default();
        store_provider(
            &store,
            &mut config,
            &path,
            meta("cloudflare-aaaa1111", "Personal"),
            "tok_one",
        )
        .expect("first");
        let err = store_provider(
            &store,
            &mut config,
            &path,
            meta("cloudflare-bbbb2222", "personal"),
            "tok_two",
        )
        .expect_err("duplicate name");
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(config.dns.providers.len(), 1);
        assert_eq!(store.get("cloudflare-bbbb2222").expect("get"), None);
        let err = store_provider(
            &store,
            &mut config,
            &path,
            meta("cloudflare-aaaa1111", "Other"),
            "tok_three",
        )
        .expect_err("duplicate id");
        assert!(err.contains("id"), "{err}");
        assert_eq!(
            store.get("cloudflare-aaaa1111").expect("get").as_deref(),
            Some("tok_one")
        );
        assert!(probe_provider(&config.dns, &meta("probe", "PERSONAL")).is_err());
        assert!(probe_provider(&config.dns, &meta("probe", "Another")).is_ok());
    }

    fn item(zone: &str, host: &str, kind: ItemKind, change: Option<Change>) -> PlanItem {
        PlanItem {
            zone_key: zone.into(),
            host: host.into(),
            kind,
            change,
            reason: String::new(),
            selected: false,
        }
    }

    #[test]
    fn ticked_changes_group_by_zone_in_plan_order() {
        let c0 = Change::Create(rec("A", "a.b.test", "192.0.2.1"));
        let c1 = Change::Create(rec("A", "a.a.test", "192.0.2.2"));
        let d2 = Change::Delete(rec("A", "old.b.test", "192.0.2.3"));
        let u4 = Change::Update {
            before: rec("A", "x.a.test", "192.0.2.4"),
            after: rec("A", "x.a.test", "192.0.2.5"),
        };
        let plan = Plan {
            items: vec![
                item("acc/b", "a.b.test", ItemKind::Create, Some(c0.clone())),
                item("acc/a", "a.a.test", ItemKind::Create, Some(c1.clone())),
                item("acc/b", "old.b.test", ItemKind::Stale, Some(d2.clone())),
                item("", "none.test", ItemKind::NoZone, None),
                item("acc/a", "x.a.test", ItemKind::Update, Some(u4.clone())),
                item(
                    "acc/a",
                    "skip.a.test",
                    ItemKind::Create,
                    Some(Change::Create(rec("A", "skip.a.test", "192.0.2.9"))),
                ),
            ],
        };
        let ticked: BTreeSet<usize> = [0, 1, 2, 3, 4, 40].into_iter().collect();
        let groups = group_ticked(&plan, &ticked);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].0, "acc/b");
        assert_eq!(groups[0].1, vec![c0, d2]);
        assert_eq!(groups[1].0, "acc/a");
        assert_eq!(groups[1].1, vec![c1, u4]);
        assert_eq!(count_changes(&groups), (2, 1, 1));
        assert!(group_ticked(&plan, &BTreeSet::new()).is_empty());
    }

    #[test]
    fn the_confirmation_names_what_will_change() {
        let zones = vec!["example.com".to_string(), "example.org".to_string()];
        assert_eq!(
            apply_message(2, 1, 0, &zones),
            "This will create 2 records and update 1 record in example.com, example.org."
        );
        let text = apply_message(1, 0, 3, &zones[..1]);
        assert!(
            text.starts_with("This will create 1 record and delete 3 records in example.com."),
            "{text}"
        );
        assert!(text.contains("cannot be restored"));
    }

    #[test]
    fn long_lists_of_names_are_cut_after_five() {
        let names: Vec<String> = ["a", "b", "c", "d", "e", "f", "g"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(name_list(&names[..3]), "a, b, c");
        assert_eq!(name_list(&names[..5]), "a, b, c, d, e");
        assert_eq!(name_list(&names), "a, b, c, d, e and 2 more");
        assert_eq!(name_list(&[]), "");
        assert_eq!(clip("short", 10), "short");
        assert_eq!(clip("abcdefghij", 4), "abcd...");
    }

    #[test]
    fn a_summary_counts_changes_failures_and_skips() {
        assert_eq!(change_summary(3, &[], 0), "3 changed");
        assert_eq!(change_summary(3, &[], 2), "3 changed, 2 skipped");
        let failed = vec![
            ("update A www".to_string(), "Cloudflare: nope".to_string()),
            ("x".to_string(), "later".to_string()),
        ];
        assert_eq!(
            change_summary(1, &failed, 0),
            "1 changed, 2 failed. First failure: Cloudflare: nope"
        );
        assert_eq!(failure_text(0, &failed[..1]), "Cloudflare: nope");
        assert_eq!(
            failure_text(1, &failed[..1]),
            "1 changed, 1 failed. First failure: Cloudflare: nope"
        );
        assert!(matches!(report_tone(2, 0), Tone::Ok));
        assert!(matches!(report_tone(2, 1), Tone::Warn));
        assert!(matches!(report_tone(0, 1), Tone::Bad));
    }

    #[test]
    fn zone_reports_merge_with_the_zone_named_on_each_failure() {
        let a = ApplyReport {
            applied: 2,
            failed: vec![("create A www.a.test".into(), "refused".into())],
            warnings: vec!["nameservers differ".into()],
        };
        let b = ApplyReport {
            applied: 1,
            failed: Vec::new(),
            warnings: vec!["nameservers differ".into(), "paused".into()],
        };
        let merged = merge_reports(vec![
            ("a.test".into(), Ok(a)),
            ("b.test".into(), Ok(b)),
            ("c.test".into(), Err("unreachable".into())),
        ]);
        assert_eq!(merged.applied, 3);
        assert_eq!(
            merged.failed,
            vec![
                (
                    "a.test: create A www.a.test".to_string(),
                    "refused".to_string()
                ),
                ("c.test".to_string(), "unreachable".to_string()),
            ]
        );
        assert_eq!(merged.warnings, vec!["nameservers differ", "paused"]);
    }

    #[test]
    fn bulk_proxy_skips_what_cannot_be_proxied() {
        let mut plain = rec("A", "a.example.com", "192.0.2.1");
        plain.proxiable = true;
        plain.ttl = 300;
        let mut proxied = rec("A", "b.example.com", "192.0.2.2");
        proxied.proxiable = true;
        proxied.proxied = true;
        let txt = rec("TXT", "c.example.com", "x");
        let fixed = rec("A", "d.example.com", "192.0.2.4");
        let picked = vec![plain.clone(), proxied.clone(), txt, fixed];
        let (changes, skipped) = proxy_changes(ProviderKind::Cloudflare, &picked, true);
        assert_eq!(skipped, 2);
        assert_eq!(changes.len(), 1);
        match &changes[0] {
            Change::Update { before, after } => {
                assert_eq!(before, &plain);
                assert!(after.proxied);
                assert_eq!(after.ttl, TTL_AUTO);
            }
            other => panic!("unexpected {other:?}"),
        }
        let (off, skipped) = proxy_changes(ProviderKind::Cloudflare, &picked, false);
        assert_eq!(skipped, 0);
        assert_eq!(off.len(), 1);
        match &off[0] {
            Change::Update { after, .. } => assert!(!after.proxied),
            other => panic!("unexpected {other:?}"),
        }
        let (none, skipped) = proxy_changes(ProviderKind::Hetzner, &picked, true);
        assert!(none.is_empty());
        assert_eq!(skipped, 3);
    }

    #[test]
    fn bulk_ttl_leaves_proxied_and_read_only_records_alone() {
        let mut a = rec("A", "a.example.com", "192.0.2.1");
        a.ttl = 300;
        let mut same = rec("A", "b.example.com", "192.0.2.2");
        same.ttl = 600;
        let mut proxied = rec("A", "c.example.com", "192.0.2.3");
        proxied.proxied = true;
        let alias = rec("ALIAS", "d.example.com", "x.example.net");
        let (changes, skipped) = ttl_changes(&[a, same, proxied, alias], 600);
        assert_eq!(skipped, 2);
        assert_eq!(changes.len(), 1);
        match &changes[0] {
            Change::Update { after, .. } => assert_eq!(after.ttl, 600),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn bulk_comment_sets_or_clears_the_comment() {
        let mut a = rec("A", "a.example.com", "192.0.2.1");
        a.comment = "old".into();
        let b = rec("TXT", "b.example.com", "x");
        let alias = rec("ALIAS", "c.example.com", "x.example.net");
        let (set, skipped) = comment_changes(&[a.clone(), b.clone(), alias.clone()], "new");
        assert_eq!(skipped, 1);
        assert_eq!(set.len(), 2);
        let (cleared, _) = comment_changes(&[a, b, alias], "");
        assert_eq!(cleared.len(), 1);
        match &cleared[0] {
            Change::Update { after, .. } => assert!(after.comment.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_bad_change_is_caught_before_anything_is_sent() {
        let good = Change::Create(rec("A", "www.example.com", "192.0.2.1"));
        let bad = Change::Create(rec("MX", "example.com", "mail.example.com"));
        assert!(check_changes(ProviderKind::Cloudflare, std::slice::from_ref(&good)).is_ok());
        assert!(check_changes(ProviderKind::Cloudflare, &[good, bad]).is_err());
    }

    #[test]
    fn zones_from_every_account_are_kept_and_failures_are_named() {
        let zone = |id: &str, name: &str| Zone {
            id: id.into(),
            name: name.into(),
            ..Zone::default()
        };
        let jobs = vec![
            ZoneJob {
                id: "one".into(),
                label: "One".into(),
                kind: ProviderKind::Cloudflare,
            },
            ZoneJob {
                id: "two".into(),
                label: "Two".into(),
                kind: ProviderKind::Hetzner,
            },
            ZoneJob {
                id: "three".into(),
                label: "Three".into(),
                kind: ProviderKind::Porkbun,
            },
        ];
        let rows = vec![
            Ok(vec![zone("z1", "a.test"), zone("z2", "b.test")]),
            Err("Hetzner: unreachable".to_string()),
            Ok(vec![zone("z3", "c.test")]),
        ];
        let mut down = BTreeMap::new();
        down.insert("four".to_string(), "no credential".to_string());
        let data = zones_data(&jobs, rows, down);
        let keys: Vec<String> = data.entries.iter().map(ZoneEntry::key).collect();
        assert_eq!(keys, vec!["one/z1", "one/z2", "three/z3"]);
        assert_eq!(data.failed.len(), 2);
        assert_eq!(data.failed["two"], "Hetzner: unreachable");
        assert_eq!(data.failed["four"], "no credential");
        assert_eq!(
            data.entry("three/z3").map(|e| e.provider_label.as_str()),
            Some("Three")
        );
        assert!(data.entry("two/z9").is_none());
    }

    #[test]
    fn a_plan_is_built_against_the_zone_keys_the_page_uses() {
        let mut config = DnsConfig::default();
        config
            .set_node_addr(
                "edge-fra",
                DnsNodeAddr {
                    ipv4: Some("203.0.113.10".into()),
                    ..DnsNodeAddr::default()
                },
            )
            .expect("address");
        let entry = ZoneEntry {
            account: "acc".into(),
            kind: ProviderKind::Cloudflare,
            provider_label: "Cloudflare".into(),
            zone: Zone {
                id: "z1".into(),
                name: "example.com".into(),
                ..Zone::default()
            },
        };
        let hosts = vec![
            SiteHost {
                host: "www.example.com".into(),
                site_id: "shop".into(),
                node: "edge-fra".into(),
                cloudflare_only: false,
            },
            SiteHost {
                host: "WWW.example.com".into(),
                site_id: "shop".into(),
                node: "edge-fra".into(),
                cloudflare_only: false,
            },
            SiteHost {
                host: "elsewhere.test".into(),
                site_id: "shop".into(),
                node: "edge-fra".into(),
                cloudflare_only: false,
            },
        ];
        assert_eq!(distinct_hosts(&hosts), 2);
        let plan = make_plan(&config, &hosts, &[entry], &[Vec::new()]);
        assert_eq!(plan.count(ItemKind::Create), 1);
        assert_eq!(plan.count(ItemKind::NoZone), 1);
        let create = plan
            .items
            .iter()
            .find(|i| i.kind == ItemKind::Create)
            .expect("create");
        assert_eq!(create.zone_key, "acc/z1");
        assert!(create.selected);
        assert_eq!(proxy_policy(DnsProxy::Always), ProxyPolicy::Always);
        assert_eq!(proxy_policy(DnsProxy::Never), ProxyPolicy::Never);
        assert_eq!(proxy_policy(DnsProxy::Follow), ProxyPolicy::Follow);
    }

    #[test]
    fn a_demo_account_keeps_its_edits_across_reloads() {
        let first = demo_account("test-demo-persist", ProviderKind::Cloudflare);
        let again = demo_account("test-demo-persist", ProviderKind::Cloudflare);
        let other = demo_account("test-demo-other", ProviderKind::Cloudflare);
        assert!(Arc::ptr_eq(&first, &again));
        assert!(!Arc::ptr_eq(&first, &other));
        let zone = first.list_zones().expect("zones").remove(0);
        let report = first
            .apply(
                &zone,
                &[Change::Create(rec("TXT", "persist.example.com", "kept"))],
            )
            .expect("apply");
        assert!(report.ok(), "{:?}", report.failed);
        let records = again.list_records(&zone).expect("records");
        assert!(records.iter().any(|r| r.name == "persist.example.com"));
    }

    #[tokio::test]
    async fn background_jobs_return_in_job_order() {
        let jobs: Vec<_> = (0..20u32).map(|n| async move { n * 2 }).collect();
        let out: Vec<u32> = run_all(jobs)
            .await
            .into_iter()
            .map(|r| r.expect("job"))
            .collect();
        assert_eq!(out, (0..20u32).map(|n| n * 2).collect::<Vec<_>>());
        assert!(
            run_all(Vec::<std::future::Ready<u8>>::new())
                .await
                .is_empty()
        );
    }

    #[test]
    fn a_public_ip_in_the_node_url_is_suggested() {
        let v4 = suggested_address("https://203.0.113.9:7443").expect("public v4");
        assert_eq!(v4.ipv4.as_deref(), Some("203.0.113.9"));
        let v6 = suggested_address("https://[2001:db8::7]:7443/api").expect("public v6");
        assert_eq!(v6.ipv6.as_deref(), Some("2001:db8::7"));
        for none in [
            "https://10.0.0.5:7443",
            "https://192.168.1.2",
            "https://100.64.0.3:7443",
            "https://127.0.0.1:7443",
            "https://[fd00::1]:7443",
            "https://node.example.com:7443",
            "https://user@203.0.113.9",
            "not a url",
        ] {
            assert_eq!(suggested_address(none), None, "{none}");
        }
    }
}
