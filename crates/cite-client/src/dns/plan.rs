//! DNS sync planner: proposes changes from the hostnames sites serve and what the zones hold.
//! Pure and deterministic; nothing here talks to a provider.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{Capabilities, Change, ProviderKind, Record, TTL_AUTO, Zone, normalize_name};

// comment prefix on the records the planner manages; only records carrying it are ever deleted
pub const MARKER: &str = "Cite: ";

const FALLBACK_TTL: u32 = 300;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct NodeAddress {
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub cname: Option<String>,
}

fn set(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

impl NodeAddress {
    pub fn is_empty(&self) -> bool {
        set(&self.ipv4).is_none() && set(&self.ipv6).is_none() && set(&self.cname).is_none()
    }

    // an address with nothing set is valid; `is_empty` tells the two apart
    pub fn validate(&self) -> Result<(), String> {
        if let Some(v4) = set(&self.ipv4)
            && v4.parse::<Ipv4Addr>().is_err()
        {
            return Err(format!(
                "The IPv4 address {v4:?} is not a valid IPv4 address."
            ));
        }
        if let Some(v6) = set(&self.ipv6)
            && v6.parse::<Ipv6Addr>().is_err()
        {
            return Err(format!(
                "The IPv6 address {v6:?} is not a valid IPv6 address."
            ));
        }
        if let Some(target) = set(&self.cname) {
            if set(&self.ipv4).is_some() || set(&self.ipv6).is_some() {
                return Err(
                    "The CNAME cannot be combined with an IPv4 or IPv6 address; set one or the other."
                        .into(),
                );
            }
            check_hostname(target)?;
        }
        Ok(())
    }

    // a CNAME stands alone
    pub fn contents(&self) -> Vec<(&'static str, String)> {
        if let Some(target) = set(&self.cname) {
            return vec![("CNAME", normalize_name(target))];
        }
        let mut out = Vec::new();
        if let Some(v4) = set(&self.ipv4) {
            let text = v4
                .parse::<Ipv4Addr>()
                .map_or_else(|_| v4.to_string(), |a| a.to_string());
            out.push(("A", text));
        }
        if let Some(v6) = set(&self.ipv6) {
            let text = v6
                .parse::<Ipv6Addr>()
                .map_or_else(|_| v6.to_string(), |a| a.to_string());
            out.push(("AAAA", text));
        }
        out
    }
}

fn check_hostname(target: &str) -> Result<(), String> {
    let name = target.strip_suffix('.').unwrap_or(target);
    if name.is_empty() || name.len() > 253 {
        return Err("The CNAME target must be between 1 and 253 characters long.".into());
    }
    let numeric_end = name
        .rsplit('.')
        .next()
        .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()));
    if name.parse::<IpAddr>().is_ok() || numeric_end {
        return Err("The CNAME target must be a hostname, not an IP address.".into());
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(
                "Each part of the CNAME target between dots must be 1 to 63 characters long."
                    .into(),
            );
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("The CNAME target may only use letters, digits, hyphens and dots.".into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("A part of the CNAME target cannot start or end with a hyphen.".into());
        }
    }
    Ok(())
}

// `host` is as the site stores it: a plain name or a wildcard such as `*.example.com`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteHost {
    pub host: String,
    pub site_id: String,
    pub node: String,
    pub cloudflare_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ProxyPolicy {
    // proxied when any site on that host is `cloudflare_only`
    #[default]
    Follow,
    Always,
    Never,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanOptions {
    pub proxy: ProxyPolicy,
    // seconds, or `TTL_AUTO`
    pub ttl: u32,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            proxy: ProxyPolicy::Follow,
            ttl: TTL_AUTO,
        }
    }
}

// `key` identifies the zone to the caller and is opaque here
#[derive(Clone, Debug)]
pub struct ZoneInput<'a> {
    pub key: String,
    pub kind: ProviderKind,
    pub zone: &'a Zone,
    pub records: &'a [Record],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ItemKind {
    Create,
    Update,
    Stale,
    Conflict,
    Keep,
    NoZone,
    NoAddress,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanItem {
    // empty for `NoZone` and `NoAddress`
    pub zone_key: String,
    pub host: String,
    pub kind: ItemKind,
    // set for `Create`, `Update` and `Stale` (a delete)
    pub change: Option<Change>,
    pub reason: String,
    // the default tick: on for `Create` and `Update` only
    pub selected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Plan {
    pub items: Vec<PlanItem>,
}

impl Plan {
    pub fn count(&self, kind: ItemKind) -> usize {
        self.items.iter().filter(|i| i.kind == kind).count()
    }

    pub fn changes(&self) -> Vec<(String, Change)> {
        self.items
            .iter()
            .filter(|i| i.selected)
            .filter_map(|i| i.change.clone().map(|c| (i.zone_key.clone(), c)))
            .collect()
    }
}

pub fn managed_comment(site_id: &str, node: &str) -> String {
    format!("{MARKER}{site_id} on {node}")
}

// the longest matching zone name wins; the first one wins a tie
pub fn zone_for_host<'a>(host: &str, zones: &'a [ZoneInput<'a>]) -> Option<&'a ZoneInput<'a>> {
    let host = normalize_name(host);
    let host = host.strip_prefix("*.").unwrap_or(&host);
    let mut best: Option<(usize, &'a ZoneInput<'a>)> = None;
    for input in zones {
        let name = normalize_name(&input.zone.name);
        if name.is_empty() {
            continue;
        }
        let covers = host == name
            || host
                .strip_suffix(name.as_str())
                .is_some_and(|rest| rest.ends_with('.'));
        if covers && best.is_none_or(|(len, _)| name.len() > len) {
            best = Some((name.len(), input));
        }
    }
    best.map(|(_, input)| input)
}

#[derive(Default)]
struct HostGroup {
    sites: BTreeSet<(String, String)>,
    cloudflare_only: bool,
}

pub fn build_plan(
    hosts: &[SiteHost],
    addresses: &BTreeMap<String, NodeAddress>,
    zones: &[ZoneInput],
    opts: &PlanOptions,
) -> Plan {
    let mut groups: BTreeMap<String, HostGroup> = BTreeMap::new();
    for h in hosts {
        let name = normalize_name(&h.host);
        if name.is_empty() {
            continue;
        }
        let group = groups.entry(name).or_default();
        group.sites.insert((h.site_id.clone(), h.node.clone()));
        group.cloudflare_only |= h.cloudflare_only;
    }

    let mut items: Vec<PlanItem> = Vec::new();
    for (host, group) in &groups {
        let Some(zone) = zone_for_host(host, zones) else {
            items.push(item(
                "",
                host,
                ItemKind::NoZone,
                None,
                format!("No connected zone covers {host}"),
            ));
            continue;
        };

        let nodes: BTreeSet<&str> = group.sites.iter().map(|(_, n)| n.as_str()).collect();
        let mut usable: BTreeSet<&str> = BTreeSet::new();
        for node in nodes {
            let problem = match addresses.get(node) {
                None => Some(format!("Node {node} has no public address")),
                Some(a) if a.is_empty() => Some(format!("Node {node} has no public address")),
                Some(a) => a
                    .validate()
                    .err()
                    .map(|e| format!("Node {node} has an address that cannot be used: {e}")),
            };
            match problem {
                Some(reason) => items.push(item("", host, ItemKind::NoAddress, None, reason)),
                None => {
                    usable.insert(node);
                }
            }
        }

        // the first site and node, in sorted order, to produce a record names it in the comment
        let mut desired: BTreeMap<(String, String), String> = BTreeMap::new();
        for (site, node) in &group.sites {
            if !usable.contains(node.as_str()) {
                continue;
            }
            let Some(address) = addresses.get(node) else {
                continue;
            };
            for (rtype, content) in address.contents() {
                desired
                    .entry((rtype.to_string(), content))
                    .or_insert_with(|| managed_comment(site, node));
            }
        }
        if desired.is_empty() {
            continue;
        }

        let ctx = Ctx {
            zone,
            caps: zone.kind.capabilities(),
            opts,
            cloudflare_only: group.cloudflare_only,
            host,
        };
        ctx.plan_host(&desired, &mut items);
    }

    for input in zones {
        for r in input.records {
            if !(r.editable() && r.proxy_type() && r.comment.starts_with(MARKER)) {
                continue;
            }
            let name = normalize_name(&r.name);
            if groups.contains_key(&name) {
                continue;
            }
            items.push(item(
                &input.key,
                &name,
                ItemKind::Stale,
                Some(Change::Delete(r.clone())),
                "No site uses this host any more".into(),
            ));
        }
    }

    items.sort_by_cached_key(sort_key);

    // a record id is changed by at most one item
    let mut touched: HashSet<(String, String)> = HashSet::new();
    items.retain(|it| {
        let id = match &it.change {
            Some(Change::Update { before, .. }) => &before.id,
            Some(Change::Delete(r)) => &r.id,
            _ => return true,
        };
        id.is_empty() || touched.insert((it.zone_key.clone(), id.clone()))
    });

    Plan { items }
}

fn item(
    zone_key: &str,
    host: &str,
    kind: ItemKind,
    change: Option<Change>,
    reason: String,
) -> PlanItem {
    PlanItem {
        zone_key: zone_key.to_string(),
        host: host.to_string(),
        kind,
        change,
        reason,
        selected: matches!(kind, ItemKind::Create | ItemKind::Update),
    }
}

type SortKey = (String, String, u8, String, String, String, String);

fn sort_key(it: &PlanItem) -> SortKey {
    let rank = match it.kind {
        ItemKind::Create => 0,
        ItemKind::Update => 1,
        ItemKind::Stale => 2,
        ItemKind::Conflict => 3,
        ItemKind::NoZone => 4,
        ItemKind::NoAddress => 5,
        ItemKind::Keep => 6,
    };
    let (rtype, content, id) = match &it.change {
        Some(Change::Create(r)) => (r.rtype.clone(), r.content.clone(), String::new()),
        Some(Change::Delete(r)) => (r.rtype.clone(), r.content.clone(), r.id.clone()),
        Some(Change::Update { before, after }) => (
            after.rtype.clone(),
            after.content.clone(),
            before.id.clone(),
        ),
        None => (String::new(), String::new(), String::new()),
    };
    (
        it.zone_key.clone(),
        it.host.clone(),
        rank,
        content,
        rtype,
        id,
        it.reason.clone(),
    )
}

struct Ctx<'a> {
    zone: &'a ZoneInput<'a>,
    caps: Capabilities,
    opts: &'a PlanOptions,
    cloudflare_only: bool,
    host: &'a str,
}

impl Ctx<'_> {
    fn item(&self, kind: ItemKind, change: Option<Change>, reason: String) -> PlanItem {
        item(&self.zone.key, self.host, kind, change, reason)
    }

    fn ttl(&self) -> u32 {
        if self.opts.ttl == TTL_AUTO && self.caps.auto_ttl {
            return TTL_AUTO;
        }
        let ttl = if self.opts.ttl == TTL_AUTO {
            FALLBACK_TTL
        } else {
            self.opts.ttl
        };
        ttl.clamp(self.caps.min_ttl, self.caps.max_ttl)
    }

    fn record(&self, rtype: &str, content: &str, comment: &str) -> Record {
        let mut r = Record {
            rtype: rtype.to_string(),
            name: self.host.to_string(),
            content: content.to_string(),
            ..Record::default()
        };
        r.proxiable = self.caps.proxy && r.proxy_type();
        r.proxied = r.proxiable
            && match self.opts.proxy {
                ProxyPolicy::Follow => self.cloudflare_only,
                ProxyPolicy::Always => true,
                ProxyPolicy::Never => false,
            };
        r.ttl = if r.proxied { TTL_AUTO } else { self.ttl() };
        if self.caps.comments {
            r.comment = match self.zone.zone.max_comment(self.zone.kind) {
                Some(max) => comment.chars().take(max).collect(),
                None => comment.to_string(),
            };
        }
        r
    }

    // a comment the person wrote is kept
    fn merged(&self, existing: &Record, want: &Record) -> Record {
        let mut after = existing.clone();
        after.content = want.content.clone();
        after.ttl = want.ttl;
        after.proxied = want.proxied;
        let own = !existing.comment.is_empty() && !existing.comment.starts_with(MARKER);
        if self.caps.comments && !own {
            after.comment = want.comment.clone();
        }
        after
    }

    fn plan_host(&self, desired: &BTreeMap<(String, String), String>, items: &mut Vec<PlanItem>) {
        let host = self.host;
        let cname_targets = desired.keys().filter(|k| k.0 == "CNAME").count();
        let wants_addr = desired.keys().any(|k| k.0 != "CNAME");

        if cname_targets > 1 || (cname_targets == 1 && wants_addr) {
            items.push(self.item(
                ItemKind::Conflict,
                None,
                format!("{host} cannot have a CNAME next to other records"),
            ));
            return;
        }
        let zone_name = normalize_name(&self.zone.zone.name);
        if cname_targets == 1 && host == zone_name && self.zone.kind != ProviderKind::Cloudflare {
            items.push(self.item(
                ItemKind::Conflict,
                None,
                format!(
                    "A CNAME cannot sit at the zone apex here. Point {host} at an address instead."
                ),
            ));
            return;
        }

        let existing: Vec<&Record> = self
            .zone
            .records
            .iter()
            .filter(|r| r.editable() && normalize_name(&r.name) == host)
            .collect();
        let has_cname = existing.iter().any(|r| r.rtype == "CNAME");
        let has_addr = existing.iter().any(|r| r.rtype == "A" || r.rtype == "AAAA");
        if wants_addr && has_cname {
            items.push(self.item(
                ItemKind::Conflict,
                None,
                format!("{host} already has a CNAME record, so A and AAAA records cannot be added"),
            ));
            return;
        }
        if cname_targets == 1 && has_addr {
            items.push(self.item(
                ItemKind::Conflict,
                None,
                format!("{host} already has A or AAAA records, so a CNAME cannot be added"),
            ));
            return;
        }

        for rtype in ["A", "AAAA", "CNAME"] {
            let mut wanted: Vec<Record> = Vec::new();
            for ((t, content), comment) in desired {
                if t.as_str() == rtype {
                    wanted.push(self.record(rtype, content, comment));
                }
            }
            let mut held: Vec<&Record> = existing
                .iter()
                .copied()
                .filter(|r| r.rtype == rtype)
                .collect();
            held.sort_by(|a, b| a.content.cmp(&b.content).then_with(|| a.id.cmp(&b.id)));
            self.plan_type(rtype, wanted, &held, items);
        }
    }

    fn plan_type(
        &self,
        rtype: &str,
        wanted: Vec<Record>,
        held: &[&Record],
        items: &mut Vec<PlanItem>,
    ) {
        let mut used = vec![false; held.len()];
        let mut unmatched: Vec<Record> = Vec::new();

        for want in wanted {
            let found = (0..held.len())
                .find(|&i| !used[i] && same_content(rtype, &held[i].content, &want.content));
            let Some(i) = found else {
                unmatched.push(want);
                continue;
            };
            used[i] = true;
            let existing = held[i];
            let mut after = self.merged(existing, &want);
            after.content = existing.content.clone();
            let diffs = differences(existing, &after);
            if diffs.is_empty() {
                items.push(self.item(
                    ItemKind::Keep,
                    None,
                    format!("Already points at {}", want.content),
                ));
            } else {
                items.push(self.item(
                    ItemKind::Update,
                    Some(Change::Update {
                        before: existing.clone(),
                        after,
                    }),
                    capitalise(&diffs.join(", ")),
                ));
            }
        }

        let free: Vec<usize> = (0..held.len()).filter(|&i| !used[i]).collect();
        let mut free = free.into_iter();
        for want in unmatched {
            match free.next() {
                Some(i) => {
                    let existing = held[i];
                    let after = self.merged(existing, &want);
                    items.push(self.item(
                        ItemKind::Update,
                        Some(Change::Update {
                            before: existing.clone(),
                            after,
                        }),
                        format!(
                            "Points at {}, the node is at {}",
                            existing.content, want.content
                        ),
                    ));
                }
                None => {
                    let reason = format!("No {} record points at {}", want.rtype, want.content);
                    items.push(self.item(ItemKind::Create, Some(Change::Create(want)), reason));
                }
            }
        }
        for i in free {
            if held[i].comment.starts_with(MARKER) {
                items.push(self.item(
                    ItemKind::Stale,
                    Some(Change::Delete(held[i].clone())),
                    "No site uses this record any more".into(),
                ));
            }
        }
    }
}

fn same_content(rtype: &str, a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    match rtype {
        "AAAA" => match (a.parse::<Ipv6Addr>(), b.parse::<Ipv6Addr>()) {
            (Ok(x), Ok(y)) => x == y,
            _ => a == b,
        },
        "CNAME" => normalize_name(a) == normalize_name(b),
        _ => a == b,
    }
}

fn differences(before: &Record, after: &Record) -> Vec<String> {
    let mut parts = Vec::new();
    if before.ttl != after.ttl {
        parts.push(format!(
            "TTL {} to {}",
            ttl_label(before.ttl),
            ttl_label(after.ttl)
        ));
    }
    if before.proxied != after.proxied {
        parts.push(format!(
            "proxy {} to {}",
            on_off(before.proxied),
            on_off(after.proxied)
        ));
    }
    if before.comment != after.comment {
        if before.comment.is_empty() {
            parts.push("comment added".to_string());
        } else {
            parts.push("comment changed".to_string());
        }
    }
    parts
}

fn ttl_label(ttl: u32) -> String {
    if ttl == TTL_AUTO {
        "Auto".to_string()
    } else {
        ttl.to_string()
    }
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

fn capitalise(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(name: &str) -> Zone {
        Zone {
            id: name.into(),
            name: name.into(),
            ..Zone::default()
        }
    }

    fn rec(id: &str, rtype: &str, name: &str, content: &str, ttl: u32, comment: &str) -> Record {
        Record {
            id: id.into(),
            rtype: rtype.into(),
            name: name.into(),
            content: content.into(),
            ttl,
            comment: comment.into(),
            ..Record::default()
        }
    }

    fn site(host: &str, site_id: &str, node: &str, cloudflare_only: bool) -> SiteHost {
        SiteHost {
            host: host.into(),
            site_id: site_id.into(),
            node: node.into(),
            cloudflare_only,
        }
    }

    fn v4(ip: &str) -> NodeAddress {
        NodeAddress {
            ipv4: Some(ip.into()),
            ..NodeAddress::default()
        }
    }

    fn v6(ip: &str) -> NodeAddress {
        NodeAddress {
            ipv6: Some(ip.into()),
            ..NodeAddress::default()
        }
    }

    fn cname(target: &str) -> NodeAddress {
        NodeAddress {
            cname: Some(target.into()),
            ..NodeAddress::default()
        }
    }

    fn addrs(list: &[(&str, NodeAddress)]) -> BTreeMap<String, NodeAddress> {
        list.iter()
            .map(|(n, a)| (n.to_string(), a.clone()))
            .collect()
    }

    fn opts(ttl: u32) -> PlanOptions {
        PlanOptions {
            ttl,
            ..PlanOptions::default()
        }
    }

    fn run(
        kind: ProviderKind,
        zone_name: &str,
        records: &[Record],
        hosts: &[SiteHost],
        addresses: &BTreeMap<String, NodeAddress>,
        options: &PlanOptions,
    ) -> Plan {
        let z = zone(zone_name);
        let inputs = [ZoneInput {
            key: format!("{}:{zone_name}", kind.slug()),
            kind,
            zone: &z,
            records,
        }];
        build_plan(hosts, addresses, &inputs, options)
    }

    fn created(plan: &Plan) -> Vec<&Record> {
        plan.items
            .iter()
            .filter_map(|i| match &i.change {
                Some(Change::Create(r)) => Some(r),
                _ => None,
            })
            .collect()
    }

    fn updated(plan: &Plan) -> Vec<(&Record, &Record)> {
        plan.items
            .iter()
            .filter_map(|i| match &i.change {
                Some(Change::Update { before, after }) => Some((before, after)),
                _ => None,
            })
            .collect()
    }

    const MANAGED: &str = "Cite: s1 on n1";

    fn one_host_plan(
        kind: ProviderKind,
        records: &[Record],
        address: NodeAddress,
        options: &PlanOptions,
    ) -> Plan {
        let hosts = [site("www.example.com", "s1", "n1", false)];
        run(
            kind,
            "example.com",
            records,
            &hosts,
            &addrs(&[("n1", address)]),
            options,
        )
    }

    #[test]
    fn creates_two_records_for_one_host_on_two_nodes() {
        let hosts = [
            site("www.example.com", "s1", "n1", false),
            site("www.example.com", "s1", "n2", false),
        ];
        let a = addrs(&[("n1", v4("192.0.2.1")), ("n2", v4("192.0.2.2"))]);
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &[],
            &hosts,
            &a,
            &opts(300),
        );
        assert_eq!(plan.items.len(), 2);
        assert_eq!(plan.count(ItemKind::Create), 2);
        let recs = created(&plan);
        assert_eq!(recs[0].content, "192.0.2.1");
        assert_eq!(recs[1].content, "192.0.2.2");
        assert_eq!(recs[0].comment, "Cite: s1 on n1");
        assert_eq!(recs[1].comment, "Cite: s1 on n2");
        assert_eq!(recs[0].rtype, "A");
        assert_eq!(recs[0].name, "www.example.com");
        assert_eq!(recs[0].ttl, 300);
        assert!(!recs[0].proxied);
        assert_eq!(recs[0].id, "");
        assert!(plan.items.iter().all(|i| i.selected
            && i.zone_key == "hetzner:example.com"
            && i.host == "www.example.com"));
    }

    #[test]
    fn identical_contents_from_two_nodes_make_one_record_named_for_the_first() {
        let hosts = [
            site("www.example.com", "s2", "n2", false),
            site("www.example.com", "s1", "n1", false),
        ];
        let a = addrs(&[("n1", v4("192.0.2.1")), ("n2", v4("192.0.2.1"))]);
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &[],
            &hosts,
            &a,
            &opts(300),
        );
        let recs = created(&plan);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].comment, "Cite: s1 on n1");
    }

    #[test]
    fn keeps_a_record_that_is_already_correct() {
        let existing = [rec("r1", "A", "www.example.com", "192.0.2.1", 300, MANAGED)];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            v4("192.0.2.1"),
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        let it = &plan.items[0];
        assert_eq!(it.kind, ItemKind::Keep);
        assert!(it.change.is_none());
        assert!(!it.selected);
        assert_eq!(it.reason, "Already points at 192.0.2.1");
        assert!(plan.changes().is_empty());
    }

    #[test]
    fn updates_a_record_whose_content_changed() {
        let existing = [rec("r1", "A", "www.example.com", "192.0.2.9", 300, MANAGED)];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            v4("192.0.2.1"),
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::Update);
        assert!(plan.items[0].selected);
        assert_eq!(
            plan.items[0].reason,
            "Points at 192.0.2.9, the node is at 192.0.2.1"
        );
        let (before, after) = updated(&plan)[0];
        assert_eq!(before.content, "192.0.2.9");
        assert_eq!(after.content, "192.0.2.1");
        assert_eq!(after.id, "r1");
        assert_eq!(after.comment, MANAGED);
    }

    #[test]
    fn updates_ttl_and_proxy_and_says_what_differs() {
        let hosts = [site("www.example.com", "s1", "n1", true)];
        let a = addrs(&[("n1", v4("192.0.2.1"))]);
        let existing = [rec("r1", "A", "www.example.com", "192.0.2.1", 300, MANAGED)];
        let plan = run(
            ProviderKind::Cloudflare,
            "example.com",
            &existing,
            &hosts,
            &a,
            &PlanOptions::default(),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::Update);
        assert_eq!(plan.items[0].reason, "TTL 300 to Auto, proxy off to on");
        let (_, after) = updated(&plan)[0];
        assert!(after.proxied);
        assert_eq!(after.ttl, TTL_AUTO);
        assert_eq!(after.content, "192.0.2.1");
    }

    #[test]
    fn proxy_follows_cloudflare_only_where_the_provider_has_one() {
        let a = addrs(&[("n1", v4("192.0.2.1"))]);
        let plan_for = |kind, cf_only, options: &PlanOptions| {
            let hosts = [site("www.example.com", "s1", "n1", cf_only)];
            run(kind, "example.com", &[], &hosts, &a, options)
        };

        let plan = plan_for(ProviderKind::Cloudflare, true, &PlanOptions::default());
        let r = created(&plan)[0].clone();
        assert!(r.proxied && r.proxiable);
        assert_eq!(r.ttl, TTL_AUTO);

        let plan = plan_for(ProviderKind::Cloudflare, false, &PlanOptions::default());
        let r = created(&plan)[0].clone();
        assert!(!r.proxied && r.proxiable);

        let never = PlanOptions {
            proxy: ProxyPolicy::Never,
            ttl: TTL_AUTO,
        };
        let plan = plan_for(ProviderKind::Cloudflare, true, &never);
        assert!(!created(&plan)[0].proxied);

        let always = PlanOptions {
            proxy: ProxyPolicy::Always,
            ttl: TTL_AUTO,
        };
        let plan = plan_for(ProviderKind::Cloudflare, false, &always);
        assert!(created(&plan)[0].proxied);

        let plan = plan_for(
            ProviderKind::Hetzner,
            true,
            &PlanOptions {
                proxy: ProxyPolicy::Always,
                ttl: 300,
            },
        );
        let r = created(&plan)[0].clone();
        assert!(!r.proxied && !r.proxiable);
        assert_eq!(r.ttl, 300);
    }

    #[test]
    fn a_proxied_cname_is_proxied_too() {
        let hosts = [site("www.example.com", "s1", "n1", true)];
        let a = addrs(&[("n1", cname("edge.example.net"))]);
        let plan = run(
            ProviderKind::Cloudflare,
            "example.com",
            &[],
            &hosts,
            &a,
            &PlanOptions::default(),
        );
        let r = created(&plan)[0].clone();
        assert_eq!(r.rtype, "CNAME");
        assert!(r.proxied);
    }

    #[test]
    fn ttl_is_mapped_and_clamped_to_the_provider() {
        let plan = one_host_plan(
            ProviderKind::Porkbun,
            &[],
            v4("192.0.2.1"),
            &PlanOptions::default(),
        );
        assert_eq!(created(&plan)[0].ttl, 600);
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &[],
            v4("192.0.2.1"),
            &PlanOptions::default(),
        );
        assert_eq!(created(&plan)[0].ttl, 300);
        let plan = one_host_plan(ProviderKind::DigitalOcean, &[], v4("192.0.2.1"), &opts(10));
        let r = created(&plan)[0].clone();
        assert_eq!(r.ttl, 30);
        assert_eq!(r.comment, "");
        let plan = one_host_plan(ProviderKind::Cloudflare, &[], v4("192.0.2.1"), &opts(5));
        assert_eq!(created(&plan)[0].ttl, 60);
        let plan = one_host_plan(
            ProviderKind::Cloudflare,
            &[],
            v4("192.0.2.1"),
            &PlanOptions::default(),
        );
        assert_eq!(created(&plan)[0].ttl, TTL_AUTO);
    }

    #[test]
    fn a_comment_the_person_wrote_is_kept_on_update() {
        let existing = [rec(
            "r1",
            "A",
            "www.example.com",
            "192.0.2.9",
            300,
            "my note",
        )];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            v4("192.0.2.1"),
            &opts(300),
        );
        let (_, after) = updated(&plan)[0];
        assert_eq!(after.comment, "my note");
        assert_eq!(after.content, "192.0.2.1");

        let existing = [rec(
            "r1",
            "A",
            "www.example.com",
            "192.0.2.1",
            120,
            "my note",
        )];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            v4("192.0.2.1"),
            &opts(300),
        );
        assert_eq!(plan.items[0].reason, "TTL 120 to 300");
        let (_, after) = updated(&plan)[0];
        assert_eq!(after.comment, "my note");
    }

    #[test]
    fn a_managed_comment_that_differs_is_an_update() {
        let existing = [rec(
            "r1",
            "A",
            "www.example.com",
            "192.0.2.1",
            300,
            "Cite: s1 on old",
        )];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            v4("192.0.2.1"),
            &opts(300),
        );
        assert_eq!(plan.items[0].kind, ItemKind::Update);
        assert_eq!(plan.items[0].reason, "Comment changed");
        assert_eq!(updated(&plan)[0].1.comment, MANAGED);

        let existing = [rec("r1", "A", "www.example.com", "192.0.2.1", 300, "")];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            v4("192.0.2.1"),
            &opts(300),
        );
        assert_eq!(plan.items[0].reason, "Comment added");
        assert_eq!(updated(&plan)[0].1.comment, MANAGED);
    }

    #[test]
    fn a_leftover_record_is_deleted_only_when_marked() {
        let existing = [
            rec("r1", "A", "www.example.com", "192.0.2.1", 300, MANAGED),
            rec(
                "r2",
                "A",
                "www.example.com",
                "192.0.2.7",
                300,
                "Cite: s1 on gone",
            ),
            rec("r3", "A", "www.example.com", "192.0.2.8", 300, "mine"),
            rec("r4", "AAAA", "www.example.com", "2001:db8::9", 300, "mine"),
        ];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            v4("192.0.2.1"),
            &opts(300),
        );
        assert_eq!(plan.items.len(), 2);
        assert_eq!(plan.count(ItemKind::Keep), 1);
        assert_eq!(plan.count(ItemKind::Stale), 1);
        let stale = plan
            .items
            .iter()
            .find(|i| i.kind == ItemKind::Stale)
            .unwrap();
        assert!(!stale.selected);
        assert_eq!(stale.reason, "No site uses this record any more");
        match &stale.change {
            Some(Change::Delete(r)) => assert_eq!(r.id, "r2"),
            other => panic!("expected a delete, got {other:?}"),
        }
    }

    #[test]
    fn a_marked_record_of_a_type_no_node_offers_any_more_is_stale() {
        let existing = [
            rec("r1", "A", "www.example.com", "192.0.2.1", 300, MANAGED),
            rec("r2", "AAAA", "www.example.com", "2001:db8::1", 300, MANAGED),
        ];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            v4("192.0.2.1"),
            &opts(300),
        );
        assert_eq!(plan.count(ItemKind::Keep), 1);
        assert_eq!(plan.count(ItemKind::Stale), 1);
    }

    #[test]
    fn marked_records_of_a_host_no_site_uses_are_stale() {
        let existing = [
            rec("r1", "A", "old.example.com", "192.0.2.1", 300, MANAGED),
            rec("r2", "A", "mine.example.com", "192.0.2.2", 300, ""),
            rec(
                "r3",
                "TXT",
                "txt.example.com",
                "hello",
                300,
                "Cite: s1 on n1",
            ),
            rec(
                "r4",
                "CNAME",
                "*.old.example.com",
                "edge.example.net",
                300,
                MANAGED,
            ),
        ];
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &existing,
            &[],
            &BTreeMap::new(),
            &opts(300),
        );
        assert_eq!(plan.items.len(), 2);
        assert!(
            plan.items
                .iter()
                .all(|i| i.kind == ItemKind::Stale && !i.selected)
        );
        assert_eq!(plan.items[0].host, "*.old.example.com");
        assert_eq!(plan.items[1].host, "old.example.com");
        assert_eq!(plan.items[1].reason, "No site uses this host any more");
        assert!(plan.changes().is_empty());
    }

    #[test]
    fn a_cname_next_to_an_address_is_a_conflict() {
        let hosts = [
            site("www.example.com", "s1", "n1", false),
            site("www.example.com", "s1", "n2", false),
        ];
        let a = addrs(&[("n1", v4("192.0.2.1")), ("n2", cname("edge.example.net"))]);
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &[],
            &hosts,
            &a,
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::Conflict);
        assert!(plan.items[0].change.is_none());
        assert!(!plan.items[0].selected);
        assert!(
            plan.items[0]
                .reason
                .contains("cannot have a CNAME next to other records")
        );
    }

    #[test]
    fn two_different_cname_targets_are_a_conflict() {
        let hosts = [
            site("www.example.com", "s1", "n1", false),
            site("www.example.com", "s1", "n2", false),
        ];
        let a = addrs(&[
            ("n1", cname("a.example.net")),
            ("n2", cname("b.example.net")),
        ]);
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &[],
            &hosts,
            &a,
            &opts(300),
        );
        assert_eq!(plan.count(ItemKind::Conflict), 1);
        assert_eq!(plan.items.len(), 1);
    }

    #[test]
    fn an_existing_cname_blocks_addresses_and_the_reverse() {
        let existing = [rec(
            "r1",
            "CNAME",
            "www.example.com",
            "other.example.net",
            300,
            "",
        )];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            v4("192.0.2.1"),
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::Conflict);
        assert!(plan.changes().is_empty());

        let existing = [rec("r1", "A", "www.example.com", "192.0.2.5", 300, "")];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            cname("edge.example.net"),
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::Conflict);
    }

    #[test]
    fn an_apex_cname_is_a_conflict_except_on_cloudflare() {
        let hosts = [site("example.com", "s1", "n1", false)];
        let a = addrs(&[("n1", cname("Edge.Example.Net."))]);

        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &[],
            &hosts,
            &a,
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::Conflict);
        assert!(
            plan.items[0]
                .reason
                .contains("A CNAME cannot sit at the zone apex here")
        );

        let plan = run(
            ProviderKind::Cloudflare,
            "example.com",
            &[],
            &hosts,
            &a,
            &PlanOptions::default(),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::Create);
        let r = created(&plan)[0].clone();
        assert_eq!(r.rtype, "CNAME");
        assert_eq!(r.content, "edge.example.net");
        assert_eq!(r.name, "example.com");
    }

    #[test]
    fn a_cname_matches_an_existing_one_ignoring_case_and_the_trailing_dot() {
        let existing = [rec(
            "r1",
            "CNAME",
            "www.example.com",
            "EDGE.example.net.",
            300,
            MANAGED,
        )];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            cname("edge.example.net"),
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::Keep);
    }

    #[test]
    fn a_host_without_a_zone_is_reported() {
        let hosts = [site("a.other.org", "s1", "n1", false)];
        let a = addrs(&[("n1", v4("192.0.2.1"))]);
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &[],
            &hosts,
            &a,
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        let it = &plan.items[0];
        assert_eq!(it.kind, ItemKind::NoZone);
        assert_eq!(it.zone_key, "");
        assert_eq!(it.reason, "No connected zone covers a.other.org");
        assert!(!it.selected && it.change.is_none());
    }

    #[test]
    fn a_node_without_an_address_is_reported_and_adds_nothing() {
        let hosts = [
            site("www.example.com", "s1", "n1", false),
            site("www.example.com", "s1", "n2", false),
            site("www.example.com", "s1", "n3", false),
            site("www.example.com", "s1", "n4", false),
        ];
        let a = addrs(&[
            ("n1", v4("192.0.2.1")),
            ("n3", NodeAddress::default()),
            ("n4", v4("not an address")),
        ]);
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &[],
            &hosts,
            &a,
            &opts(300),
        );
        assert_eq!(plan.count(ItemKind::Create), 1);
        assert_eq!(plan.count(ItemKind::NoAddress), 3);
        let reasons: Vec<&str> = plan
            .items
            .iter()
            .filter(|i| i.kind == ItemKind::NoAddress)
            .map(|i| i.reason.as_str())
            .collect();
        assert_eq!(reasons[0], "Node n2 has no public address");
        assert_eq!(reasons[1], "Node n3 has no public address");
        assert!(reasons[2].starts_with("Node n4 has an address that cannot be used"));
        assert!(
            plan.items
                .iter()
                .filter(|i| i.kind == ItemKind::NoAddress)
                .all(|i| i.zone_key.is_empty())
        );
    }

    #[test]
    fn a_host_where_no_node_has_an_address_gets_only_no_address_items() {
        let hosts = [site("www.example.com", "s1", "edge-fra", false)];
        let existing = [rec("r1", "A", "www.example.com", "192.0.2.1", 300, MANAGED)];
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &existing,
            &hosts,
            &BTreeMap::new(),
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::NoAddress);
        assert_eq!(plan.items[0].reason, "Node edge-fra has no public address");
    }

    #[test]
    fn a_wildcard_host_maps_to_a_wildcard_record() {
        let hosts = [site("*.Example.com", "s1", "n1", false)];
        let a = addrs(&[("n1", v4("192.0.2.1"))]);
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &[],
            &hosts,
            &a,
            &opts(300),
        );
        assert_eq!(created(&plan)[0].name, "*.example.com");
        assert_eq!(plan.items[0].host, "*.example.com");

        let existing = [rec("r1", "A", "*.example.com", "192.0.2.1", 300, MANAGED)];
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &existing,
            &hosts,
            &a,
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::Keep);
        assert_eq!(plan.items[0].host, "*.example.com");
    }

    #[test]
    fn the_longest_zone_suffix_wins() {
        let parent = zone("example.com");
        let child = zone("sub.example.com");
        let other = zone("example.com");
        let zones = [
            ZoneInput {
                key: "parent".into(),
                kind: ProviderKind::Hetzner,
                zone: &parent,
                records: &[],
            },
            ZoneInput {
                key: "child".into(),
                kind: ProviderKind::Cloudflare,
                zone: &child,
                records: &[],
            },
            ZoneInput {
                key: "twin".into(),
                kind: ProviderKind::Porkbun,
                zone: &other,
                records: &[],
            },
        ];
        let key = |host: &str| zone_for_host(host, &zones).map(|z| z.key.as_str());
        assert_eq!(key("www.sub.example.com"), Some("child"));
        assert_eq!(key("sub.example.com"), Some("child"));
        assert_eq!(key("*.sub.example.com"), Some("child"));
        assert_eq!(key("www.example.com"), Some("parent"));
        assert_eq!(key("example.com"), Some("parent"));
        assert_eq!(key("WWW.Example.COM."), Some("parent"));
        assert_eq!(key("notexample.com"), None);
        assert_eq!(key("example.org"), None);
    }

    #[test]
    fn aaaa_records_compare_as_parsed_addresses() {
        let existing = [rec(
            "r1",
            "AAAA",
            "www.example.com",
            "2001:0db8:0:0:0:0:0:1",
            300,
            MANAGED,
        )];
        let plan = one_host_plan(
            ProviderKind::Hetzner,
            &existing,
            v6("2001:db8::1"),
            &opts(300),
        );
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].kind, ItemKind::Keep);
        assert_eq!(plan.items[0].reason, "Already points at 2001:db8::1");
    }

    #[test]
    fn a_node_with_both_families_gets_both_records() {
        let both = NodeAddress {
            ipv4: Some("192.0.2.1".into()),
            ipv6: Some("2001:db8::1".into()),
            cname: None,
        };
        let plan = one_host_plan(ProviderKind::Hetzner, &[], both, &opts(300));
        let kinds: Vec<&str> = created(&plan).iter().map(|r| r.rtype.as_str()).collect();
        assert_eq!(kinds.len(), 2);
        assert!(kinds.contains(&"A") && kinds.contains(&"AAAA"));
    }

    #[test]
    fn node_addresses_are_validated() {
        assert!(NodeAddress::default().validate().is_ok());
        assert!(NodeAddress::default().is_empty());
        assert!(v4("192.0.2.1").validate().is_ok());
        assert!(!v4("192.0.2.1").is_empty());
        let bad4 = v4("300.1.1.1").validate().unwrap_err();
        assert!(bad4.contains("IPv4"));
        assert!(v4("2001:db8::1").validate().is_err());
        assert!(v6("2001:db8::1").validate().is_ok());
        assert!(v6("::1").validate().is_ok());
        assert!(v6("192.0.2.1").validate().unwrap_err().contains("IPv6"));
        assert!(cname("edge.example.net").validate().is_ok());
        assert!(cname("edge.example.net.").validate().is_ok());
        assert!(cname("edge").validate().is_ok());
        assert!(cname("192.0.2.1").validate().unwrap_err().contains("CNAME"));
        assert!(cname("2001:db8::1").validate().is_err());
        assert!(cname("-bad.example.net").validate().is_err());
        assert!(cname("bad-.example.net").validate().is_err());
        assert!(cname("a..b").validate().is_err());
        assert!(cname("has space.example.net").validate().is_err());
        assert!(cname("under_score.example.net").validate().is_err());
        assert!(
            cname(&format!("{}.example.net", "a".repeat(63)))
                .validate()
                .is_ok()
        );
        assert!(
            cname(&format!("{}.example.net", "a".repeat(64)))
                .validate()
                .is_err()
        );
        let long = format!("{0}.{0}.{0}.{0}.net", "a".repeat(63));
        assert!(long.len() > 253);
        assert!(cname(&long).validate().is_err());
        let mixed = NodeAddress {
            ipv4: Some("192.0.2.1".into()),
            ipv6: None,
            cname: Some("edge.example.net".into()),
        };
        assert!(mixed.validate().unwrap_err().contains("CNAME"));
    }

    #[test]
    fn node_address_contents_are_normalised() {
        assert_eq!(
            v4(" 192.0.2.1 ").contents(),
            vec![("A", "192.0.2.1".to_string())]
        );
        assert_eq!(
            v6("2001:0db8:0:0:0:0:0:1").contents(),
            vec![("AAAA", "2001:db8::1".to_string())]
        );
        assert_eq!(
            cname("Edge.Example.NET.").contents(),
            vec![("CNAME", "edge.example.net".to_string())]
        );
        let both = NodeAddress {
            ipv4: Some("192.0.2.1".into()),
            ipv6: Some("2001:db8::1".into()),
            cname: None,
        };
        assert_eq!(both.contents().len(), 2);
        assert!(NodeAddress::default().contents().is_empty());
    }

    #[test]
    fn managed_comments_carry_the_marker() {
        assert_eq!(managed_comment("s1", "n1"), "Cite: s1 on n1");
        assert!(managed_comment("s1", "n1").starts_with(MARKER));
    }

    #[test]
    fn changes_honour_the_ticks_and_keep_item_order() {
        let hosts = [
            site("www.example.com", "s1", "n1", false),
            site("www.example.com", "s1", "n2", false),
        ];
        let a = addrs(&[("n1", v4("192.0.2.1")), ("n2", v4("192.0.2.2"))]);
        let mut plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &[],
            &hosts,
            &a,
            &opts(300),
        );
        let all = plan.changes();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].0, "hetzner:example.com");
        match (&all[0].1, &all[1].1) {
            (Change::Create(x), Change::Create(y)) => {
                assert_eq!(x.content, "192.0.2.1");
                assert_eq!(y.content, "192.0.2.2");
            }
            other => panic!("expected two creates, got {other:?}"),
        }
        plan.items[0].selected = false;
        let rest = plan.changes();
        assert_eq!(rest.len(), 1);
        assert!(matches!(&rest[0].1, Change::Create(r) if r.content == "192.0.2.2"));

        let existing = [rec("r1", "A", "old.example.com", "192.0.2.1", 300, MANAGED)];
        let mut plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &existing,
            &[],
            &BTreeMap::new(),
            &opts(300),
        );
        assert!(plan.changes().is_empty());
        plan.items[0].selected = true;
        assert_eq!(plan.changes().len(), 1);
    }

    #[test]
    fn the_plan_does_not_depend_on_input_order() {
        let cf_zone = zone("example.com");
        let hz_zone = zone("example.org");
        let cf_records = vec![
            rec("c1", "A", "www.example.com", "192.0.2.1", 300, ""),
            rec(
                "c2",
                "A",
                "api.example.com",
                "192.0.2.8",
                300,
                "Cite: s2 on n2",
            ),
            rec("c3", "A", "old.example.com", "192.0.2.9", 300, MANAGED),
            rec(
                "c4",
                "A",
                "api.example.com",
                "192.0.2.77",
                300,
                "Cite: s2 on gone",
            ),
        ];
        let hz_records = vec![
            rec(
                "h1",
                "A",
                "app.example.org",
                "192.0.2.50",
                300,
                "Cite: s3 on n3",
            ),
            rec(
                "h2",
                "A",
                "app.example.org",
                "192.0.2.51",
                300,
                "Cite: s3 on n3",
            ),
        ];
        let hosts = vec![
            site("www.example.com", "s1", "n1", true),
            site("www.example.com", "s4", "n2", false),
            site("api.example.com", "s2", "n2", false),
            site("app.example.org", "s3", "n3", false),
            site("lost.example.net", "s5", "n1", false),
            site("db.example.com", "s6", "n9", false),
        ];
        let a = addrs(&[
            ("n1", v4("192.0.2.1")),
            ("n2", v4("192.0.2.2")),
            ("n3", v4("192.0.2.3")),
        ]);
        let o = opts(300);

        let forward = [
            ZoneInput {
                key: "cf".into(),
                kind: ProviderKind::Cloudflare,
                zone: &cf_zone,
                records: &cf_records,
            },
            ZoneInput {
                key: "hz".into(),
                kind: ProviderKind::Hetzner,
                zone: &hz_zone,
                records: &hz_records,
            },
        ];
        let plan = build_plan(&hosts, &a, &forward, &o);

        let rev_hosts: Vec<SiteHost> = hosts.iter().rev().cloned().collect();
        let rev_cf: Vec<Record> = cf_records.iter().rev().cloned().collect();
        let rev_hz: Vec<Record> = hz_records.iter().rev().cloned().collect();
        let backward = [
            ZoneInput {
                key: "hz".into(),
                kind: ProviderKind::Hetzner,
                zone: &hz_zone,
                records: &rev_hz,
            },
            ZoneInput {
                key: "cf".into(),
                kind: ProviderKind::Cloudflare,
                zone: &cf_zone,
                records: &rev_cf,
            },
        ];
        let reversed = build_plan(&rev_hosts, &a, &backward, &o);

        assert_eq!(plan, reversed);
        assert!(plan.items.len() >= 8);
        assert_eq!(plan.count(ItemKind::NoZone), 1);
        assert_eq!(plan.count(ItemKind::NoAddress), 1);
        assert_eq!(plan.count(ItemKind::Stale), 3);

        let mut ids = HashSet::new();
        for it in &plan.items {
            let id = match &it.change {
                Some(Change::Update { before, .. }) => before.id.clone(),
                Some(Change::Delete(r)) => r.id.clone(),
                _ => continue,
            };
            assert!(
                ids.insert((it.zone_key.clone(), id)),
                "two items change one record"
            );
        }

        let keys: Vec<(&str, &str)> = plan
            .items
            .iter()
            .map(|i| (i.zone_key.as_str(), i.host.as_str()))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn an_unmatched_marked_record_is_reused_before_a_new_one_is_created() {
        let existing = [
            rec("r1", "A", "www.example.com", "192.0.2.1", 300, MANAGED),
            rec(
                "r2",
                "A",
                "www.example.com",
                "192.0.2.7",
                300,
                "Cite: s1 on gone",
            ),
        ];
        let hosts = [
            site("www.example.com", "s1", "n1", false),
            site("www.example.com", "s1", "n2", false),
        ];
        let a = addrs(&[("n1", v4("192.0.2.1")), ("n2", v4("192.0.2.2"))]);
        let plan = run(
            ProviderKind::Hetzner,
            "example.com",
            &existing,
            &hosts,
            &a,
            &opts(300),
        );
        let kinds: Vec<ItemKind> = plan.items.iter().map(|i| i.kind).collect();
        assert_eq!(kinds, vec![ItemKind::Update, ItemKind::Keep]);
        let (before, after) = updated(&plan)[0];
        assert_eq!(before.id, "r2");
        assert_eq!(after.content, "192.0.2.2");
    }
}
