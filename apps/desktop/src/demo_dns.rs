use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use cite_client::ClientError;
use cite_client::dns::plan::managed_comment;
use cite_client::dns::{
    ApplyReport, Change, ProviderKind, Record, TTL_AUTO, Verified, Zone, validate_record,
};

use crate::config::{DnsConfig, DnsNodeAddr, DnsProviderMeta};

pub const DEMO_CLOUDFLARE_ID: &str = "demo-cloudflare";
pub const DEMO_HETZNER_ID: &str = "demo-hetzner";

pub fn demo_dns_config() -> DnsConfig {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        "edge-fra".to_string(),
        DnsNodeAddr {
            ipv4: Some("203.0.113.10".into()),
            ipv6: Some("2001:db8:10::10".into()),
            cname: None,
        },
    );
    nodes.insert(
        "edge-iad".to_string(),
        DnsNodeAddr {
            ipv4: Some("203.0.113.20".into()),
            ipv6: None,
            cname: None,
        },
    );
    DnsConfig {
        providers: vec![
            DnsProviderMeta {
                id: DEMO_CLOUDFLARE_ID.into(),
                kind: "cloudflare".into(),
                label: "Cloudflare (demo)".into(),
            },
            DnsProviderMeta {
                id: DEMO_HETZNER_ID.into(),
                kind: "hetzner".into(),
                label: "Hetzner (demo)".into(),
            },
        ],
        nodes,
        ..DnsConfig::default()
    }
}

struct State {
    zones: Vec<Zone>,
    records: BTreeMap<String, Vec<Record>>,
    next_id: u64,
}

// in-memory provider account that keeps its edits while the app runs
pub struct DemoDns {
    kind: ProviderKind,
    state: Mutex<State>,
}

fn rec(id: &str, rtype: &str, name: &str, content: &str, ttl: u32, comment: &str) -> Record {
    Record {
        id: id.into(),
        rtype: rtype.into(),
        name: name.into(),
        content: content.into(),
        ttl,
        comment: comment.into(),
        proxiable: matches!(rtype, "A" | "AAAA" | "CNAME"),
        ..Record::default()
    }
}

fn cloudflare_seed() -> (Vec<Zone>, BTreeMap<String, Vec<Record>>) {
    let zone = Zone {
        id: "demo-zone-example-com".into(),
        name: "example.com".into(),
        status: Some("active".into()),
        nameservers: vec![
            "ada.ns.cloudflare.com".into(),
            "bob.ns.cloudflare.com".into(),
        ],
        account: Some("Acme".into()),
        plan: Some("Pro Website".into()),
        paused: false,
    };
    let proxied = |mut r: Record| {
        r.proxied = true;
        r.ttl = TTL_AUTO;
        r
    };
    let mut mx = rec("r-mx", "MX", "example.com", "mail.example.com", 3600, "");
    mx.priority = Some(10);
    let mut tagged = rec(
        "r-status",
        "CNAME",
        "status.example.com",
        "stats.upstream.example",
        TTL_AUTO,
        "Uptime page",
    );
    tagged.tags = vec!["team:ops".into()];
    let records = vec![
        proxied(rec(
            "r-apex",
            "A",
            "example.com",
            "203.0.113.10",
            TTL_AUTO,
            "",
        )),
        proxied(rec(
            "r-shop",
            "A",
            "shop.example.com",
            "203.0.113.10",
            TTL_AUTO,
            &managed_comment("shop", "edge-fra"),
        )),
        proxied(rec(
            "r-www",
            "A",
            "www.example.com",
            "203.0.113.99",
            TTL_AUTO,
            &managed_comment("shop", "edge-fra"),
        )),
        rec(
            "r-api",
            "A",
            "api.example.com",
            "203.0.113.10",
            300,
            &managed_comment("api", "edge-fra"),
        ),
        proxied(rec(
            "r-old",
            "A",
            "old.example.com",
            "203.0.113.10",
            TTL_AUTO,
            &managed_comment("old", "edge-fra"),
        )),
        mx,
        rec(
            "r-spf",
            "TXT",
            "example.com",
            "v=spf1 include:_spf.example.net -all",
            3600,
            "Mail policy",
        ),
        rec(
            "r-dmarc",
            "TXT",
            "_dmarc.example.com",
            "v=DMARC1; p=quarantine",
            3600,
            "",
        ),
        tagged,
    ];
    let mut map = BTreeMap::new();
    map.insert(zone.id.clone(), records);
    (vec![zone], map)
}

fn hetzner_seed() -> (Vec<Zone>, BTreeMap<String, Vec<Record>>) {
    let zone = Zone {
        id: "demo-zone-example-org".into(),
        name: "example.org".into(),
        status: Some("ok".into()),
        nameservers: vec![
            "hydrogen.ns.hetzner.com".into(),
            "oxygen.ns.hetzner.com".into(),
        ],
        account: None,
        plan: None,
        paused: false,
    };
    let mut mx = rec(
        "h-mx",
        "MX",
        "example.org",
        "mail.example.org",
        3600,
        "Primary mail",
    );
    mx.priority = Some(10);
    let records = vec![
        rec(
            "h-apex",
            "A",
            "example.org",
            "198.51.100.4",
            3600,
            "Landing page",
        ),
        rec("h-www", "CNAME", "www.example.org", "example.org", 3600, ""),
        mx,
        rec("h-txt", "TXT", "example.org", "v=spf1 -all", 3600, ""),
    ];
    let mut map = BTreeMap::new();
    map.insert(zone.id.clone(), records);
    (vec![zone], map)
}

impl DemoDns {
    pub fn new(kind: ProviderKind) -> Self {
        let (zones, records) = match kind {
            ProviderKind::Hetzner => hetzner_seed(),
            _ => cloudflare_seed(),
        };
        Self {
            kind,
            state: Mutex::new(State {
                zones,
                records,
                next_id: 1000,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn verify(&self) -> Result<Verified, ClientError> {
        let zones = self.state().zones.len();
        Ok(Verified {
            summary: format!(
                "Demo credential, {zones} zone{}",
                if zones == 1 { "" } else { "s" }
            ),
            warnings: Vec::new(),
        })
    }

    pub fn list_zones(&self) -> Result<Vec<Zone>, ClientError> {
        Ok(self.state().zones.clone())
    }

    pub fn list_records(&self, zone: &Zone) -> Result<Vec<Record>, ClientError> {
        let state = self.state();
        state
            .records
            .get(&zone.id)
            .cloned()
            .ok_or_else(|| ClientError::Provider(format!("{}: unknown zone", self.kind.label())))
    }

    pub fn apply(&self, zone: &Zone, changes: &[Change]) -> Result<ApplyReport, ClientError> {
        let mut state = self.state();
        let mut report = ApplyReport::default();
        for change in changes {
            let State {
                records, next_id, ..
            } = &mut *state;
            let Some(list) = records.get_mut(&zone.id) else {
                return Err(ClientError::Provider(format!(
                    "{}: unknown zone",
                    self.kind.label()
                )));
            };
            match apply_one(self.kind, list, next_id, change) {
                Ok(()) => report.applied += 1,
                Err(why) => report.failed.push((change.describe(), why)),
            }
        }
        Ok(report)
    }
}

fn apply_one(
    kind: ProviderKind,
    list: &mut Vec<Record>,
    next_id: &mut u64,
    change: &Change,
) -> Result<(), String> {
    let clash = |list: &[Record], r: &Record, skip: &str| {
        list.iter().any(|o| {
            o.id != skip
                && o.name == r.name
                && ((o.rtype == "CNAME") != (r.rtype == "CNAME"))
                && (o.rtype == "CNAME" || r.rtype == "CNAME")
                && matches!(o.rtype.as_str(), "A" | "AAAA" | "CNAME")
                && matches!(r.rtype.as_str(), "A" | "AAAA" | "CNAME")
        })
    };
    match change {
        Change::Create(r) => {
            validate_record(kind, r).map_err(|e| e.to_string())?;
            if list
                .iter()
                .any(|o| o.name == r.name && o.rtype == r.rtype && o.content == r.content)
            {
                return Err("an identical record already exists".into());
            }
            if clash(list, r, "") {
                return Err("a CNAME cannot share a name with an A or AAAA record".into());
            }
            *next_id += 1;
            let mut created = r.clone();
            created.id = format!("demo-{next_id}");
            created.proxiable = created.proxy_type() && kind.capabilities().proxy;
            list.push(created);
            Ok(())
        }
        Change::Update { before, after } => {
            validate_record(kind, after).map_err(|e| e.to_string())?;
            if clash(list, after, &before.id) {
                return Err("a CNAME cannot share a name with an A or AAAA record".into());
            }
            let slot = list
                .iter_mut()
                .find(|o| o.id == before.id)
                .ok_or_else(|| "the record no longer exists".to_string())?;
            let mut updated = after.clone();
            updated.id = slot.id.clone();
            updated.proxiable = updated.proxy_type() && kind.capabilities().proxy;
            *slot = updated;
            Ok(())
        }
        Change::Delete(r) => {
            let at = list
                .iter()
                .position(|o| o.id == r.id)
                .ok_or_else(|| "the record no longer exists".to_string())?;
            list.remove(at);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_accounts_hold_zones_and_apply_edits() {
        let d = DemoDns::new(ProviderKind::Cloudflare);
        let zone = d.list_zones().expect("zones").remove(0);
        let before = d.list_records(&zone).expect("records");
        let mut new = rec("", "A", "docs.example.com", "203.0.113.20", TTL_AUTO, "");
        new.proxiable = true;
        let rep = d
            .apply(&zone, &[Change::Create(new.clone()), Change::Create(new)])
            .expect("apply");
        assert_eq!(rep.applied, 1);
        assert_eq!(
            rep.failed.len(),
            1,
            "the identical second create is refused"
        );
        assert_eq!(
            d.list_records(&zone).expect("records").len(),
            before.len() + 1
        );
    }

    #[test]
    fn demo_refuses_a_cname_next_to_an_address() {
        let d = DemoDns::new(ProviderKind::Cloudflare);
        let zone = d.list_zones().expect("zones").remove(0);
        let cname = rec(
            "",
            "CNAME",
            "shop.example.com",
            "elsewhere.example.net",
            TTL_AUTO,
            "",
        );
        let rep = d.apply(&zone, &[Change::Create(cname)]).expect("apply");
        assert_eq!(rep.applied, 0);
        assert!(rep.failed[0].1.contains("CNAME"));
    }

    #[test]
    fn demo_config_names_both_demo_providers_and_node_addresses() {
        let cfg = demo_dns_config();
        assert_eq!(cfg.providers.len(), 2);
        assert!(cfg.nodes.contains_key("edge-fra"));
        assert!(cfg.node_addresses().values().all(|a| a.validate().is_ok()));
    }
}
