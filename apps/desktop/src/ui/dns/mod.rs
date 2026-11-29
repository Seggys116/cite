// the DNS page: zones and records across every connected provider, edited in bulk, plus a sync with the sites on the nodes

use std::collections::{BTreeMap, BTreeSet};

use cite_client::dns::plan::{ItemKind, Plan};
use cite_client::dns::{ProviderKind, Record, Verified, Zone};
use gpui::{AnyElement, Context, Entity, div, prelude::*, px};

use crate::app::{Console, Load, new_input};
use crate::config::DnsProviderMeta;
use crate::dnsapi::DnsHandle;
use crate::scope::Sequence;
use crate::ui::detail::data::stack;
use crate::ui::input::{InputEvent, TextInput};
use crate::ui::widgets::{BtnKind, btn, id, page_header, tab_bar, tab_item};

mod actions;
mod providers;
mod records;
mod sync;
mod zones;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Zones,
    Records,
    Sync,
    Providers,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Zones, Tab::Records, Tab::Sync, Tab::Providers];

    // the preview names for the tabs that are not the default one.
    pub fn from_view_name(name: &str) -> Option<Tab> {
        match name {
            "dns-records" => Some(Tab::Records),
            "dns-sync" => Some(Tab::Sync),
            "dns-providers" => Some(Tab::Providers),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Tab::Zones => "Zones",
            Tab::Records => "Records",
            Tab::Sync => "Sync with sites",
            Tab::Providers => "Providers",
        }
    }
}

#[derive(Clone)]
pub struct Account {
    pub meta: DnsProviderMeta,
    pub kind: ProviderKind,
    // None when the credential is missing from the keychain or the client could not be built
    pub handle: Option<DnsHandle>,
    pub problem: Option<String>,
}

#[derive(Clone)]
pub struct ZoneEntry {
    pub account: String,
    pub kind: ProviderKind,
    pub provider_label: String,
    pub zone: Zone,
}

impl ZoneEntry {
    pub fn key(&self) -> String {
        format!("{}/{}", self.account, self.zone.id)
    }
}

#[derive(Clone, Default)]
pub struct ZonesData {
    pub entries: Vec<ZoneEntry>,
    // accounts whose zone list could not be read, with the reason
    pub failed: BTreeMap<String, String>,
}

impl ZonesData {
    pub fn entry(&self, key: &str) -> Option<&ZoneEntry> {
        self.entries.iter().find(|e| e.key() == key)
    }
}

pub struct Editor {
    pub zone_key: String,
    pub original: Option<Record>,
    pub rtype: String,
    pub proxied: bool,
}

pub struct ProviderForm {
    pub kind: ProviderKind,
    pub label: Entity<TextInput>,
    // the token, or the API key for a provider that has a key and a secret
    pub key: Entity<TextInput>,
    pub secret: Entity<TextInput>,
    pub busy: bool,
    pub opened_link: bool,
    pub result: Option<Result<Verified, String>>,
}

pub struct NodeForm {
    pub ipv4: Entity<TextInput>,
    pub ipv6: Entity<TextInput>,
    pub cname: Entity<TextInput>,
}

pub struct SyncData {
    pub plan: Plan,
    // the zones the plan was built against, by key, so an item can be sent to its provider
    pub zones: Vec<ZoneEntry>,
    pub hosts: usize,
    // nodes whose sites could not be read, with the reason
    pub failed_nodes: Vec<(String, String)>,
}

pub struct SyncReport {
    pub applied: usize,
    pub failed: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

pub struct SyncState {
    pub load: Load<SyncData>,
    pub seq: Sequence,
    pub ticked: BTreeSet<usize>,
    pub applying: bool,
    pub report: Option<SyncReport>,
    // which kind of item the list shows; None shows all
    pub only: Option<ItemKind>,
}

pub struct State {
    pub tab: Tab,
    pub accounts: Vec<Account>,
    pub zones: Load<ZonesData>,
    pub zone_seq: Sequence,
    pub zone: Option<String>,
    pub records: BTreeMap<String, Load<Vec<Record>>>,
    pub record_seq: Sequence,
    pub filter: Entity<TextInput>,
    pub type_filter: Option<String>,
    pub picked: BTreeSet<String>,
    pub editor: Option<Editor>,
    pub ed_name: Entity<TextInput>,
    pub ed_content: Entity<TextInput>,
    pub ed_ttl: Entity<TextInput>,
    pub ed_priority: Entity<TextInput>,
    pub ed_comment: Entity<TextInput>,
    pub ed_tags: Entity<TextInput>,
    pub bulk_ttl: Entity<TextInput>,
    pub bulk_comment: Entity<TextInput>,
    pub busy: bool,
    // the last failed action on this page, shown until the next one
    pub error: Option<String>,
    pub form: ProviderForm,
    pub addrs: BTreeMap<String, NodeForm>,
    pub ttl_input: Entity<TextInput>,
    pub sync: SyncState,
}

impl State {
    pub fn new(cx: &mut Context<Console>) -> Self {
        let line = |cx: &mut Context<Console>, hint: &str| new_input(cx, hint, |i| i.mono());
        let secret =
            |cx: &mut Context<Console>, hint: &str| new_input(cx, hint, |i| i.mono().masked());
        let filter = new_input(cx, "Filter by name, value or comment", |i| i);
        let ed_name = line(cx, "www or @ for the zone itself");
        for input in [&filter, &ed_name] {
            cx.subscribe(input, |_, _, _: &InputEvent, cx| cx.notify())
                .detach();
        }
        Self {
            tab: Tab::Zones,
            accounts: Vec::new(),
            zones: Load::Idle,
            zone_seq: Sequence::default(),
            zone: None,
            records: BTreeMap::new(),
            record_seq: Sequence::default(),
            filter,
            type_filter: None,
            picked: BTreeSet::new(),
            editor: None,
            ed_name,
            ed_content: line(cx, "Value"),
            ed_ttl: line(cx, "Auto"),
            ed_priority: line(cx, "10"),
            ed_comment: new_input(cx, "Comment", |i| i),
            ed_tags: line(cx, "team:web, env:prod"),
            bulk_ttl: line(cx, "TTL in seconds, or auto"),
            bulk_comment: new_input(cx, "Comment for the ticked records", |i| i),
            busy: false,
            error: None,
            form: ProviderForm {
                kind: ProviderKind::Cloudflare,
                label: new_input(cx, "Name, for example Cloudflare personal", |i| i),
                key: secret(cx, "Paste the token"),
                secret: secret(cx, "Secret key"),
                busy: false,
                opened_link: false,
                result: None,
            },
            addrs: BTreeMap::new(),
            ttl_input: line(cx, "auto"),
            sync: SyncState {
                load: Load::Idle,
                seq: Sequence::default(),
                ticked: BTreeSet::new(),
                applying: false,
                report: None,
                only: None,
            },
        }
    }

    // first run: with no provider yet the only useful tab is the one that adds one
    pub fn shown_tab(&self) -> Tab {
        if self.accounts.is_empty() {
            Tab::Providers
        } else {
            self.tab
        }
    }

    pub fn account(&self, id: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.meta.id == id)
    }
}

impl Console {
    pub fn render_dns(&self, cx: &mut Context<Self>) -> AnyElement {
        let shown = self.dns.shown_tab();
        let mut tabs = Vec::new();
        for tab in Tab::ALL {
            tabs.push(
                tab_item(id("dns-tab", tab.label()), tab.label(), tab == shown)
                    .on_click(cx.listener(move |this, _, _, cx| this.dns_select_tab(tab, cx)))
                    .into_any_element(),
            );
        }
        let reload = btn(id("dns", "reload"), "Reload", BtnKind::Plain)
            .on_click(cx.listener(|this, _, _, cx| this.dns_reload(cx)))
            .into_any_element();
        let body = match shown {
            Tab::Zones => self.render_dns_zones(cx),
            Tab::Records => self.render_dns_records(cx),
            Tab::Sync => self.render_dns_sync(cx),
            Tab::Providers => self.render_dns_providers(cx),
        };
        stack(16.)
            .child(page_header(
                "DNS",
                "Zones and records across your DNS providers",
                vec![reload],
            ))
            .child(tab_bar(tabs))
            .child(div().min_w(px(0.)).child(body))
            .into_any_element()
    }
}
