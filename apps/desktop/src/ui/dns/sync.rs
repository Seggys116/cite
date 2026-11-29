// the Sync tab: what the sites on the nodes need in DNS, as a list of changes to review, tick and apply

use std::collections::HashMap;

use cite_client::dns::plan::{ItemKind, PlanItem};
use cite_client::dns::{Change, Record, TTL_AUTO};
use gpui::{AnyElement, Context, Div, div, prelude::*, px};

use super::{SyncData, SyncReport, Tab, ZoneEntry};
use crate::app::{Console, Load};
use crate::theme::{DIM, MONO, Tone, c, font};
use crate::ui::chart::wide;
use crate::ui::detail::data::{act, note, stack, wrap_row};
use crate::ui::widgets::{
    BtnKind, Col, btn, btn_off, card, checkbox, clip, dot, empty_state, id, notice, pill, seg_item,
    seg_row, skeleton, table,
};

// the order the filter chips and the plan sort use for kinds
const KINDS: [ItemKind; 7] = [
    ItemKind::Create,
    ItemKind::Update,
    ItemKind::Stale,
    ItemKind::Conflict,
    ItemKind::NoZone,
    ItemKind::NoAddress,
    ItemKind::Keep,
];

fn kind_label(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Create => "Create",
        ItemKind::Update => "Update",
        ItemKind::Stale => "Remove",
        ItemKind::Conflict => "Conflict",
        ItemKind::NoZone => "No zone",
        ItemKind::NoAddress => "No address",
        ItemKind::Keep => "Up to date",
    }
}

fn kind_tone(kind: ItemKind) -> Tone {
    match kind {
        ItemKind::Create => Tone::Ok,
        ItemKind::Update => Tone::Info,
        ItemKind::Stale => Tone::Warn,
        ItemKind::Conflict => Tone::Bad,
        ItemKind::NoZone | ItemKind::NoAddress | ItemKind::Keep => Tone::Muted,
    }
}

fn ttl_text(ttl: u32) -> String {
    if ttl == TTL_AUTO {
        return "Auto".to_string();
    }
    for (unit, size) in [("d", 86_400), ("h", 3_600), ("m", 60)] {
        if ttl >= size && ttl.is_multiple_of(size) {
            return format!("{}{unit}", ttl / size);
        }
    }
    format!("{ttl}s")
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

fn priority_text(priority: Option<u16>) -> String {
    priority.map_or_else(|| "none".to_string(), |p| p.to_string())
}

fn update_parts(before: &Record, after: &Record) -> Vec<String> {
    let mut parts = Vec::new();
    if before.content != after.content {
        parts.push(format!("content {} to {}", before.content, after.content));
    }
    if before.priority != after.priority {
        parts.push(format!(
            "priority {} to {}",
            priority_text(before.priority),
            priority_text(after.priority)
        ));
    }
    if before.ttl != after.ttl {
        parts.push(format!(
            "TTL {} to {}",
            ttl_text(before.ttl),
            ttl_text(after.ttl)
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
        parts.push("comment changed".to_string());
    }
    if before.tags != after.tags {
        parts.push("tags changed".to_string());
    }
    parts
}

fn change_summary(change: &Change) -> String {
    match change {
        Change::Create(r) => {
            let proxied = if r.proxied { ", proxied" } else { "" };
            format!(
                "{} {}, TTL {}{proxied}",
                r.rtype,
                r.content,
                ttl_text(r.ttl)
            )
        }
        Change::Update { before, after } => {
            let parts = update_parts(before, after);
            if parts.is_empty() {
                format!("{}: settings changed", after.rtype)
            } else {
                format!("{}: {}", after.rtype, parts.join(", "))
            }
        }
        Change::Delete(r) => format!("Remove {} {}", r.rtype, r.content),
    }
}

fn count_text(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn apply_label(ticked: usize) -> String {
    if ticked == 0 {
        "Apply changes".to_string()
    } else {
        format!("Apply {}", count_text(ticked, "change", "changes"))
    }
}

impl Console {
    pub fn render_dns_sync(&self, cx: &mut Context<Self>) -> AnyElement {
        if self.dns.accounts.is_empty() {
            return self.dns_sync_no_providers(cx);
        }
        let mut col = stack(16.);
        if self
            .config
            .dns
            .nodes
            .values()
            .all(|addr| addr.to_plan().is_empty())
        {
            col = col.child(self.dns_sync_address_notice(cx));
        }
        col = col.child(self.dns_sync_header(cx));
        col = match &self.dns.sync.load {
            Load::Idle | Load::Loading => col.child(skeleton(240.)),
            Load::Failed(message) => col.child(notice(message, Tone::Bad)),
            Load::Ready(data) => col.child(self.dns_sync_ready(data, cx)),
        };
        if let Some(report) = &self.dns.sync.report {
            col = col.child(dns_sync_report(report));
        }
        col.into_any_element()
    }

    fn dns_sync_no_providers(&self, cx: &mut Context<Self>) -> AnyElement {
        let go = act(
            false,
            id("dns-sync", "to-providers"),
            "Open Providers",
            BtnKind::Primary,
            |this, cx| this.dns_select_tab(Tab::Providers, cx),
            cx,
        );
        card(
            None,
            None,
            stack(4.)
                .items_center()
                .child(empty_state(
                    "No provider connected",
                    "Connect a DNS provider first, then sync it with your sites.",
                ))
                .child(wrap_row().child(go)),
        )
        .into_any_element()
    }

    fn dns_sync_address_notice(&self, cx: &mut Context<Self>) -> AnyElement {
        let go = act(
            false,
            id("dns-sync", "set-addresses"),
            "Open Providers",
            BtnKind::Plain,
            |this, cx| this.dns_select_tab(Tab::Providers, cx),
            cx,
        );
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(12.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .child(notice("Set each node's public address first", Tone::Warn)),
            )
            .child(go)
            .into_any_element()
    }

    fn dns_sync_header(&self, cx: &mut Context<Self>) -> AnyElement {
        let sync = &self.dns.sync;
        let loading = matches!(sync.load, Load::Loading);
        let scan = if sync.applying || loading {
            btn_off(if loading { "Scanning..." } else { "Scan again" }).into_any_element()
        } else {
            btn(id("dns-sync", "scan"), "Scan again", BtnKind::Plain)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.dns_sync_load(cx);
                    cx.notify();
                }))
                .into_any_element()
        };
        let mut actions = wrap_row().child(scan);
        if let Load::Ready(data) = &sync.load {
            let ticked = self.dns_ticked_changes(data);
            let apply = if sync.applying {
                btn_off("Applying...").into_any_element()
            } else if ticked == 0 {
                btn_off(&apply_label(0)).into_any_element()
            } else {
                btn(
                    id("dns-sync", "apply"),
                    &apply_label(ticked),
                    BtnKind::Primary,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.dns_sync_apply(cx);
                    cx.notify();
                }))
                .into_any_element()
            };
            actions = actions.child(apply);
        }
        card(
            Some("Sync with sites"),
            Some(
                "Compares the hostnames your sites serve on each node with the records in your zones, and proposes the changes that point them at the right node. Nothing changes until you apply the ticked items. Records the sync creates carry a comment, so it only ever removes its own.",
            ),
            actions,
        )
        .into_any_element()
    }

    // ticked items that carry a change; only those are applied
    fn dns_ticked_changes(&self, data: &SyncData) -> usize {
        self.dns
            .sync
            .ticked
            .iter()
            .filter(|&&i| data.plan.items.get(i).is_some_and(|it| it.change.is_some()))
            .count()
    }

    fn dns_sync_ready(&self, data: &SyncData, cx: &mut Context<Self>) -> Div {
        let nodes_read = self
            .config
            .nodes
            .len()
            .saturating_sub(data.failed_nodes.len());
        let mut col = stack(16.).child(note(&format!(
            "{} across {}",
            count_text(data.hosts, "host", "hosts"),
            count_text(nodes_read, "node", "nodes")
        )));
        for (node, reason) in &data.failed_nodes {
            col = col.child(notice(
                &format!("Could not read sites from {node}: {reason}; its hosts are left out"),
                Tone::Warn,
            ));
        }
        col.child(self.dns_sync_filters(data, cx))
            .child(self.dns_sync_list(data, cx))
    }

    fn dns_sync_filters(&self, data: &SyncData, cx: &mut Context<Self>) -> Div {
        let only = self.dns.sync.only;
        let mut chips = vec![
            seg_item(
                id("dns-only", "all"),
                &format!("All ({})", data.plan.items.len()),
                only.is_none(),
            )
            .on_click(cx.listener(|this, _, _, cx| this.dns_sync_only(None, cx)))
            .into_any_element(),
        ];
        for kind in KINDS {
            let count = data.plan.count(kind);
            if count == 0 && only != Some(kind) {
                continue;
            }
            chips.push(
                seg_item(
                    id("dns-only", kind_label(kind)),
                    &format!("{} ({count})", kind_label(kind)),
                    only == Some(kind),
                )
                .on_click(cx.listener(move |this, _, _, cx| this.dns_sync_only(Some(kind), cx)))
                .into_any_element(),
            );
        }
        let width = chips.len() as f32 * 110.;
        let mut buttons = wrap_row();
        if data.plan.items.iter().any(|it| it.change.is_some()) {
            buttons = buttons
                .child(act(
                    self.dns.sync.applying,
                    id("dns-sync", "tick-all"),
                    "Tick all changes",
                    BtnKind::Plain,
                    move |this, cx| this.dns_sync_tick_all(only, true, cx),
                    cx,
                ))
                .child(act(
                    self.dns.sync.applying,
                    id("dns-sync", "untick-all"),
                    "Untick all",
                    BtnKind::Plain,
                    move |this, cx| this.dns_sync_tick_all(only, false, cx),
                    cx,
                ));
        }
        stack(10.)
            .child(wide(
                id("dns-sync", "chips"),
                width,
                div().flex().child(seg_row(chips)),
            ))
            .child(buttons)
    }

    fn dns_sync_list(&self, data: &SyncData, cx: &mut Context<Self>) -> AnyElement {
        let only = self.dns.sync.only;
        let zones: HashMap<String, &ZoneEntry> = data.zones.iter().map(|z| (z.key(), z)).collect();
        let mut rows: Vec<Vec<AnyElement>> = Vec::new();
        for (i, item) in data.plan.items.iter().enumerate() {
            if only.is_some_and(|kind| item.kind != kind) {
                continue;
            }
            rows.push(self.dns_sync_row(i, item, &zones, cx));
        }
        let cols = [
            Col::fixed("", 36.),
            Col::fixed("Action", 110.),
            Col::flex("Host").min(170.),
            Col::flex("Zone").min(150.),
            Col::flex("Change").min(220.),
            Col::flex("Reason").min(200.),
        ];
        let empty = if data.plan.items.is_empty() {
            empty_state(
                "Nothing to sync",
                "No site on the nodes serves a hostname that needs a record.",
            )
        } else {
            empty_state("Nothing here", "No item matches this filter.")
        };
        card(
            Some("What the sites need"),
            None,
            wide(
                id("dns-sync", "table"),
                880.,
                table(&cols, rows, Some(empty)),
            ),
        )
        .into_any_element()
    }

    fn dns_sync_row(
        &self,
        index: usize,
        item: &PlanItem,
        zones: &HashMap<String, &ZoneEntry>,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let pick = if item.change.is_some() {
            checkbox(id("dns-tick", index), self.dns.sync.ticked.contains(&index))
                .on_click(cx.listener(move |this, _, _, cx| this.dns_sync_toggle(index, cx)))
                .into_any_element()
        } else {
            dot(Tone::Muted).into_any_element()
        };
        let zone = zones.get(&item.zone_key).map_or_else(
            || "-".to_string(),
            |z| format!("{} ({})", z.zone.name, z.provider_label),
        );
        let change = item
            .change
            .as_ref()
            .map_or_else(|| "-".to_string(), change_summary);
        vec![
            pick,
            pill(kind_label(item.kind), kind_tone(item.kind)).into_any_element(),
            clip(item.host.clone())
                .font_family(MONO)
                .text_size(px(font::SM))
                .into_any_element(),
            dim_clip(zone),
            dim_clip(change),
            dim_clip(item.reason.clone()),
        ]
    }
}

fn dim_clip(text: String) -> AnyElement {
    clip(text)
        .text_size(px(font::SM))
        .text_color(c(DIM))
        .into_any_element()
}

fn dns_sync_report(report: &SyncReport) -> AnyElement {
    let mut body = stack(8.).child(notice(
        &format!(
            "Applied {}",
            count_text(report.applied, "change", "changes")
        ),
        Tone::Ok,
    ));
    for (change, reason) in &report.failed {
        body = body.child(notice(&format!("{change}: {reason}"), Tone::Bad));
    }
    for warning in &report.warnings {
        body = body.child(notice(warning, Tone::Warn));
    }
    card(Some("Last apply"), None, body).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(rtype: &str, content: &str, ttl: u32) -> Record {
        Record {
            rtype: rtype.into(),
            name: "www.example.com".into(),
            content: content.into(),
            ttl,
            ..Record::default()
        }
    }

    #[test]
    fn ttl_reads_in_the_largest_whole_unit() {
        assert_eq!(ttl_text(TTL_AUTO), "Auto");
        assert_eq!(ttl_text(45), "45s");
        assert_eq!(ttl_text(90), "90s");
        assert_eq!(ttl_text(60), "1m");
        assert_eq!(ttl_text(300), "5m");
        assert_eq!(ttl_text(3_600), "1h");
        assert_eq!(ttl_text(7_200), "2h");
        assert_eq!(ttl_text(5_400), "90m");
        assert_eq!(ttl_text(86_400), "1d");
        assert_eq!(ttl_text(172_800), "2d");
    }

    #[test]
    fn a_create_names_the_record_its_ttl_and_the_proxy() {
        let mut r = rec("A", "203.0.113.10", TTL_AUTO);
        r.proxied = true;
        assert_eq!(
            change_summary(&Change::Create(r.clone())),
            "A 203.0.113.10, TTL Auto, proxied"
        );
        r.proxied = false;
        r.ttl = 300;
        assert_eq!(change_summary(&Change::Create(r)), "A 203.0.113.10, TTL 5m");
    }

    #[test]
    fn an_update_lists_only_what_differs() {
        let before = rec("A", "192.0.2.9", 300);
        let mut after = rec("A", "192.0.2.1", 300);
        assert_eq!(
            change_summary(&Change::Update {
                before: before.clone(),
                after: after.clone()
            }),
            "A: content 192.0.2.9 to 192.0.2.1"
        );
        after.content = before.content.clone();
        after.ttl = TTL_AUTO;
        after.proxied = true;
        assert_eq!(
            change_summary(&Change::Update {
                before: before.clone(),
                after: after.clone()
            }),
            "A: TTL 5m to Auto, proxy off to on"
        );
        after.ttl = before.ttl;
        after.proxied = false;
        after.comment = "Cite: s1 on n1".into();
        assert_eq!(
            change_summary(&Change::Update { before, after }),
            "A: comment changed"
        );
    }

    #[test]
    fn an_update_with_no_visible_difference_still_has_a_line() {
        let r = rec("CNAME", "edge.example.net", 300);
        assert_eq!(
            change_summary(&Change::Update {
                before: r.clone(),
                after: r
            }),
            "CNAME: settings changed"
        );
    }

    #[test]
    fn a_delete_says_what_goes() {
        assert_eq!(
            change_summary(&Change::Delete(rec("A", "1.2.3.4", 300))),
            "Remove A 1.2.3.4"
        );
    }

    #[test]
    fn every_kind_has_its_own_label() {
        let mut labels: Vec<&str> = KINDS.iter().map(|k| kind_label(*k)).collect();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), KINDS.len());
        assert_eq!(kind_label(ItemKind::Stale), "Remove");
        assert_eq!(kind_label(ItemKind::Keep), "Up to date");
        assert_eq!(kind_label(ItemKind::NoZone), "No zone");
    }

    #[test]
    fn kinds_carry_their_tone() {
        assert_eq!(kind_tone(ItemKind::Create), Tone::Ok);
        assert_eq!(kind_tone(ItemKind::Update), Tone::Info);
        assert_eq!(kind_tone(ItemKind::Stale), Tone::Warn);
        assert_eq!(kind_tone(ItemKind::Conflict), Tone::Bad);
        assert_eq!(kind_tone(ItemKind::Keep), Tone::Muted);
    }

    #[test]
    fn the_apply_button_counts_what_is_ticked() {
        assert_eq!(apply_label(0), "Apply changes");
        assert_eq!(apply_label(1), "Apply 1 change");
        assert_eq!(apply_label(4), "Apply 4 changes");
    }
}
