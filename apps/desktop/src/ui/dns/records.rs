// the Records tab: the records of one zone, filtered, edited one at a time or in bulk

use cite_client::dns::{Capabilities, EDITABLE_TYPES, Record, TTL_AUTO, full_name};
use gpui::{AnyElement, Context, Div, div, prelude::*, px};

use super::actions::{record_types, short_name, visible_records};
use super::zones::{capitalize, dim_clip, mono_clip, ns_label, status_tone};
use super::{Editor, Tab, ZoneEntry, ZonesData};
use crate::app::{Console, Load};
use crate::theme::{BORDER, DIM, INPUT, ROW_RADIUS, Tone, c, font, space};
use crate::ui::chart::wide;
use crate::ui::detail::data::{act, cell_text, note, stack, wrap_row};
use crate::ui::widgets::{
    BtnKind, Col, card, checkbox, empty_state, field, form_grid, id, notice, pill, seg_item,
    seg_row, skeleton, strong, table, toggle,
};

pub fn ttl_label(ttl: u32) -> String {
    if ttl == TTL_AUTO {
        return "Auto".to_string();
    }
    if ttl == 0 {
        return "0s".to_string();
    }
    for (unit, seconds) in [("d", 86_400), ("h", 3_600), ("m", 60)] {
        if ttl.is_multiple_of(seconds) {
            return format!("{}{unit}", ttl / seconds);
        }
    }
    format!("{ttl}s")
}

// MX and SRV carry a priority that the provider keeps apart from the value; people read them together
fn value_label(r: &Record) -> String {
    match r.priority {
        Some(priority) => format!("{priority} {}", r.content),
        None => r.content.clone(),
    }
}

fn value_hint(rtype: &str) -> &'static str {
    match rtype {
        "A" => "An IPv4 address",
        "AAAA" => "An IPv6 address",
        "CNAME" => "The name this one points to",
        "MX" => "The mail server name",
        "TXT" => "The text, no quotes needed",
        "NS" => "The name server",
        "SRV" => "Weight, port and target, for example 5 5060 sip.example.com",
        "CAA" => "For example 0 issue \"letsencrypt.org\"",
        _ => "The record value",
    }
}

fn ttl_hint(caps: Capabilities) -> String {
    // a provider that accepts years of TTL has no range worth quoting
    if caps.max_ttl > 31_536_000 {
        format!("Auto, or at least {} seconds", caps.min_ttl)
    } else {
        format!("Auto, or {} to {} seconds", caps.min_ttl, caps.max_ttl)
    }
}

fn proxy_cell(r: &Record) -> AnyElement {
    if r.proxied {
        pill("Proxied", Tone::Info).into_any_element()
    } else if r.proxiable {
        pill("DNS only", Tone::Muted).into_any_element()
    } else {
        div().into_any_element()
    }
}

fn comment_cell(r: &Record) -> AnyElement {
    let mut row = div()
        .flex()
        .items_center()
        .gap(px(space::SM))
        .min_w_0()
        .overflow_hidden();
    if !r.comment.is_empty() {
        row = row.child(dim_clip(r.comment.clone()));
    }
    if !r.tags.is_empty() {
        row = row.child(
            mono_clip(r.tags.join(" "))
                .text_size(px(font::XS))
                .text_color(c(DIM)),
        );
    }
    row.into_any_element()
}

impl Console {
    pub fn render_dns_records(&self, cx: &mut Context<Self>) -> AnyElement {
        let zones = match &self.dns.zones {
            Load::Idle | Load::Loading => return skeleton(240.).into_any_element(),
            Load::Failed(message) => {
                return stack(12.)
                    .child(notice(message, Tone::Bad))
                    .child(wrap_row().child(self.dns_to_zones("Open zones", cx)))
                    .into_any_element();
            }
            Load::Ready(zones) => zones,
        };
        let mut col = stack(16.);
        if let Some(e) = &self.dns.error {
            col = col.child(notice(e, Tone::Bad));
        }
        let selected = self.dns.zone.as_deref().and_then(|k| zones.entry(k));
        if !zones.entries.is_empty() {
            let key = selected.map(ZoneEntry::key);
            col = col.child(self.dns_zone_chooser(zones, key.as_deref(), cx));
        }
        let Some(entry) = selected else {
            return col.child(self.dns_choose_zone(cx)).into_any_element();
        };
        let key = entry.key();
        col = col.child(self.dns_zone_summary(entry, &key, cx));
        if let Some(editor) = self.dns.editor.as_ref().filter(|e| e.zone_key == key) {
            col = col.child(self.dns_editor_card(editor, entry, cx));
        }
        col.child(self.dns_records_body(entry, &key, cx))
            .into_any_element()
    }

    fn dns_to_zones(&self, label: &str, cx: &mut Context<Self>) -> AnyElement {
        act(
            false,
            id("dns-records", "to-zones"),
            label,
            BtnKind::Plain,
            |this, cx| this.dns_select_tab(Tab::Zones, cx),
            cx,
        )
    }

    fn dns_choose_zone(&self, cx: &mut Context<Self>) -> Div {
        empty_state(
            "Choose a zone",
            "Open a zone from the Zones tab to see and edit its records.",
        )
        .child(div().mt(px(8.)).child(self.dns_to_zones("Open zones", cx)))
    }

    // one segment per zone, capped so the row stays short; the open zone is always among them
    fn dns_zone_chooser(
        &self,
        zones: &ZonesData,
        selected: Option<&str>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        const LIMIT: usize = 12;
        let mut shown: Vec<&ZoneEntry> = zones.entries.iter().take(LIMIT).collect();
        if let Some(open) = selected.and_then(|k| zones.entry(k))
            && !shown.iter().any(|e| e.key() == open.key())
        {
            shown.push(open);
        }
        let mut row = wrap_row().gap(px(space::XS));
        for entry in shown {
            let key = entry.key();
            let twins = zones
                .entries
                .iter()
                .filter(|o| o.zone.name == entry.zone.name)
                .count();
            let label = if twins > 1 {
                format!("{} ({})", entry.zone.name, entry.provider_label)
            } else {
                entry.zone.name.clone()
            };
            let active = selected == Some(key.as_str());
            let open = key.clone();
            row = row.child(
                seg_item(id("dns-zone-pick", &key), &label, active).on_click(
                    cx.listener(move |this, _, _, cx| this.dns_open_zone(open.clone(), cx)),
                ),
            );
        }
        if zones.entries.len() > LIMIT {
            row = row.child(self.dns_to_zones("More in Zones", cx));
        }
        row.into_any_element()
    }

    fn dns_zone_summary(&self, entry: &ZoneEntry, key: &str, cx: &mut Context<Self>) -> AnyElement {
        let ready = matches!(self.dns.records.get(key), Some(Load::Ready(_)));
        let busy = self.dns.busy;
        let mut head = wrap_row()
            .gap(px(space::SM))
            .child(strong(entry.zone.name.clone()))
            .child(pill(&entry.provider_label, Tone::Muted));
        if let Some(s) = entry.zone.status.as_deref().filter(|s| !s.is_empty()) {
            head = head.child(pill(&capitalize(s), status_tone(s)));
        }
        if entry.zone.paused {
            head = head.child(pill("Paused", Tone::Warn));
        }
        let reload_key = key.to_string();
        let buttons = wrap_row()
            .child(act(
                false,
                id("dns-records", "reload"),
                "Reload",
                BtnKind::Plain,
                move |this, cx| this.dns_load_records(reload_key.clone(), cx),
                cx,
            ))
            .child(act(
                busy || !ready,
                id("dns-records", "add"),
                "Add record",
                BtnKind::Primary,
                |this, cx| this.dns_new_record(cx),
                cx,
            ));
        let body = wrap_row()
            .justify_between()
            .child(head)
            .child(
                div()
                    .flex_1()
                    .min_w(px(180.))
                    .child(mono_clip(ns_label(&entry.zone.nameservers)).text_color(c(DIM))),
            )
            .child(buttons);
        card(None, None, body).into_any_element()
    }

    fn dns_records_body(&self, entry: &ZoneEntry, key: &str, cx: &mut Context<Self>) -> AnyElement {
        match self.dns.records.get(key) {
            None | Some(Load::Idle | Load::Loading) => skeleton(240.).into_any_element(),
            Some(Load::Failed(message)) => {
                let retry = key.to_string();
                stack(12.)
                    .child(notice(message, Tone::Bad))
                    .child(wrap_row().child(act(
                        false,
                        id("dns-records", "retry"),
                        "Retry",
                        BtnKind::Plain,
                        move |this, cx| this.dns_load_records(retry.clone(), cx),
                        cx,
                    )))
                    .into_any_element()
            }
            Some(Load::Ready(list)) => self.dns_records_ready(entry, list, cx),
        }
    }

    fn dns_records_ready(
        &self,
        entry: &ZoneEntry,
        list: &[Record],
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let filter = self.dns.filter.read(cx).text().to_string();
        let visible = visible_records(list, &filter, self.dns.type_filter.as_deref());
        let mut body = stack(12.).child(self.dns_toolbar(list, visible.len(), cx));
        if !self.dns.picked.is_empty() {
            body = body.child(self.dns_bulk_bar(entry.kind.capabilities(), cx));
        }
        body = body.child(self.dns_records_table(entry, &visible, list.len(), cx));
        card(None, None, body).into_any_element()
    }

    fn dns_toolbar(&self, list: &[Record], shown: usize, cx: &mut Context<Self>) -> Div {
        let current = self.dns.type_filter.as_deref();
        let mut chips = vec![
            seg_item(id("dns-type-filter", "all"), "All", current.is_none())
                .on_click(cx.listener(|this, _, _, cx| this.dns_set_type_filter(None, cx)))
                .into_any_element(),
        ];
        for rtype in record_types(list) {
            let pick = rtype.clone();
            chips.push(
                seg_item(
                    id("dns-type-filter", &rtype),
                    &rtype,
                    current == Some(rtype.as_str()),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.dns_set_type_filter(Some(pick.clone()), cx)
                }))
                .into_any_element(),
            );
        }
        stack(10.).child(self.dns.filter.clone()).child(
            wrap_row()
                .gap(px(space::MD))
                .child(seg_row(chips))
                .child(note(&format!("Showing {shown} of {} records", list.len()))),
        )
    }

    fn dns_bulk_bar(&self, caps: Capabilities, cx: &mut Context<Self>) -> Div {
        let busy = self.dns.busy;
        let mut actions = wrap_row()
            .child(strong(format!("{} selected", self.dns.picked.len())))
            .child(act(
                false,
                id("dns-bulk", "clear"),
                "Clear",
                BtnKind::Plain,
                |this, cx| this.dns_clear_picks(cx),
                cx,
            ))
            .child(act(
                busy,
                id("dns-bulk", "delete"),
                "Delete",
                BtnKind::Danger,
                |this, cx| this.dns_delete_picked(cx),
                cx,
            ));
        if caps.proxy {
            actions = actions
                .child(act(
                    busy,
                    id("dns-bulk", "proxy-on"),
                    "Proxy on",
                    BtnKind::Plain,
                    |this, cx| this.dns_bulk_proxy(true, cx),
                    cx,
                ))
                .child(act(
                    busy,
                    id("dns-bulk", "proxy-off"),
                    "Proxy off",
                    BtnKind::Plain,
                    |this, cx| this.dns_bulk_proxy(false, cx),
                    cx,
                ));
        }
        let mut bar = div()
            .flex()
            .flex_col()
            .gap(px(space::SM))
            .p(px(space::MD))
            .rounded(px(ROW_RADIUS))
            .border_1()
            .border_color(c(BORDER))
            .bg(c(INPUT))
            .child(actions)
            .child(
                wrap_row()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(220.))
                            .child(self.dns.bulk_ttl.clone()),
                    )
                    .child(act(
                        busy,
                        id("dns-bulk", "ttl"),
                        "Set TTL",
                        BtnKind::Plain,
                        |this, cx| this.dns_bulk_ttl(cx),
                        cx,
                    )),
            );
        if caps.comments {
            bar = bar.child(
                wrap_row()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(220.))
                            .child(self.dns.bulk_comment.clone()),
                    )
                    .child(act(
                        busy,
                        id("dns-bulk", "comment"),
                        "Set comment",
                        BtnKind::Plain,
                        |this, cx| this.dns_bulk_comment(cx),
                        cx,
                    )),
            );
        }
        bar
    }

    fn dns_records_table(
        &self,
        entry: &ZoneEntry,
        visible: &[&Record],
        total: usize,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let mut rows = Vec::new();
        for r in visible {
            rows.push(self.dns_record_row(entry, r, cx));
        }
        let cols = [
            Col::fixed("", 32.),
            Col::fixed("Type", 64.),
            Col::flex("Name").min(120.),
            Col::flex("Value").min(180.),
            Col::fixed("TTL", 64.),
            Col::fixed("Proxy", 96.),
            Col::flex("Comment").min(120.),
            Col::fixed("", 130.),
        ];
        let empty = if total == 0 {
            empty_state(
                "No records yet",
                "This zone has no records. Add one to get started.",
            )
        } else {
            empty_state(
                "No matching records",
                "Change the filter or the record type to see more.",
            )
        };
        let mut inner = stack(0.);
        if let Some(strip) = self.dns_select_all(visible, cx) {
            inner = inner.child(strip);
        }
        inner = inner.child(table(&cols, rows, Some(empty)));
        wide(id("dns-records", "table"), 840., inner).into_any_element()
    }

    // the header cell of the tick column cannot hold a control, so the tick-all box sits just above it
    fn dns_select_all(&self, visible: &[&Record], cx: &mut Context<Self>) -> Option<Div> {
        let ids: Vec<String> = visible
            .iter()
            .filter(|r| r.editable())
            .map(|r| r.id.clone())
            .collect();
        if ids.is_empty() {
            return None;
        }
        let all = ids.iter().all(|i| self.dns.picked.contains(i));
        let label = format!("Select all {} shown", ids.len());
        Some(
            div()
                .flex()
                .items_center()
                .gap(px(space::SM))
                .px(px(16.))
                .pb(px(space::SM))
                .child(checkbox(id("dns", "pick-all"), all).on_click(cx.listener(
                    move |this, _, _, cx| {
                        if all {
                            this.dns_clear_picks(cx)
                        } else {
                            this.dns_pick_all(ids.clone(), cx)
                        }
                    },
                )))
                .child(note(&label)),
        )
    }

    fn dns_record_row(
        &self,
        entry: &ZoneEntry,
        r: &Record,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let busy = self.dns.busy;
        let editable = r.editable();
        let tick = if editable {
            let pick = r.id.clone();
            checkbox(id("dns-pick", &r.id), self.dns.picked.contains(&r.id))
                .on_click(cx.listener(move |this, _, _, cx| this.dns_toggle_pick(pick.clone(), cx)))
                .into_any_element()
        } else {
            div().into_any_element()
        };
        let actions = if editable {
            let (edit, delete) = (r.clone(), r.clone());
            wrap_row()
                .gap(px(6.))
                .child(act(
                    busy,
                    id("dns-edit", &r.id),
                    "Edit",
                    BtnKind::Plain,
                    move |this, cx| this.dns_edit_record(edit.clone(), cx),
                    cx,
                ))
                .child(act(
                    busy,
                    id("dns-delete", &r.id),
                    "Delete",
                    BtnKind::Danger,
                    move |this, cx| this.dns_delete_record(delete.clone(), cx),
                    cx,
                ))
                .into_any_element()
        } else {
            cell_text("Read only")
        };
        vec![
            tick,
            pill(&r.rtype, Tone::Muted).into_any_element(),
            mono_clip(short_name(&r.name, &entry.zone.name)).into_any_element(),
            mono_clip(value_label(r)).into_any_element(),
            cell_text(ttl_label(r.ttl)),
            proxy_cell(r),
            comment_cell(r),
            actions,
        ]
    }

    fn dns_editor_card(
        &self,
        ed: &Editor,
        entry: &ZoneEntry,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let d = &self.dns;
        let caps = entry.kind.capabilities();
        let creating = ed.original.is_none();
        let resolved = full_name(d.ed_name.read(cx).text(), &entry.zone.name);
        let name_hint =
            format!("Relative to the zone, or @ for the zone itself. Full name: {resolved}");
        let ttl_hint = ttl_hint(caps);
        let mut fields = vec![
            field("Name", Some(name_hint.as_str()), d.ed_name.clone()).into_any_element(),
            field("Value", Some(value_hint(&ed.rtype)), d.ed_content.clone()).into_any_element(),
        ];
        if matches!(ed.rtype.as_str(), "MX" | "SRV") {
            fields.push(
                field("Priority", Some("0 to 65535"), d.ed_priority.clone()).into_any_element(),
            );
        }
        fields.push(field("TTL", Some(ttl_hint.as_str()), d.ed_ttl.clone()).into_any_element());
        if caps.comments {
            let hint = entry
                .zone
                .max_comment(entry.kind)
                .map(|n| format!("Up to {n} characters"));
            fields.push(field("Comment", hint.as_deref(), d.ed_comment.clone()).into_any_element());
        }
        if caps.tags {
            fields.push(
                field(
                    "Tags",
                    Some("name:value, comma separated; needs a paid Cloudflare plan"),
                    d.ed_tags.clone(),
                )
                .into_any_element(),
            );
        }
        let mut body = stack(12.)
            .child(self.dns_type_field(ed, creating, cx))
            .child(form_grid(fields));
        if caps.proxy && matches!(ed.rtype.as_str(), "A" | "AAAA" | "CNAME") {
            body = body.child(self.dns_proxy_row(ed, entry, cx));
        }
        if !caps.comments {
            body = body.child(note(&format!("{} keeps no comments.", entry.kind.label())));
        }
        let save_label = if d.busy { "Saving..." } else { "Save" };
        body = body.child(
            wrap_row()
                .child(act(
                    d.busy,
                    id("dns-editor", "save"),
                    save_label,
                    BtnKind::Primary,
                    |this, cx| this.dns_save_editor(cx),
                    cx,
                ))
                .child(act(
                    d.busy,
                    id("dns-editor", "cancel"),
                    "Cancel",
                    BtnKind::Plain,
                    |this, cx| this.dns_close_editor(cx),
                    cx,
                )),
        );
        card(
            Some(if creating {
                "New record"
            } else {
                "Edit record"
            }),
            Some(entry.zone.name.as_str()),
            body,
        )
        .into_any_element()
    }

    fn dns_type_field(&self, ed: &Editor, creating: bool, cx: &mut Context<Self>) -> Div {
        if !creating {
            return field(
                "Type",
                Some("The type of an existing record cannot change."),
                div().flex().child(pill(&ed.rtype, Tone::Muted)),
            );
        }
        let mut items = Vec::new();
        for rtype in EDITABLE_TYPES {
            items.push(
                seg_item(id("dns-ed-type", rtype), rtype, ed.rtype == rtype)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.dns_editor_type(rtype.to_string(), cx)
                    }))
                    .into_any_element(),
            );
        }
        field("Type", None, div().flex().child(seg_row(items)))
    }

    fn dns_proxy_row(&self, ed: &Editor, entry: &ZoneEntry, cx: &mut Context<Self>) -> Div {
        let on = ed.proxied;
        stack(4.)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(toggle(id("dns-editor", "proxy"), on).on_click(
                        cx.listener(move |this, _, _, cx| this.dns_editor_proxy(!on, cx)),
                    ))
                    .child(div().child(format!("Proxied through {}", entry.kind.label()))),
            )
            .child(note(
                "Proxied records use an automatic TTL and hide the server address.",
            ))
    }
}

#[cfg(test)]
mod tests {
    use cite_client::dns::ProviderKind;

    use super::*;

    fn record(rtype: &str, content: &str, priority: Option<u16>) -> Record {
        Record {
            rtype: rtype.into(),
            content: content.into(),
            priority,
            ..Record::default()
        }
    }

    #[test]
    fn ttl_is_shown_in_the_largest_whole_unit() {
        assert_eq!(ttl_label(TTL_AUTO), "Auto");
        assert_eq!(ttl_label(45), "45s");
        assert_eq!(ttl_label(60), "1m");
        assert_eq!(ttl_label(300), "5m");
        assert_eq!(ttl_label(90), "90s");
        assert_eq!(ttl_label(3_600), "1h");
        assert_eq!(ttl_label(7_200), "2h");
        assert_eq!(ttl_label(86_400), "1d");
        assert_eq!(ttl_label(172_800), "2d");
        assert_eq!(ttl_label(3_660), "61m");
        assert_eq!(ttl_label(0), "0s");
    }

    #[test]
    fn a_priority_leads_the_value() {
        let mx = record("MX", "mail.example.com", Some(10));
        assert_eq!(value_label(&mx), "10 mail.example.com");
        let srv = record("SRV", "5 5060 sip.example.com", Some(0));
        assert_eq!(value_label(&srv), "0 5 5060 sip.example.com");
        assert_eq!(value_label(&record("A", "192.0.2.1", None)), "192.0.2.1");
        let bare = record("MX", "mail.example.com", None);
        assert_eq!(value_label(&bare), "mail.example.com");
    }

    #[test]
    fn every_editable_type_has_its_own_value_hint() {
        let generic = value_hint("HTTPS");
        for rtype in EDITABLE_TYPES {
            assert_ne!(value_hint(rtype), generic, "{rtype} has no hint of its own");
        }
    }

    #[test]
    fn the_ttl_hint_quotes_the_providers_range() {
        assert_eq!(
            ttl_hint(ProviderKind::Cloudflare.capabilities()),
            "Auto, or 60 to 86400 seconds"
        );
        assert_eq!(
            ttl_hint(ProviderKind::Hetzner.capabilities()),
            "Auto, or at least 60 seconds"
        );
    }
}
