// the Zones tab: every zone the connected providers hold, with where each one lives and how it is doing

use std::collections::BTreeMap;

use gpui::{AnyElement, Context, Div, FontWeight, div, prelude::*, px};

use super::{Tab, ZoneEntry, ZonesData};
use crate::app::{Console, Load};
use crate::theme::{DIM, MONO, Tone, c, font};
use crate::ui::chart::wide;
use crate::ui::detail::data::{act, cell_text, stack, wrap_row};
use crate::ui::widgets::{
    BtnKind, Col, card, clip, empty_state, id, notice, pill, skeleton, stat, table,
};

pub(super) fn dim_clip(text: impl Into<String>) -> Div {
    clip(text.into()).text_color(c(DIM)).text_size(px(font::SM))
}

pub(super) fn mono_clip(text: impl Into<String>) -> Div {
    clip(text.into()).font_family(MONO).text_size(px(font::SM))
}

pub(super) fn status_tone(status: &str) -> Tone {
    match status.to_ascii_lowercase().as_str() {
        "active" | "ok" | "verified" | "ready" => Tone::Ok,
        "pending" | "initializing" | "updating" | "verifying" => Tone::Warn,
        "error" | "failed" | "moved" | "deleted" | "suspended" => Tone::Bad,
        _ => Tone::Muted,
    }
}

// providers send their statuses in lower case; the page shows sentence case
pub(super) fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

pub(super) fn ns_label(nameservers: &[String]) -> String {
    let shown = nameservers
        .iter()
        .take(2)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    match nameservers.len().saturating_sub(2) {
        0 => shown,
        more => format!("{shown} +{more}"),
    }
}

impl Console {
    pub fn render_dns_zones(&self, cx: &mut Context<Self>) -> AnyElement {
        if self.dns.accounts.is_empty() {
            return div().into_any_element();
        }
        let data = match &self.dns.zones {
            Load::Idle | Load::Loading => return skeleton(240.).into_any_element(),
            Load::Failed(message) => return notice(message, Tone::Bad).into_any_element(),
            Load::Ready(data) => data,
        };
        let mut col = stack(16.).child(self.dns_zone_stats(data));
        for (account, reason) in &data.failed {
            let label = self
                .dns
                .account(account)
                .map_or_else(|| account.clone(), |a| a.meta.label.clone());
            col = col.child(notice(&format!("{label}: {reason}"), Tone::Bad));
        }
        col.child(self.dns_zone_table(data, cx)).into_any_element()
    }

    fn dns_zone_stats(&self, data: &ZonesData) -> Div {
        let mut per_provider: BTreeMap<&str, usize> = BTreeMap::new();
        for entry in &data.entries {
            *per_provider
                .entry(entry.provider_label.as_str())
                .or_default() += 1;
        }
        let breakdown = if per_provider.is_empty() {
            "None yet".to_string()
        } else {
            per_provider
                .iter()
                .map(|(label, n)| format!("{label} {n}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let (providers_sub, providers_tone) = if data.failed.is_empty() {
            ("All read".to_string(), Tone::Muted)
        } else {
            (
                format!("{} could not be read", data.failed.len()),
                Tone::Warn,
            )
        };
        div()
            .flex()
            .flex_wrap()
            .gap(px(12.))
            .child(stat(
                "Zones",
                data.entries.len().to_string(),
                breakdown,
                Tone::Muted,
            ))
            .child(stat(
                "Providers",
                self.dns.accounts.len().to_string(),
                providers_sub,
                providers_tone,
            ))
    }

    fn dns_zone_table(&self, data: &ZonesData, cx: &mut Context<Self>) -> AnyElement {
        if data.entries.is_empty() {
            return card(None, None, self.dns_no_zones(cx)).into_any_element();
        }
        let mut rows = Vec::new();
        for entry in &data.entries {
            rows.push(self.dns_zone_row(entry, cx));
        }
        let cols = [
            Col::flex("Zone").min(180.),
            Col::fixed("Provider", 130.),
            Col::fixed("Status", 150.),
            Col::fixed("Plan", 110.),
            Col::flex("Nameservers").min(160.),
            Col::fixed("Records", 70.),
            Col::fixed("", 70.),
        ];
        card(
            Some("Zones"),
            Some("Every zone your connected providers hold."),
            wide(id("dns-zones", "table"), 880., table(&cols, rows, None)),
        )
        .into_any_element()
    }

    fn dns_no_zones(&self, cx: &mut Context<Self>) -> Div {
        empty_state(
            "No zones yet",
            "Connect a DNS provider and the zones it holds appear here.",
        )
        .child(div().mt(px(8.)).child(act(
            false,
            id("dns-zones", "to-providers"),
            "Open providers",
            BtnKind::Plain,
            |this, cx| this.dns_select_tab(Tab::Providers, cx),
            cx,
        )))
    }

    fn dns_zone_row(&self, entry: &ZoneEntry, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let key = entry.key();
        let open_key = key.clone();
        let name = clip(entry.zone.name.clone())
            .font_weight(FontWeight::SEMIBOLD)
            .id(id("dns-zone-name", &key))
            .cursor_pointer()
            .on_click(cx.listener({
                let key = key.clone();
                move |this, _, _, cx| this.dns_open_zone(key.clone(), cx)
            }))
            .into_any_element();
        let mut status = wrap_row().gap(px(4.));
        match entry.zone.status.as_deref() {
            Some(s) if !s.is_empty() => {
                status = status.child(pill(&capitalize(s), status_tone(s)));
            }
            _ => {}
        }
        if entry.zone.paused {
            status = status.child(pill("Paused", Tone::Warn));
        }
        let plan = entry.zone.plan.clone().unwrap_or_default();
        let records = match self.dns.records.get(&key) {
            Some(Load::Ready(list)) => list.len().to_string(),
            _ => "-".to_string(),
        };
        vec![
            name,
            pill(&entry.provider_label, Tone::Muted).into_any_element(),
            status.into_any_element(),
            dim_clip(plan).into_any_element(),
            mono_clip(ns_label(&entry.zone.nameservers)).into_any_element(),
            cell_text(records),
            act(
                false,
                id("dns-zone-open", &key),
                "Open",
                BtnKind::Plain,
                move |this, cx| this.dns_open_zone(open_key.clone(), cx),
                cx,
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_map_to_tones() {
        assert_eq!(status_tone("active"), Tone::Ok);
        assert_eq!(status_tone("Verified"), Tone::Ok);
        assert_eq!(status_tone("pending"), Tone::Warn);
        assert_eq!(status_tone("initializing"), Tone::Warn);
        assert_eq!(status_tone("moved"), Tone::Bad);
        assert_eq!(status_tone("something else"), Tone::Muted);
    }

    #[test]
    fn statuses_are_shown_in_sentence_case() {
        assert_eq!(capitalize("active"), "Active");
        assert_eq!(capitalize(""), "");
        assert_eq!(capitalize("Pending"), "Pending");
    }

    #[test]
    fn nameservers_show_two_and_count_the_rest() {
        let ns = |n: usize| {
            (0..n)
                .map(|i| format!("ns{i}.example.net"))
                .collect::<Vec<_>>()
        };
        assert_eq!(ns_label(&ns(0)), "");
        assert_eq!(ns_label(&ns(1)), "ns0.example.net");
        assert_eq!(ns_label(&ns(2)), "ns0.example.net, ns1.example.net");
        assert_eq!(ns_label(&ns(5)), "ns0.example.net, ns1.example.net +3");
    }
}
