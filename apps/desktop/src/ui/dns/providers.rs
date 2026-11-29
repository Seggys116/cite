// the Providers tab: connect DNS accounts, set where each node is reached from, and set the defaults new records get

use cite_client::dns::ProviderKind;
use gpui::{AnyElement, Context, Div, div, prelude::*, px};

use super::NodeForm;
use crate::app::Console;
use crate::config::DnsProxy;
use crate::theme::{BORDER, ROW_RADIUS, Tone, c, font};
use crate::ui::chart::wide;
use crate::ui::detail::data::{act, cell_text, note, stack, wrap_row};
use crate::ui::widgets::{
    BtnKind, Col, btn, btn_off, card, clip, empty_state, field, form_grid, id, notice, pill,
    seg_item, seg_row, strong, table, text_dim,
};

impl Console {
    pub fn render_dns_providers(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut col = stack(16.);
        if let Some(error) = &self.dns.error {
            col = col.child(notice(error, Tone::Bad));
        }
        col = if self.dns.accounts.is_empty() {
            col.child(self.dns_intro_card())
        } else {
            col.child(self.dns_connected_card(cx))
        };
        col.child(self.dns_add_card(cx))
            .child(self.dns_nodes_card(cx))
            .child(self.dns_defaults_card(cx))
            .into_any_element()
    }

    fn dns_intro_card(&self) -> AnyElement {
        let mut body = stack(8.)
            .child(note(
                "Manage the DNS of every domain you own in one place, across all your providers.",
            ))
            .child(note(
                "Create the records your sites need, and edit many records at once.",
            ))
            .child(note(
                "Add a provider below to start. Its credential goes into your system keychain.",
            ));
        if self.demo {
            body = body.child(notice("Demo data: nothing is stored.", Tone::Info));
        }
        card(Some("Manage DNS in one place"), None, body).into_any_element()
    }

    fn dns_connected_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let zones = self.dns.zones.ready();
        let mut rows: Vec<Vec<AnyElement>> = Vec::new();
        let mut problems: Vec<String> = Vec::new();
        for account in &self.dns.accounts {
            let account_id = account.meta.id.clone();
            let name = account.meta.label.clone();
            let mut status = wrap_row().gap(px(6.));
            if account.handle.is_some() {
                status = status.child(pill("Connected", Tone::Ok));
            } else {
                status = status.child(pill("Not connected", Tone::Bad));
                problems.push(format!(
                    "{name}: {}",
                    account
                        .problem
                        .as_deref()
                        .unwrap_or("The credential cannot be used.")
                ));
            }
            if let Some(z) = zones {
                if let Some(reason) = z.failed.get(&account_id) {
                    status = status.child(pill("Zones not read", Tone::Bad));
                    problems.push(format!("{name}: could not read the zones: {reason}"));
                } else {
                    let count = z.entries.iter().filter(|e| e.account == account_id).count();
                    status = status.child(
                        text_dim(format!(
                            "{count} {}",
                            if count == 1 { "zone" } else { "zones" }
                        ))
                        .text_size(px(font::SM)),
                    );
                }
            }
            let (check_id, remove_id) = (account_id.clone(), account_id.clone());
            let actions = wrap_row()
                .gap(px(6.))
                .child(act(
                    false,
                    id("dns-check", &account_id),
                    "Check",
                    BtnKind::Plain,
                    move |this, cx| this.dns_recheck_provider(check_id.clone(), cx),
                    cx,
                ))
                .child(act(
                    false,
                    id("dns-remove", &account_id),
                    "Remove",
                    BtnKind::Danger,
                    move |this, cx| this.dns_remove_provider(remove_id.clone(), cx),
                    cx,
                ))
                .into_any_element();
            rows.push(vec![
                clip(name).into_any_element(),
                cell_text(account.kind.label()),
                status.into_any_element(),
                actions,
            ]);
        }
        let cols = [
            Col::flex("Name").min(140.),
            Col::fixed("Provider", 120.),
            Col::flex("Status").min(220.),
            Col::fixed("", 170.),
        ];
        let body = stack(12.)
            .child(wide(
                id("dns-accounts", "table"),
                640.,
                table(&cols, rows, None),
            ))
            .children(problems.iter().map(|p| notice(p, Tone::Bad)));
        card(
            Some("Connected providers"),
            Some("The accounts your DNS is managed through."),
            body,
        )
        .into_any_element()
    }

    fn dns_add_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let f = &self.dns.form;
        let kind = f.kind;
        let mut kinds = Vec::new();
        for k in ProviderKind::ALL {
            kinds.push(
                seg_item(id("dns-kind", k.slug()), k.label(), k == kind)
                    .on_click(cx.listener(move |this, _, _, cx| this.dns_pick_kind(k, cx)))
                    .into_any_element(),
            );
        }
        let link = if kind == ProviderKind::Cloudflare {
            act(
                false,
                id("dns", "token-page"),
                "Create token in Cloudflare",
                BtnKind::Primary,
                |this, cx| this.dns_open_token_page(cx),
                cx,
            )
        } else {
            act(
                false,
                id("dns", "token-page"),
                &format!("Open {} page", kind.label()),
                BtnKind::Plain,
                |this, cx| this.dns_open_token_page(cx),
                cx,
            )
        };
        let mut fields = vec![
            field("Name", Some("How this account is listed."), f.label.clone()).into_any_element(),
        ];
        if kind.credential_is_pair() {
            fields.push(field("API key", None, f.key.clone()).into_any_element());
            fields.push(field("Secret key", None, f.secret.clone()).into_any_element());
        } else {
            fields.push(field(kind.credential_hint(), None, f.key.clone()).into_any_element());
        }
        let connect = if f.busy {
            btn_off("Checking...").into_any_element()
        } else {
            btn(id("dns", "connect"), "Connect", BtnKind::Primary)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.dns_connect(cx);
                    cx.notify();
                }))
                .into_any_element()
        };
        let mut body = stack(12.)
            .child(div().flex().child(seg_row(kinds)))
            .child(note(kind.token_steps()))
            .child(wrap_row().child(link));
        if f.opened_link {
            body = body.child(note("Paste the credential below, then press Connect."));
        }
        body = body
            .child(form_grid(fields))
            .child(wrap_row().child(connect));
        match &f.result {
            Some(Ok(verified)) => {
                let summary = if verified.summary.is_empty() {
                    "Connected."
                } else {
                    verified.summary.as_str()
                };
                body = body.child(notice(summary, Tone::Ok));
                for warning in &verified.warnings {
                    body = body.child(notice(warning, Tone::Warn));
                }
            }
            Some(Err(text)) => body = body.child(notice(text, Tone::Bad)),
            None => {}
        }
        let storage = if self.demo {
            "Demo data: nothing is stored.".to_string()
        } else {
            format!(
                "The credential is stored in your system keychain. It is sent only to {}.",
                kind.label()
            )
        };
        card(
            Some("Add a provider"),
            Some("Pick the provider that holds your DNS."),
            body.child(note(&storage).text_size(px(font::XS))),
        )
        .into_any_element()
    }

    fn dns_nodes_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut body = stack(12.);
        if self.config.nodes.is_empty() {
            body = body.child(empty_state(
                "No nodes yet",
                "Connect a node on the Nodes page, then give it a public address here.",
            ));
        } else {
            body = body.child(note("Use an address, or a name (CNAME), not both."));
            for node in &self.config.nodes {
                let Some(form) = self.dns.addrs.get(&node.name) else {
                    continue;
                };
                body = body.child(self.dns_node_row(&node.name, form, cx));
            }
        }
        card(
            Some("Where your nodes are"),
            Some(
                "DNS records for a site point at the node that serves it. Give each node the public address visitors reach.",
            ),
            body,
        )
        .into_any_element()
    }

    fn dns_node_row(&self, name: &str, form: &NodeForm, cx: &mut Context<Self>) -> Div {
        let target = name.to_string();
        let save = act(
            false,
            id("dns-node-save", name),
            "Save",
            BtnKind::Plain,
            move |this, cx| this.dns_save_node(target.clone(), cx),
            cx,
        );
        div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(12.))
            .rounded(px(ROW_RADIUS))
            .border_1()
            .border_color(c(BORDER))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(strong(name.to_string()))
                    .child(save),
            )
            .child(form_grid(vec![
                field("IPv4", None, form.ipv4.clone()).into_any_element(),
                field("IPv6", None, form.ipv6.clone()).into_any_element(),
                field(
                    "CNAME",
                    Some("A name instead of an address."),
                    form.cname.clone(),
                )
                .into_any_element(),
            ]))
    }

    fn dns_defaults_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let current = self.config.dns.proxy;
        let mut policies = Vec::new();
        for (policy, label) in [
            (DnsProxy::Follow, "Follow the site"),
            (DnsProxy::Always, "Always proxy"),
            (DnsProxy::Never, "Never proxy"),
        ] {
            policies.push(
                seg_item(id("dns-proxy", label), label, current == policy)
                    .on_click(cx.listener(move |this, _, _, cx| this.dns_set_proxy(policy, cx)))
                    .into_any_element(),
            );
        }
        let save = act(
            false,
            id("dns", "ttl-save"),
            "Save",
            BtnKind::Plain,
            |this, cx| this.dns_save_ttl(cx),
            cx,
        );
        let body = stack(12.)
            .child(strong("Proxy").text_size(px(font::SM)))
            .child(div().flex().child(seg_row(policies)))
            .child(note(
                "Follow the site proxies a record when the site only accepts Cloudflare traffic. Only Cloudflare can proxy; other providers ignore this.",
            ))
            .child(form_grid(vec![
                field(
                    "TTL",
                    Some("auto, or 30 to 86400 seconds"),
                    self.dns.ttl_input.clone(),
                )
                .into_any_element(),
            ]))
            .child(wrap_row().child(save));
        card(
            Some("Defaults for new records"),
            Some("Used when the sync creates records for your sites."),
            body,
        )
        .into_any_element()
    }
}
