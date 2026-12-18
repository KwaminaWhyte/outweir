use crate::{
    app::{Outweir, Page},
    kit::{Tokens, col, row},
};
use gpui::{Context, Div, FontWeight, div, prelude::*, px};
use gpui_component::{
    Sizable,
    button::{Button, ButtonVariants},
};
use gpui_kit_assets::IconName;
impl Outweir {
    pub fn workspace_tabs(&self, t: Tokens, cx: &mut Context<Self>) -> Div {
        row()
            .font_family(t.nav_font.name())
            .text_size(px(t.nav_size))
            .flex_none()
            .gap_1()
            .px_3()
            .when(cfg!(target_os = "macos") && !self.page.is_workspace(), |r| r.pl(px(92.)))
            .pt_2()
            .pb_2()
            .min_h(px(t.tab_height + 16.))
            .child(
                Button::new("home-tab")
                    .ghost()
                    .icon(IconName::House)
                    .label("Home")
                    .h(px(t.tab_height))
                    .when(self.page == Page::Home, |b| b.bg(t.panel).text_color(t.accent))
                    .on_click(cx.listener(|this, _, _, cx| this.go(Page::Home, cx))),
            )
            .child(
                Button::new("machines-tab")
                    .ghost()
                    .icon(IconName::Server)
                    .label("Machines")
                    .h(px(t.tab_height))
                    .when(self.page == Page::Machines, |b| b.bg(t.panel).text_color(t.accent))
                    .on_click(cx.listener(|this, _, _, cx| this.go(Page::Machines, cx))),
            )
            .child(
                row()
                    .id("machine-tabs")
                    .flex_1()
                    .min_w_0()
                    .overflow_x_scroll()
                    .gap_1()
                    .children(self.workspaces.iter().filter_map(|tab| {
                        let (n, m) = self.machines.iter().enumerate().find(|(_, m)| m.id == tab.machine)?;
                        let active = self.page.is_workspace() && self.current == n;
                        let id = m.id;
                        Some(
                            row()
                                .id(("machine-tab", id))
                                .role(gpui::Role::Button)
                                .aria_label(format!("Open {}", m.name))
                                .aria_selected(active)
                                .tab_index(0)
                                .flex_none()
                                .h(px(t.tab_height))
                                .min_w(px(150.))
                                .max_w(px(230.))
                                .px_3()
                                .gap_2()
                                .rounded(px(t.round))
                                .bg(if active { t.panel } else { t.canvas })
                                .when(active, |r| r.border_1().border_color(t.line))
                                .hover(|r| r.bg(t.fill))
                                .focus_visible(|r| r.border_1().border_color(t.accent))
                                .child(div().size(px(6.)).rounded_full().bg(if m.lost.is_some() {
                                    t.warn
                                } else if m.data.is_some() {
                                    t.good
                                } else {
                                    t.mute
                                }))
                                .child(
                                    col().min_w_0().flex_1().child(
                                        div()
                                            .truncate()
                                            .text_size(px(t.nav_size))
                                            .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                                            .child(m.name.clone()),
                                    ),
                                )
                                .child(
                                    Button::new(("close-machine-tab", id))
                                        .ghost()
                                        .xsmall()
                                        .icon(IconName::X)
                                        .tooltip("Close tab; monitoring continues")
                                        .accessibility_label(format!("Close {} tab", m.name))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            cx.stop_propagation();
                                            this.request_close_workspace(id, window, cx);
                                        })),
                                )
                                .on_click(cx.listener(move |this, _, _, cx| this.choose_machine(n, cx))),
                        )
                    })),
            )
            .child(
                Button::new("open-machine-tab")
                    .ghost()
                    .small()
                    .icon(IconName::Plus)
                    .tooltip("Open a machine")
                    .accessibility_label("Open a machine")
                    .on_click(cx.listener(|this, _, _, cx| this.go(Page::Machines, cx))),
            )
            .child(
                Button::new("global-settings")
                    .ghost()
                    .small()
                    .icon(IconName::Settings)
                    .tooltip("Settings")
                    .accessibility_label("Settings")
                    .when(self.page == Page::Settings, |b| b.bg(t.panel).text_color(t.accent))
                    .on_click(cx.listener(|this, _, _, cx| this.go(Page::Settings, cx))),
            )
    }
}
