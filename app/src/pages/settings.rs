use crate::{
    app::{Page, Sluice, popup},
    kit::{READ, Tokens, col, heading, page_body, page_head, quiet, row},
};
use gpui::{Context, Div, prelude::*, px};
use gpui_component::button::Button;

impl Sluice {
    pub fn settings_page(&self, t: Tokens, cx: &mut Context<Self>) -> Div {
        col().flex_1().min_h_0()
            .child(page_head("Settings", "Preferences for Sluice on this computer.", t,
                Button::new("settings-back").label(if self.settings_return == Page::Machines { "Back to Machines" } else { "Back to workspace" })
                    .on_click(cx.listener(|this, _, _, cx| this.go(this.settings_return, cx)))))
            .child(page_body("settings")
                .child(
                    col()
                        .max_w(px(READ))
                        .gap_3()
                        .child(heading("Notifications"))
                        .child(quiet("Critical incidents pop up while Sluice is running. Send a test to be sure: if nothing appears, they are switched off in your system settings.", t))
                        .child(
                            row()
                                .gap_2()
                                .child(Button::new("test-popup").label("Send test notification").on_click(|_, _, cx| popup(cx, "This is a test", "Critical incidents will look like this.")))
                                .when(cfg!(target_os = "macos"), |r| {
                                    r.child(Button::new("popup-settings").label("Open notification settings").on_click(|_, _, cx| {
                                        cx.open_url("x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=com.addens.sluice");
                                    }))
                                }),
                        ),
                )
)
    }
}
