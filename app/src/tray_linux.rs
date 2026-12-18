//! The tray icon, on desktops that have a tray. With one, closing the window only puts it away, so alerts keep arriving.
use anyhow::{Context as _, Result};
use futures::{
    StreamExt,
    channel::mpsc::{UnboundedSender, unbounded},
};
use gpui::{AnyWindowHandle, App, Entity};
use ksni::{
    Status, ToolTip,
    blocking::TrayMethods,
    menu::{MenuItem, StandardItem},
};

use crate::{ID, app::Outweir};

struct Tray {
    /// The number of critical incidents, and one line about the state of every machine.
    shown: (usize, String),
    clicks: UnboundedSender<&'static str>,
}

impl Tray {
    fn item(&self, label: &str, click: &'static str) -> MenuItem<Self> {
        StandardItem {
            label: label.into(),
            activate: Box::new(move |this: &mut Self| {
                let _ = this.clicks.unbounded_send(click);
            }),
            ..Default::default()
        }
        .into()
    }
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        ID.into()
    }

    fn title(&self) -> String {
        "Outweir".into()
    }

    /// The package installs the app's icon under this name.
    fn icon_name(&self) -> String {
        ID.into()
    }

    fn status(&self) -> Status {
        if self.shown.0 > 0 { Status::NeedsAttention } else { Status::Active }
    }

    fn attention_icon_name(&self) -> String {
        ID.into()
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: "Outweir".into(),
            description: self.shown.1.clone(),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.clicks.unbounded_send("open");
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        vec![
            self.item(&self.shown.1, "line"),
            MenuItem::Separator,
            self.item("Open Outweir", "open"),
            self.item("Quit Outweir", "quit"),
        ]
    }
}

/// Fails when this desktop shows no tray icons, as GNOME does without an extension. Closing the window then quits.
pub fn start(view: &Entity<Outweir>, window: AnyWindowHandle, cx: &mut App) -> Result<()> {
    let (tx, mut clicks) = unbounded();
    let tray = Tray {
        shown: view.read(cx).headline(),
        clicks: tx,
    };
    let handle = tray.spawn().context("this desktop has no tray")?;
    cx.observe(view, move |view, cx| {
        let now = view.read(cx).headline();
        handle.update(|tray| tray.shown = now);
    })
    .detach();
    let view = view.downgrade();
    cx.spawn(async move |cx| {
        while let Some(click) = clicks.next().await {
            cx.update(|cx| {
                if click == "quit" {
                    return cx.quit();
                }
                let _ = window.update(cx, |_, window, _| window.activate_window());
                if click == "line" {
                    let _ = view.update(cx, |this, cx| this.go_to_trouble(cx));
                }
            });
        }
    })
    .detach();
    Ok(())
}
