//! The menu bar icon. Closing the window only hides it, so alerts keep arriving.
use std::sync::Arc;

use anyhow::Result;
use futures::{StreamExt, channel::mpsc::unbounded};
use gpui::{App, Entity};
use tray_icon::{
    Icon, TrayIcon, TrayIconBuilder,
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
};

use crate::app::Outweir;

/// Drawn by `packaging/macos/icon.py`.
const ICON: &[u8] = include_bytes!("tray.rgba");
const SIDE: u32 = 44;

struct Tray {
    icon: TrayIcon,
    line: MenuItem,
    shown: (usize, String),
}

impl Tray {
    fn new() -> Result<Self> {
        let line = MenuItem::with_id("line", "", true, None);
        let menu = Menu::with_items(&[
            &line,
            &PredefinedMenuItem::separator(),
            &MenuItem::with_id("open", "Open Outweir", true, None),
            &MenuItem::with_id("quit", "Quit Outweir", true, None),
        ])?;
        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_icon_templated(Icon::from_rgba(ICON.to_vec(), SIDE, SIDE)?)
            .with_tooltip("Outweir")
            .build()?;
        Ok(Self {
            icon,
            line,
            shown: (0, String::new()),
        })
    }

    fn show(&mut self, now: (usize, String)) {
        if now != self.shown {
            self.line.set_text(&now.1);
            // The number of critical incidents, next to the icon.
            self.icon.set_title((now.0 > 0).then(|| now.0.to_string()));
            self.shown = now;
        }
    }
}

pub fn start(view: &Entity<Outweir>, cx: &mut App) -> Result<()> {
    let mut tray = Tray::new()?;
    tray.show(view.read(cx).headline());
    cx.observe(view, move |view, cx| tray.show(view.read(cx).headline())).detach();

    let (tx, mut clicks) = unbounded();
    MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
        let _ = tx.unbounded_send(e.id.0);
    })));
    let view = view.downgrade();
    cx.spawn(async move |cx| {
        while let Some(id) = clicks.next().await {
            cx.update(|cx| {
                if id == "quit" {
                    return cx.quit();
                }
                cx.activate(true);
                if id == "line" {
                    let _ = view.update(cx, |this, cx| this.go_to_trouble(cx));
                }
            });
        }
    })
    .detach();
    Ok(())
}
