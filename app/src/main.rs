//! The Sluice desktop app. Shows and changes agents; decides nothing about traffic itself.
mod app;
mod assets;
mod kit;
mod link;
mod machines;
mod pages;
#[cfg(test)]
mod tests;

use app::Sluice;
use gpui::{App, AppContext, Bounds, TitlebarOptions, WindowBounds, WindowOptions, point, px, size};
use gpui_component::Root;
use kit::Tokens;

fn main() {
    gpui_platform::application().with_assets(assets::Assets).run(|cx: &mut App| {
        gpui_component::init(cx);
        cx.set_app_identity("com.addens.sluice", "Sluice");
        Tokens::apply(cx.window_appearance(), None, cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, size(px(1080.), px(720.)), cx))),
            window_min_size: Some(size(px(860.), px(560.))),
            titlebar: Some(TitlebarOptions {
                title: Some("Sluice".into()),
                appears_transparent: cfg!(target_os = "macos"),
                traffic_light_position: Some(point(px(16.), px(16.))),
            }),
            ..Default::default()
        };
        let opened = cx.open_window(options, |window, cx| {
            window
                .observe_window_appearance(|window, cx| Tokens::apply(window.appearance(), Some(window), cx))
                .detach();
            let view = cx.new(|cx| Sluice::new(machines::load(), link::start, window, cx));
            let target = view.downgrade();
            cx.on_system_notification_response(move |response, cx| {
                cx.activate(true);
                let _ = target.update(cx, |this, cx| this.open_tag(&response.tag, cx));
            });
            cx.new(|cx| Root::new(view, window, cx))
        });
        cx.spawn(async move |cx| {
            if let Err(e) = opened.await {
                eprintln!("cannot open a window: {e:#}");
                cx.update(|cx| cx.quit());
            }
        })
        .detach();
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        cx.activate(true);
    });
}
