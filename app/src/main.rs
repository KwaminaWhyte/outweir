//! The Outweir desktop app. Shows and changes agents; decides nothing about traffic itself.
mod app;
mod assets;
mod chat;
mod kit;
mod link;
mod machines;
mod model_picker;
mod motion;
mod pages;
mod preferences;
mod settings;
mod system;
#[cfg(test)]
mod tests;
#[cfg(target_os = "macos")]
mod tray;
#[cfg(target_os = "linux")]
mod tray_linux;
mod workspaces;

use app::Outweir;
use gpui::{
    App, AppContext, Bounds, KeyBinding, Menu, MenuItem, TitlebarOptions, WindowBackgroundAppearance, WindowBounds, WindowOptions, actions,
    point, px, size,
};
use gpui_component::Root;
use kit::Tokens;

const ID: &str = "com.addens.outweir";

actions!(
    outweir,
    [
        Quit,
        Hide,
        CloseWorkspace,
        CycleNext,
        CyclePrevious,
        ShowHome,
        ShowMachines,
        ShowSettings
    ]
);

fn shortcuts(cx: &mut App) {
    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.on_action(|_: &Hide, cx| cx.hide());
    if cfg!(target_os = "macos") {
        cx.bind_keys([
            KeyBinding::new("cmd-q", Quit, None),
            KeyBinding::new("cmd-h", Hide, None),
            KeyBinding::new("cmd-w", CloseWorkspace, None),
            KeyBinding::new("cmd-1", ShowHome, None),
            KeyBinding::new("cmd-2", ShowMachines, None),
            KeyBinding::new("cmd-,", ShowSettings, None),
        ]);
    } else {
        cx.bind_keys([
            KeyBinding::new("ctrl-q", Quit, None),
            KeyBinding::new("ctrl-w", CloseWorkspace, None),
            KeyBinding::new("ctrl-1", ShowHome, None),
            KeyBinding::new("ctrl-2", ShowMachines, None),
            KeyBinding::new("ctrl-,", ShowSettings, None),
        ]);
    }
    cx.bind_keys([
        KeyBinding::new("ctrl-tab", CycleNext, None),
        KeyBinding::new("ctrl-shift-tab", CyclePrevious, None),
    ]);
    cx.set_menus([Menu::new("Outweir").items([MenuItem::action("Hide Outweir", Hide), MenuItem::action("Quit Outweir", Quit)])]);
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--ai-chat-worker") {
        if chat::worker().is_err() {
            std::process::exit(1);
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--ai-models-worker") {
        if model_picker::worker().is_err() {
            std::process::exit(1);
        }
        return;
    }
    let screen = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    if cfg!(target_os = "linux") && !screen("WAYLAND_DISPLAY") && !screen("DISPLAY") {
        eprintln!("Outweir needs a desktop to show its window. On a server, use `outweir` instead.");
        std::process::exit(1);
    }
    machines::keep_old_folder();
    gpui_platform::application().with_assets(assets::Assets).run(|cx: &mut App| {
        let preferences = preferences::Preferences::load().unwrap_or_else(|error| {
            eprintln!("Could not load preferences: {error}");
            preferences::Preferences::default()
        });
        cx.set_global(preferences);
        assets::fonts(cx);
        gpui_component::init(cx);
        cx.set_app_identity(ID, "Outweir");
        Tokens::apply(cx.window_appearance(), None, cx);
        shortcuts(cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, size(px(1080.), px(720.)), cx))),
            window_min_size: Some(size(px(860.), px(560.))),
            titlebar: Some(TitlebarOptions {
                title: Some("Outweir".into()),
                appears_transparent: cfg!(target_os = "macos"),
                traffic_light_position: Some(point(px(16.), px(16.))),
            }),
            window_background: if system::wishes().opaque {
                WindowBackgroundAppearance::Opaque
            } else {
                WindowBackgroundAppearance::Blurred
            },
            // Matches the .desktop file, which is how Linux finds the icon and name.
            app_id: Some(ID.into()),
            ..Default::default()
        };
        let opened = cx.open_window(options, |window, cx| {
            window
                .observe_window_appearance(|window, cx| Tokens::apply(window.appearance(), Some(window), cx))
                .detach();
            let view = cx.new(|cx| {
                // Settings can change while the app is in the background.
                cx.observe_window_activation(window, |_, window, cx| Tokens::apply(window.appearance(), Some(window), cx))
                    .detach();
                Outweir::new(machines::load(), link::start, window, cx)
            });
            let target = view.downgrade();
            cx.on_system_notification_response(move |response, cx| {
                let answered = response
                    .action_id
                    .is_some_and(|b| target.update(cx, |this, cx| this.press_tag(&response.tag, &b, cx)).unwrap_or(false));
                // Answering shouldn't pull anyone out of what they were doing.
                if !answered {
                    cx.activate(true);
                    let _ = target.update(cx, |this, cx| this.open_tag(&response.tag, cx));
                }
            });
            #[cfg(target_os = "macos")]
            match tray::start(&view, cx) {
                Ok(()) => window.on_window_should_close(cx, |_, cx| {
                    cx.hide();
                    false
                }),
                Err(e) => eprintln!("no menu bar icon: {e:#}"),
            }
            // Linux can't hide a window, so it goes to the taskbar. The tray icon brings it back.
            #[cfg(target_os = "linux")]
            match tray_linux::start(&view, window.window_handle(), cx) {
                Ok(()) => window.on_window_should_close(cx, |window, _| {
                    window.minimize_window();
                    false
                }),
                Err(e) => eprintln!("closing the window will quit Outweir: {e:#}"),
            }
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
