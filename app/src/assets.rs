//! Icons built into the program: the ready-made controls' own, and the ones used here.
use std::borrow::Cow;

use gpui::{AssetSource, Result, SharedString};
use gpui_kit_assets::{Assets as Controls, icon_assets};

icon_assets!(
    Ours,
    [
        ArrowRight,
        ArrowLeft,
        ArrowUp,
        House,
        Sparkles,
        Palette,
        Type,
        SlidersHorizontal,
        Bell,
        Plus,
        X,
        Check,
        ChevronRight,
        CircleAlert,
        Copy,
        ListChecks,
        Lock,
        ScrollText,
        Server,
        Settings,
        ShieldAlert,
        ShieldCheck,
        ShieldQuestionMark,
        Timer,
        TriangleAlert,
        Unplug
    ]
);

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path == "flow.svg" {
            return Ok(Some(Cow::Borrowed(include_bytes!("../assets/flow.svg"))));
        }
        if path == "outweir-icon.png" {
            return Ok(Some(Cow::Borrowed(include_bytes!("../../packaging/macos/icon.png"))));
        }
        match Ours.load(path)? {
            None => Controls.load(path),
            found => Ok(found),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        Ok([Ours.list(path)?, Controls.list(path)?].concat())
    }
}

/// Bundle the same typeface on every platform; the OFL lives beside the font.
pub fn fonts(cx: &mut gpui::App) {
    if let Err(error) = cx.text_system().add_fonts(vec![
        Cow::Borrowed(include_bytes!("../assets/fonts/Manrope-Regular.ttf")),
        Cow::Borrowed(include_bytes!("../assets/fonts/Manrope-Medium.ttf")),
        Cow::Borrowed(include_bytes!("../assets/fonts/Manrope-SemiBold.ttf")),
        Cow::Borrowed(include_bytes!("../assets/fonts/Manrope-Bold.ttf")),
    ]) {
        eprintln!("could not load the Outweir typeface: {error}");
    }
}
