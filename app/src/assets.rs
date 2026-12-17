//! Icons built into the program: the ready-made controls' own, and the ones used here.
use std::borrow::Cow;

use gpui::{AssetSource, Result, SharedString};
use gpui_kit_assets::{Assets as Controls, icon_assets};

icon_assets!(
    Ours,
    [
        ArrowRight,
        Check,
        ChevronsUpDown,
        CircleAlert,
        Copy,
        ListChecks,
        Lock,
        ScrollText,
        Server,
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
        match Ours.load(path)? {
            None => Controls.load(path),
            found => Ok(found),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        Ok([Ours.list(path)?, Controls.list(path)?].concat())
    }
}
