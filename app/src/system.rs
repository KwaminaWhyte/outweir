//! What the system's accessibility settings ask of the interface.
#[cfg(target_os = "macos")]
use objc2_app_kit::NSWorkspace;

#[derive(Clone, Copy, Default)]
pub struct Wishes {
    pub still: bool,
    pub opaque: bool,
}

#[cfg(target_os = "macos")]
pub fn wishes() -> Wishes {
    let w = NSWorkspace::sharedWorkspace();
    Wishes {
        still: w.accessibilityDisplayShouldReduceMotion(),
        opaque: w.accessibilityDisplayShouldReduceTransparency() || w.accessibilityDisplayShouldIncreaseContrast(),
    }
}

/// GNOME and the desktops built on it keep this in gsettings, KDE in a file.
#[cfg(not(target_os = "macos"))]
pub fn wishes() -> Wishes {
    let gnome = || {
        let key = ["get", "org.gnome.desktop.interface", "enable-animations"];
        let out = std::process::Command::new("gsettings").args(key).output().ok()?;
        Some(out.stdout.starts_with(b"false"))
    };
    let kde = || {
        let home = std::path::PathBuf::from(std::env::var_os("HOME")?);
        Some(kde_still(&std::fs::read_to_string(home.join(".config/kdeglobals")).ok()?))
    };
    Wishes {
        still: !cfg!(test) && (gnome() == Some(true) || kde() == Some(true)),
        opaque: true,
    }
}

/// `AnimationDurationFactor=0` in the `[KDE]` section means no animations.
#[cfg(any(test, not(target_os = "macos")))]
fn kde_still(config: &str) -> bool {
    let mut section = "";
    config.lines().any(|l| {
        if l.starts_with('[') {
            section = l;
        }
        let value = l
            .strip_prefix("AnimationDurationFactor=")
            .and_then(|v| v.trim().parse::<f32>().ok());
        section == "[KDE]" && value == Some(0.)
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn kde_can_ask_for_no_motion() {
        assert!(super::kde_still("[General]\nx=1\n[KDE]\nAnimationDurationFactor=0\n"));
        assert!(!super::kde_still("[KDE]\nAnimationDurationFactor=0.5\n"));
        assert!(!super::kde_still("[Other]\nAnimationDurationFactor=0\n"));
    }
}
