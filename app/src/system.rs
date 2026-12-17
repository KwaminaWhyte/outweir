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

#[cfg(not(target_os = "macos"))]
pub fn wishes() -> Wishes {
    Wishes {
        still: false,
        opaque: true,
    }
}
