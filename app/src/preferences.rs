//! Desktop preferences contain appearance and provider details, never API key values.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scheme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Family {
    #[default]
    Manrope,
    System,
    Serif,
    Mono,
}
impl Family {
    pub fn name(self) -> &'static str {
        match self {
            Self::Manrope => "Manrope",
            Self::System => {
                if cfg!(target_os = "macos") {
                    ".SystemUIFont"
                } else {
                    "DejaVu Sans"
                }
            }
            Self::Serif => {
                if cfg!(target_os = "macos") {
                    "Georgia"
                } else {
                    "DejaVu Serif"
                }
            }
            Self::Mono => {
                if cfg!(target_os = "macos") {
                    "Menlo"
                } else {
                    "DejaVu Sans Mono"
                }
            }
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Manrope => "Manrope",
            Self::System => "System",
            Self::Serif => "Serif",
            Self::Mono => "Monospace",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Palette {
    pub accent: String,
    pub canvas: String,
    pub panel: String,
    pub sidebar: String,
    pub text: String,
    pub muted: String,
    pub border: String,
    pub success: String,
    pub warning: String,
    pub danger: String,
}
impl Default for Palette {
    fn default() -> Self {
        Self::light()
    }
}
impl Palette {
    pub fn light() -> Self {
        Self::from([
            "365eea", "f7f8fc", "ffffff", "eef0fa", "202337", "73788c", "e2e5ef", "256b3c", "956000", "b3261e",
        ])
    }
    pub fn dark() -> Self {
        Self::from([
            "93a7ff", "15161f", "1e202d", "191b27", "f0f1fa", "a1a7bf", "343848", "8ad6a0", "f0bd75", "ff9a96",
        ])
    }
    fn from(values: [&str; 10]) -> Self {
        let [accent, canvas, panel, sidebar, text, muted, border, success, warning, danger] = values.map(|s| format!("#{s}"));
        Self {
            accent,
            canvas,
            panel,
            sidebar,
            text,
            muted,
            border,
            success,
            warning,
            danger,
        }
    }
    pub fn colors(&self) -> [(&'static str, &str); 10] {
        [
            ("accent", &self.accent),
            ("canvas", &self.canvas),
            ("panel", &self.panel),
            ("sidebar", &self.sidebar),
            ("text", &self.text),
            ("muted", &self.muted),
            ("border", &self.border),
            ("success", &self.success),
            ("warning", &self.warning),
            ("danger", &self.danger),
        ]
    }
    pub fn set(&mut self, key: &str, value: String) {
        match key {
            "accent" => self.accent = value,
            "canvas" => self.canvas = value,
            "panel" => self.panel = value,
            "sidebar" => self.sidebar = value,
            "text" => self.text = value,
            "muted" => self.muted = value,
            "border" => self.border = value,
            "success" => self.success = value,
            "warning" => self.warning = value,
            "danger" => self.danger = value,
            _ => {}
        }
    }
}
pub fn hex(s: &str) -> Result<u32> {
    let s = s.trim().trim_start_matches('#');
    ensure!(
        s.len() == 6 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "Use a six-digit color such as #365EEA"
    );
    Ok(u32::from_str_radix(s, 16)?)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Typography {
    pub body: Family,
    pub headings: Family,
    pub navigation: Family,
    pub code: Family,
    pub body_size: f32,
    pub heading_size: f32,
    pub title_size: f32,
    pub small_size: f32,
    pub navigation_size: f32,
    pub code_size: f32,
    pub hero_size: f32,
}
impl Default for Typography {
    fn default() -> Self {
        Self {
            body: Family::Manrope,
            headings: Family::Manrope,
            navigation: Family::Manrope,
            code: Family::Mono,
            body_size: 14.,
            heading_size: 15.,
            title_size: 24.,
            small_size: 12.,
            navigation_size: 14.,
            code_size: 12.,
            hero_size: 36.,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Layout {
    pub padding: f32,
    pub section_gap: f32,
    pub row_height: f32,
    pub row_padding: f32,
    pub sidebar_width: f32,
    pub radius: f32,
    pub tab_height: f32,
}
impl Default for Layout {
    fn default() -> Self {
        Self {
            padding: 32.,
            section_gap: 24.,
            row_height: 40.,
            row_padding: 12.,
            sidebar_width: 204.,
            radius: 12.,
            tab_height: 40.,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Appearance {
    pub scheme: Scheme,
    pub light: Palette,
    pub dark: Palette,
    pub typography: Typography,
    pub layout: Layout,
    pub motion: bool,
}
impl Default for Appearance {
    fn default() -> Self {
        Self {
            scheme: Scheme::System,
            light: Palette::light(),
            dark: Palette::dark(),
            typography: Typography::default(),
            layout: Layout::default(),
            motion: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AiProvider {
    #[default]
    Local,
    Compatible,
    Openai,
    Anthropic,
    Google,
    Deepseek,
    Kimi,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProviderProfile {
    pub url: String,
    pub model: String,
    pub key_file: String,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Assistant {
    pub enabled: bool,
    pub auto_detect_local: bool,
    pub provider: AiProvider,
    pub url: String,
    pub model: String,
    pub key_file: String,
    pub profiles: std::collections::BTreeMap<AiProvider, ProviderProfile>,
}
impl Default for Assistant {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_detect_local: true,
            provider: AiProvider::Local,
            url: "http://127.0.0.1:11434/v1".into(),
            model: String::new(),
            key_file: String::new(),
            profiles: Default::default(),
        }
    }
}
impl AiProvider {
    pub fn endpoint(self) -> &'static str {
        match self {
            Self::Local => "http://127.0.0.1:11434/v1",
            Self::Openai => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com/v1/messages",
            Self::Google => "https://generativelanguage.googleapis.com/v1beta/openai",
            Self::Deepseek => "https://api.deepseek.com",
            Self::Kimi => "https://api.moonshot.ai/v1",
            Self::Compatible => "https://your-provider.example/v1",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Local => "Local model",
            Self::Openai => "OpenAI",
            Self::Anthropic => "Anthropic",
            Self::Google => "Google",
            Self::Deepseek => "DeepSeek",
            Self::Kimi => "Kimi",
            Self::Compatible => "Custom endpoint",
        }
    }
    pub fn json_mode(self) -> bool {
        matches!(self, Self::Deepseek | Self::Kimi | Self::Compatible)
    }
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub appearance: Appearance,
    pub assistant: Assistant,
}
impl gpui::Global for Preferences {}

impl Preferences {
    pub fn validate(&self) -> Result<()> {
        for p in [&self.appearance.light, &self.appearance.dark] {
            for (_, color) in p.colors() {
                hex(color)?;
            }
        }
        let t = &self.appearance.typography;
        let l = &self.appearance.layout;
        for (name, value, min, max) in [
            ("Body size", t.body_size, 11., 24.),
            ("Heading size", t.heading_size, 12., 32.),
            ("Title size", t.title_size, 18., 44.),
            ("Small text size", t.small_size, 10., 20.),
            ("Navigation size", t.navigation_size, 11., 22.),
            ("Code size", t.code_size, 10., 22.),
            ("Home heading size", t.hero_size, 24., 56.),
            ("Page padding", l.padding, 12., 56.),
            ("Section spacing", l.section_gap, 8., 40.),
            ("Row height", l.row_height, 32., 64.),
            ("Row padding", l.row_padding, 6., 24.),
            ("Sidebar width", l.sidebar_width, 176., 280.),
            ("Corner radius", l.radius, 0., 24.),
            ("Tab height", l.tab_height, 32., 52.),
        ] {
            ensure!(
                value.is_finite() && (min..=max).contains(&value),
                "{name} must be between {min} and {max}"
            );
        }
        Ok(())
    }
    pub fn save(&self) -> Result<()> {
        if let Some(path) = path() {
            self.save_to(&path)?;
        }
        Ok(())
    }
    pub fn save_to(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.new");
        fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        fs::rename(tmp, path).context("could not save preferences")
    }
    pub fn load() -> Result<Self> {
        match path() {
            Some(p) if p.exists() => Self::load_from(&p),
            _ => Ok(Self::default()),
        }
    }
    pub fn load_from(path: &Path) -> Result<Self> {
        let p: Self = serde_json::from_slice(&fs::read(path)?)?;
        p.validate()?;
        Ok(p)
    }
}
fn path() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    let dir = std::env::var_os("OUTWEIR_APP_DIR").map(PathBuf::from).or_else(|| {
        let home = PathBuf::from(std::env::var_os("HOME")?);
        Some(home.join(if cfg!(target_os = "macos") {
            "Library/Application Support/Outweir"
        } else {
            ".config/outweir"
        }))
    })?;
    Some(dir.join("preferences.json"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_sizes_and_colors_are_rejected() {
        let mut p = Preferences::default();
        p.appearance.layout.padding = f32::NAN;
        assert!(p.validate().is_err());
        p.appearance.layout.padding = 32.;
        p.appearance.dark.accent = "<bad>".into();
        assert!(p.validate().is_err());
        assert!(hex("#AABBCC").is_ok());
    }
    #[test]
    fn preferences_round_trip_and_accept_missing_new_fields() {
        let mut p = Preferences::default();
        p.appearance.typography.body_size = 17.;
        p.appearance.dark.accent = "#10aabb".into();
        let path = std::env::temp_dir().join(format!("outweir-prefs-{}.json", std::process::id()));
        p.save_to(&path).unwrap();
        assert_eq!(Preferences::load_from(&path).unwrap(), p);
        fs::remove_file(path).unwrap();
        let p: Preferences = serde_json::from_str("{}").unwrap();
        assert_eq!(p, Preferences::default());
    }
}
