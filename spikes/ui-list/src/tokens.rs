//! Every colour and size used by the prototype.
use gpui::{Hsla, WindowAppearance, rgb};

pub const ROW: f32 = 34.;
pub const PAD: f32 = 20.;
pub const TEXT: f32 = 13.;
pub const SMALL: f32 = 12.;
pub const TITLE: f32 = 20.;

#[derive(Clone, Copy)]
pub struct Tokens {
    pub canvas: Hsla,
    pub panel: Hsla,
    pub ink: Hsla,
    pub mute: Hsla,
    pub line: Hsla,
    pub accent: Hsla,
    pub soft: Hsla,
    pub bad: Hsla,
    pub bad_soft: Hsla,
}

impl Tokens {
    pub fn of(appearance: WindowAppearance) -> Self {
        let c = |v: u32| Hsla::from(rgb(v));
        match appearance {
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Self {
                canvas: c(0x0e1615),
                panel: c(0x152120),
                ink: c(0xe3ecea),
                mute: c(0x95a8a3),
                line: c(0x293937),
                accent: c(0x5cc4b8),
                soft: c(0x173532),
                bad: c(0xff8f84),
                bad_soft: c(0x3d1d1a),
            },
            _ => Self {
                canvas: c(0xf5f7f6),
                panel: c(0xffffff),
                ink: c(0x14211f),
                mute: c(0x586863),
                line: c(0xd5dedb),
                accent: c(0x0b6e66),
                soft: c(0xe0efec),
                bad: c(0xad2b21),
                bad_soft: c(0xfae3e0),
            },
        }
    }
}
