//! Every movement in the interface. Motion shows what changed and where it came from, and is never
//! needed to understand a screen. GPUI skips all of it when the system asks for reduced motion.
use std::time::Duration;

use gpui::{
    Animation, AnimationExt, Div, ElementId, IntoElement, SpringAnimation, SpringConfig, Styled, ease_out_quint, pulsating_between, px,
};

/// Settles in about a quarter of a second with a barely visible overshoot, like the system's own.
const GLIDE: SpringConfig = SpringConfig::new(520., 42., 1.);
const ENTER: Duration = Duration::from_millis(260);
const REVEAL: Duration = Duration::from_millis(220);
const BREATH: Duration = Duration::from_millis(2400);

/// New content fades in while rising a few pixels. A new `id` plays it again.
pub fn enter(id: impl Into<ElementId>, rise: f32, what: Div) -> impl IntoElement {
    what.relative()
        .with_animation(id, Animation::new(ENTER).with_easing(ease_out_quint()), move |d, at| {
            d.opacity(at).top(px(rise * (1. - at)))
        })
}

/// A message that makes room for itself instead of pushing the page down in one jump.
pub fn reveal(id: impl Into<ElementId>, tallest: f32, what: Div) -> impl IntoElement {
    what.overflow_hidden()
        .with_animation(id, Animation::new(REVEAL).with_easing(ease_out_quint()), move |d, at| {
            if at < 1. { d.opacity(at).max_h(px(tallest * at)) } else { d }
        })
}

/// Slides a marker to `place`, keeping its speed when the target changes on the way.
pub fn glide(id: impl Into<ElementId>, place: f32, what: Div, put: impl Fn(Div, f32) -> Div + 'static) -> impl IntoElement {
    what.with_spring(id, SpringAnimation::new(GLIDE).to(place).with_epsilon(0.001), put)
}

/// Waiting for something. Ten frames a second are enough for a slow fade.
pub fn breathe(id: impl Into<ElementId>, what: Div) -> impl IntoElement {
    let slow = Animation::new(BREATH)
        .repeat()
        .with_max_fps(10.)
        .with_easing(pulsating_between(0.45, 1.));
    what.with_animation(id, slow, |d, at| d.opacity(at))
}
