//! Reads DNS messages, remembers which name an address came from, and spots data hidden in lookups. No I/O.
mod message;
mod names;
mod tunnel;

pub use message::{Message, parse};
pub use names::Names;
pub use tunnel::{Finding, Source, Tunnels, base_domain};
