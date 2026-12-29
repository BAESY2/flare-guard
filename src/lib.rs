//! flare-guard: deception-based defense against AI hacking agents and
//! AI-driven infostealers.
//!
//! The library is split into a platform-independent core (seed, templates,
//! packs, generator, manifest, detection, response policy, hooks) and thin
//! platform backends (`platform::*`). Everything here is defensive and
//! passive: the only things flare-guard ever writes are inert decoy files on
//! the protected machine, and the only processes it ever touches are local
//! processes on that same machine.

pub mod alertlog;
pub mod config;
pub mod deploy;
pub mod detect;
pub mod events;
pub mod fake;
pub mod generator;
pub mod hooks;
pub mod i18n;
pub mod intel;
pub mod manifest;
pub mod pack;
pub mod paths;
pub mod platform;
pub mod poll;
pub mod process;
pub mod response;
pub mod safety;
pub mod seed;
pub mod template;
pub mod util;
pub mod watch;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
