//! A read-only view of the running `lpm dev` sessions, shared by
//! `lpm sessions`, its JSON output and the macOS menu.

pub mod cache_check;
#[cfg(target_os = "macos")]
pub mod control;
pub mod crons;
pub mod favicon;
mod label;
#[cfg(target_os = "macos")]
pub mod menu;
pub mod model;
pub mod open;
mod private_dir;
pub mod profile;
pub mod qr;
pub mod tunnel;
pub mod update;

pub use label::{BranchLabel, LabelCache, ProjectLabel, sanitize_label, sanitize_path_label};
pub use model::{
    Action, CacheBadge, Discovery, LanAccess, Preview, ReadOnlyReason, ServiceView, SessionState,
    SessionView, Snapshot, Tunnel, UnverifiedReason, ago, hydrate_snapshot_from_observation,
    observe_fast, recompute_titles, snapshot, snapshot_and_prune, snapshot_of,
    snapshot_with_labels,
};
