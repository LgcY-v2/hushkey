//! The approval process receives the route, never a value from the vault.

pub mod model;
pub mod paint;
pub mod ui;

pub use model::{Answer, Question, Standing};
pub mod control;
mod pipe;
pub use pipe::{account_only, add, code, delete, export, recovery, serve, show, show_until, undo};
mod clip;
pub use clip::copy_key;
mod desktop;
mod open;
