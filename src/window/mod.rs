//! The approval process receives the route, never a value from the vault.

pub mod model;
pub mod paint;
pub mod ui;

pub use model::{Answer, Question, Standing};
pub mod control;
mod pipe;
pub use pipe::{add, export, recovery, serve, show};
mod clip;
mod desktop;
