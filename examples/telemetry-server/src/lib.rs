//! Reference collector for Takya threat telemetry. `publish = false`.

#![forbid(unsafe_code)]

pub mod html;
pub mod server;
pub mod store;
pub mod verify;

pub use server::{AppState, router};
pub use store::Store;
