//! Verify online licenses with [`methods::Key`] and reload signed files with
//! [`models::LicenseKey::load_from_string`].
//! Look up a customer's licenses by ID or secret with [`methods::Customer`].
//! Use [`methods::Data`] for custom values and usage counters, and
//! [`methods::Analytics`] to register feature usage events.

mod client;
mod error;
mod signing;

pub mod helpers;
pub mod methods;
pub mod models;

pub use client::*;
pub use error::*;
pub use models::*;
