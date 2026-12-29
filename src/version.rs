//! Single source of truth for OS name and semantic version (sourced from Cargo.toml).

pub const OS_NAME: &str = "Allin OS";
#[allow(dead_code)]
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const VERSION_TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));
pub const OS_TITLE: &str = concat!("Allin OS v", env!("CARGO_PKG_VERSION"));
