//! Lapisan akses data. Semua query SQL tinggal di submodule ini supaya handler
//! tidak pernah menyentuh string SQL langsung.

pub mod apps;
pub mod attributes;
pub mod audit;
pub mod keys;
pub mod oauth_codes;
pub mod oauth_consents;
pub mod rbac;
pub mod sessions;
pub mod sso;
pub mod users;
