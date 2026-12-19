#![forbid(unsafe_code)]

//! Platform-independent policy, validation, protocol, state-machine, and
//! configuration rendering logic shared by AdiosPanel's privileged Linux agents.

pub mod account_backup;
pub mod apps;
pub mod backup;
pub mod containers;
pub mod cron;
pub mod dav;
pub mod db;
pub mod dns;
pub mod dnssec;
pub mod dnstransfer;
pub mod export;
pub mod firewall;
pub mod ftp;
pub mod geoip;
pub mod gitdeploy;
pub mod health;
pub mod htaccess;
pub mod inventory;
pub mod mail;
pub mod mailhost;
pub mod mailtrace;
pub mod migrate;
pub mod offsite;
pub mod pg_import;
pub mod policy;
pub mod protocol;
pub mod quota;
pub mod render;
pub mod services;
pub mod sieve;
pub mod snapshot;
pub mod spamfilter;
pub mod ssh;
pub mod state;
pub mod tuning;
pub mod usage;
pub mod validate;
pub mod weblogs;
pub mod webprotect;
pub mod zonetemplate;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
