#![forbid(unsafe_code)]

//! Platform-independent policy, validation, protocol, state-machine, and
//! configuration rendering logic shared by CocoPanel's privileged Linux agents.

pub mod account_backup;
pub mod addresses;
pub mod appjobs;
pub mod apps;
pub mod backup;
pub mod containers;
pub mod cron;
pub mod dav;
pub mod db;
pub mod dbus;
pub mod details;
pub mod dns;
pub mod dnssec;
pub mod dnstransfer;
pub mod export;
pub mod filesvc;
pub mod firewall;
pub mod ftp;
pub mod geoip;
pub mod gitdeploy;
pub mod health;
pub mod htaccess;
pub mod inventory;
pub mod mail;
pub mod mailcount;
pub mod mailhost;
pub mod mailimport;
pub mod mailsso;
pub mod mailtrace;
pub mod migrate;
pub mod nullroute;
pub mod octane;
pub mod offsite;
pub mod pg_import;
pub mod policy;
pub mod protocol;
pub mod quota;
pub mod render;
pub mod services;
pub mod sieve;
pub mod sitesettings;
pub mod snapshot;
pub mod spamfilter;
pub mod ssh;
pub mod sshscope;
pub mod state;
pub mod tuning;
pub mod usage;
pub mod userdomains;
pub mod validate;
pub mod weblogs;
pub mod webprotect;
pub mod wordpress;
pub mod zonetemplate;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
