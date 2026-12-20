//! Writes `/etc/userdomains` and its relatives when an account changed.

use crate::fs_ops::read_optional_regular_bounded;
use crate::tx::ConfigTransaction;
use adios_agent_core::state::{AccountRecord, StoreSnapshot};
use adios_agent_core::userdomains::render;
use adios_agent_core::Result;
use std::collections::BTreeMap;
use std::path::Path;

pub fn refresh(snapshot: &StoreSnapshot, changed: Option<&AccountRecord>) -> Result<()> {
    let mut recs: BTreeMap<&str, &AccountRecord> = snapshot
        .accounts
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    if let Some(r) = changed {
        recs.insert(r.account.as_str(), r);
    }
    for (path, text) in render(recs.into_values()) {
        let path = Path::new(path);
        let old = read_optional_regular_bounded(path, 16 << 20)?;
        if old != text.as_bytes() {
            // Customers have no business knowing their neighbours.
            ConfigTransaction::default().write_atomic(path, text.as_bytes(), 0o640)?;
        }
    }
    Ok(())
}
