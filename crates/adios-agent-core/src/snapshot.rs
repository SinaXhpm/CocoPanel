use crate::validate::{validate_account_name, validate_snapshot_id};
use crate::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotScope {
    SystemAndAllAccounts,
    SingleAccount(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PreMigrationSnapshotManifest {
    pub snapshot_id: String,
    pub scope: SnapshotScope,
    pub reason: String,
    pub created_at_unix: i64,
    pub agent_db_file: String,
    pub billing_db_file: Option<String>,
    pub dns_zones_dir: String,
    pub db_dumps_dir: String,
    pub backed_up_dbs: Vec<String>,
    pub backed_up_zones: Vec<String>,
}

/// Validates and computes relative file paths inside `<state_dir>/snapshots/<snapshot_id>/`
/// for pre-migration backups so rollbacks remain strictly contained under root state.
pub fn plan_snapshot_paths(
    snapshot_id: &str,
    scope: &SnapshotScope,
) -> Result<(String, Vec<String>)> {
    validate_snapshot_id(snapshot_id)?;
    if let SnapshotScope::SingleAccount(ref acct) = scope {
        validate_account_name(acct)?;
    }
    let root_rel = format!("snapshots/{snapshot_id}");
    let required_subdirs = vec![
        root_rel.clone(),
        format!("{root_rel}/dns-zones"),
        format!("{root_rel}/db-dumps"),
        format!("{root_rel}/configs"),
    ];
    Ok((root_rel, required_subdirs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_confined_pre_migration_snapshot_layout() {
        let (root, dirs) = plan_snapshot_paths(
            "mig-20261205-alice",
            &SnapshotScope::SingleAccount("alice".to_string()),
        )
        .unwrap();
        assert_eq!(root, "snapshots/mig-20261205-alice");
        assert_eq!(dirs.len(), 4);
        assert!(plan_snapshot_paths("../escape", &SnapshotScope::SystemAndAllAccounts).is_err());
    }
}
