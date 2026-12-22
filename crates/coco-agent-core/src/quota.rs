use crate::validate::{is_valid_name, validate_uuid};
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// File systems whose project quotas can hold the accounts. New home volumes
/// are ext4 (`deploy/home-volume.sh`); XFS is for a server that has it.
pub const FILE_SYSTEMS: [&str; 2] = ["ext4", "xfs"];

/// The home volume's file system, from what `blkid` says of its device.
pub fn file_system(blkid_type: &str) -> Result<&'static str> {
    FILE_SYSTEMS
        .into_iter()
        .find(|fs| *fs == blkid_type)
        .ok_or_else(|| "configured ext4 or XFS block device unavailable".into())
}

/// Whether a mounted volume holds projects to their limits, from its mount
/// options. XFS shows `pqnoenforce` instead while it only counts.
pub fn enforced(mount_options: &str) -> bool {
    mount_options.split(',').any(|opt| opt == "prjquota")
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct Limits {
    #[serde(rename = "DiskMiB")]
    pub disk: u32,
    pub inodes: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct Policy {
    #[serde(rename = "PanelUID")]
    pub panel_uid: u32,
    #[serde(rename = "VolumeUUID")]
    pub volume: String,
    #[serde(default)]
    pub accounts: HashMap<String, u32>,
    #[serde(default)]
    pub owners: HashMap<String, String>,
    #[serde(default)]
    pub plans: HashMap<String, Limits>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct Billing {
    pub owner: String,
    #[serde(rename = "DiskMiB")]
    pub disk: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct Request {
    pub account: String,
    pub plan: String,
    pub generation: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub billing: Option<Billing>,
}

// Keep the flat Go JSON encoding so existing journals and same-generation
// retries survive a binary upgrade.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct Desired {
    #[serde(flatten)]
    pub request: Request,
    pub volume: String,
    pub project: u32,
    #[serde(rename = "DiskMiB")]
    pub disk: u32,
    pub inodes: u32,
}

// Go's JSON decoder accepted case-insensitive struct keys. Normalize only
// schema fields: account names and plan names remain case-sensitive.
pub fn canonical_keys(value: &mut Value, fields: &[&str]) {
    if let Some(obj) = value.as_object_mut() {
        for (key, val) in std::mem::take(obj) {
            let canonical = fields.iter().find(|f| f.eq_ignore_ascii_case(&key));
            obj.insert(canonical.map_or(key, |s| s.to_string()), val);
        }
    }
}

impl Request {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut v: Value = serde_json::from_slice(data)?;
        canonical_keys(&mut v, &["Account", "Plan", "Generation", "Billing"]);
        if let Some(b) = v.get_mut("Billing") {
            canonical_keys(b, &["Owner", "DiskMiB"]);
        }
        Ok(serde_json::from_value(v)?)
    }
}

impl Policy {
    pub fn from_json_bytes(data: &[u8]) -> Result<Self> {
        let mut v: Value = serde_json::from_slice(data)?;
        canonical_keys(
            &mut v,
            &["PanelUID", "VolumeUUID", "Accounts", "Plans", "Owners"],
        );
        for key in ["Accounts", "Owners", "Plans"] {
            if let Some(obj) = v.get_mut(key) {
                if obj.is_null() {
                    *obj = Value::Object(Default::default());
                }
            }
        }
        if let Some(plans) = v.get_mut("Plans").and_then(Value::as_object_mut) {
            for limits in plans.values_mut() {
                canonical_keys(limits, &["DiskMiB", "Inodes"]);
            }
        }
        let p: Self = serde_json::from_value(v)?;
        let mut projects = HashSet::new();
        if p.panel_uid == 0
            || validate_uuid(&p.volume).is_err()
            || !p.accounts.iter().all(|(key, id)| {
                is_valid_name(key) && (1..=i32::MAX as u32).contains(id) && projects.insert(*id)
            })
            || !p.plans.keys().all(|key| is_valid_name(key))
        {
            return Err("invalid quota policy".into());
        }
        Ok(p)
    }

    pub fn bind(&self, req: &Request) -> Result<Desired> {
        let project = *self.accounts.get(&req.account).ok_or("unknown account")?;
        let limits = self.plans.get(&req.plan).ok_or("unknown plan")?;
        if req.generation < 1 {
            return Err("invalid generation".into());
        }
        if let Some(b) = &req.billing {
            if b.owner.is_empty()
                || self.owners.get(&req.account) != Some(&b.owner)
                || b.disk != limits.disk
            {
                return Err("billing binding differs from quota policy".into());
            }
        }
        Ok(Desired {
            request: req.clone(),
            volume: self.volume.clone(),
            project,
            disk: limits.disk,
            inodes: limits.inodes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_existing_go_journal_binding() {
        let binding = r#"{"Account":"alice","Plan":"small","Generation":1,"Billing":{"Owner":"seller","DiskMiB":4},"Volume":"00000000-0000-4000-8000-000000000001","Project":701,"DiskMiB":4,"Inodes":2}"#;
        let desired: Desired = serde_json::from_str(binding).unwrap();
        assert_eq!(serde_json::to_string(&desired).unwrap(), binding);
        assert_eq!(desired.request.billing.unwrap().owner, "seller");
    }

    #[test]
    fn knows_the_volumes_that_can_hold_accounts() {
        assert_eq!(file_system("ext4").unwrap(), "ext4");
        assert_eq!(file_system("xfs").unwrap(), "xfs");
        for other in ["", "btrfs", "ext3", "XFS", "ext4\nxfs"] {
            assert!(file_system(other).is_err(), "{other}");
        }
        assert!(enforced("rw,noatime,nodev,nosuid,prjquota"));
        assert!(enforced("rw,attr2,inode64,logbufs=8,prjquota"));
        for off in [
            "",
            "rw,relatime,attr2,inode64,noquota",
            "rw,usrquota,pqnoenforce",
            "rw,usrquota,grpquota",
        ] {
            assert!(!enforced(off), "{off}");
        }
    }

    #[test]
    fn rejects_unknown_request_fields() {
        let request = r#"{"Account":"alice","Plan":"small","Generation":1,"Project":702}"#;
        assert!(Request::parse(request.as_bytes()).is_err());
    }

    #[test]
    fn preserves_case_in_account_names() {
        let req = Request::parse(br#"{"account":"Alice","PLAN":"small","Generation":2}"#).unwrap();
        assert_eq!(req.account, "Alice");
    }

    #[test]
    fn validates_policy_json_and_billing_binding() {
        let raw = br#"{"paneluid":10003,"volumeuuid":"00000000-0000-4000-8000-000000000001","accounts":{"alice":701},"owners":{"alice":"seller"},"plans":{"small":{"diskmib":4,"inodes":2}}}"#;
        let policy = Policy::from_json_bytes(raw).unwrap();
        let ok_req = Request::parse(br#"{"Account":"alice","Plan":"small","Generation":1,"Billing":{"Owner":"seller","DiskMiB":4}}"#).unwrap();
        let desired = policy.bind(&ok_req).unwrap();
        assert_eq!(desired.project, 701);

        let bad_disk = Request::parse(br#"{"Account":"alice","Plan":"small","Generation":1,"Billing":{"Owner":"seller","DiskMiB":8}}"#).unwrap();
        assert!(policy.bind(&bad_disk).is_err());
    }
}
