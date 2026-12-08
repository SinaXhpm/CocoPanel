#[cfg(unix)]
use crate::Result;
#[cfg(unix)]
pub use adios_agent_core::quota::{Desired, Policy, Request};
#[cfg(not(unix))]
#[cfg(test)]
pub use adios_agent_core::quota::{Desired, Request};
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
pub fn load_policy(path: &Path) -> Result<Policy> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > 1 << 20 {
        return Err("invalid policy ownership, mode or size".into());
    }
    let mut data = Vec::new();
    file.take((1 << 20) + 1).read_to_end(&mut data)?;
    if data.len() > 1 << 20 {
        return Err("policy too large".into());
    }
    Policy::from_json_bytes(&data)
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
    fn rejects_unknown_request_fields() {
        let request = r#"{"Account":"alice","Plan":"small","Generation":1,"Project":702}"#;
        assert!(Request::parse(request.as_bytes()).is_err());
    }

    #[test]
    fn preserves_case_in_account_names() {
        let req = Request::parse(br#"{"account":"Alice","PLAN":"small","Generation":2}"#).unwrap();
        assert_eq!(req.account, "Alice");
    }
}
