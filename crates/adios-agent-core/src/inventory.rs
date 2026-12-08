use crate::htaccess::plan_htaccess;
use crate::validate::validate_abs_clean_path;
use crate::Result;
use serde::{Deserialize, Serialize};

pub const INVENTORY_MAX_ENTRIES: usize = 20_000;
pub const INVENTORY_MAX_RECORDS: usize = 1_000;
pub const INVENTORY_MAX_DEPTH: usize = 32;
pub const INVENTORY_MAX_PATH_BYTES: usize = 4_096;
pub const INVENTORY_MAX_HTACCESS_BYTES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryFinding {
    pub path: String,
    pub reason: String,
}

/// JSON report matching `lab/web_plan.py`'s document-root inventory contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryReport {
    pub scan_complete: bool,
    pub requires_review: bool,
    pub entries_scanned: usize,
    pub files: Vec<String>,
    pub findings: Vec<InventoryFinding>,
}

impl Default for InventoryReport {
    fn default() -> Self {
        Self {
            scan_complete: true,
            requires_review: false,
            entries_scanned: 0,
            files: Vec::new(),
            findings: Vec::new(),
        }
    }
}

impl InventoryReport {
    pub fn add_finding(
        &mut self,
        path: impl Into<String>,
        reason: impl Into<String>,
        incomplete: bool,
    ) {
        self.requires_review = true;
        if incomplete {
            self.scan_complete = false;
        }
        self.findings.push(InventoryFinding {
            path: path.into(),
            reason: reason.into(),
        });
    }

    pub fn record_control_file(&mut self, rel_path: String) {
        self.files.push(rel_path);
    }

    pub fn can_continue(&self) -> Option<&'static str> {
        if self.entries_scanned >= INVENTORY_MAX_ENTRIES {
            return Some("entry limit reached");
        }
        if self.files.len() + self.findings.len() >= INVENTORY_MAX_RECORDS {
            return Some("report limit reached");
        }
        None
    }

    /// Evaluates a root or nested `.htaccess` control file discovered during scanning.
    pub fn evaluate_htaccess(&mut self, rel_path: &str, is_nested: bool, bytes: &[u8]) {
        if is_nested {
            self.add_finding(rel_path, "nested .htaccess requires review", false);
            return;
        }
        if bytes.len() > INVENTORY_MAX_HTACCESS_BYTES {
            self.add_finding(
                rel_path,
                ".htaccess exceeds the 64 KiB preview limit",
                false,
            );
            return;
        }
        if let Err(e) = plan_htaccess(bytes) {
            self.add_finding(rel_path, e.to_string(), false);
        }
    }

    pub fn finalize(&mut self) {
        self.files.sort();
        self.findings
            .sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.reason.cmp(&b.reason)));
    }
}

/// Validates that the requested scan root is a clean absolute Linux path without traversal.
pub fn validate_scan_root(root: &str) -> Result<()> {
    validate_abs_clean_path(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_supported_nested_and_unsupported_htaccess() {
        let mut rep = InventoryReport::default();
        rep.record_control_file(".htaccess".to_string());
        rep.evaluate_htaccess(
            ".htaccess",
            false,
            b"Options -Indexes\nDirectoryIndex index.php\n",
        );
        assert!(!rep.requires_review);
        assert!(rep.scan_complete);

        rep.record_control_file("blog/.htaccess".to_string());
        rep.evaluate_htaccess("blog/.htaccess", true, b"Options -Indexes\n");
        assert!(rep.requires_review);
        assert!(rep.scan_complete);

        rep.evaluate_htaccess(".htaccess", false, b"Require valid-user\n");
        rep.finalize();
        assert_eq!(rep.findings.len(), 2);
        assert!(rep.findings[0].reason.contains("line 1"));
    }

    #[test]
    fn stops_at_entry_and_record_bounds() {
        let rep = InventoryReport {
            entries_scanned: INVENTORY_MAX_ENTRIES,
            ..Default::default()
        };
        assert_eq!(rep.can_continue(), Some("entry limit reached"));

        let mut rep2 = InventoryReport::default();
        for i in 0..INVENTORY_MAX_RECORDS {
            rep2.record_control_file(format!("d{i}/.htaccess"));
        }
        assert_eq!(rep2.can_continue(), Some("report limit reached"));
    }
}
