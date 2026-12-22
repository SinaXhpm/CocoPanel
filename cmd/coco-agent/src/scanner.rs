use coco_agent_core::inventory::{
    validate_scan_root, InventoryReport, INVENTORY_MAX_DEPTH, INVENTORY_MAX_HTACCESS_BYTES,
    INVENTORY_MAX_PATH_BYTES,
};
use coco_agent_core::Result;
use std::collections::HashSet;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

fn open_pinned_root(root: &str) -> Result<File> {
    validate_scan_root(root)?;
    let flags = nix::libc::O_PATH | nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW;
    let mut fd = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open("/")?;
    for component in root.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        let step_path = format!("/proc/self/fd/{}/{component}", fd.as_raw_fd());
        fd = OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(&step_path)?;
    }
    let ro = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY)
        .open(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
    Ok(ro)
}

fn mount_id(file: &File) -> Result<u64> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    for line in info.lines() {
        if let Some(rest) = line.strip_prefix("mnt_id:") {
            return Ok(rest.trim().parse()?);
        }
    }
    Err("cannot inspect mount identity".into())
}

fn stamp(meta: &Metadata) -> (u64, u64, i64, i64, i64, i64) {
    (
        meta.dev(),
        meta.ino(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

/// Whether the name still leads to the file that was opened and is held. One
/// swapped in has another number; file times alone move in steps of some
/// milliseconds, and a quick swap can leave them equal.
fn unchanged(path: &str, opened: &Metadata) -> bool {
    fs::symlink_metadata(path).is_ok_and(|now| stamp(&now) == stamp(opened))
}

struct ScanState {
    report: InventoryReport,
    visited: HashSet<(u64, u64)>,
    root_mount: u64,
}

fn scan_dir(dir: &File, parent: &str, depth: usize, state: &mut ScanState) {
    let Ok(before) = dir.metadata() else {
        state.report.add_finding(
            if parent.is_empty() { "." } else { parent },
            "cannot stat directory",
            true,
        );
        return;
    };
    state.visited.insert((before.dev(), before.ino()));

    let dir_proc = format!("/proc/self/fd/{}", dir.as_raw_fd());
    let Ok(entries) = fs::read_dir(&dir_proc) else {
        state.report.add_finding(
            if parent.is_empty() { "." } else { parent },
            "cannot read directory",
            true,
        );
        return;
    };

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            state.report.add_finding(
                if parent.is_empty() { "." } else { parent },
                "cannot inspect directory entry",
                true,
            );
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            state.report.add_finding(
                if parent.is_empty() { "." } else { parent },
                "non-UTF-8 entry name requires review",
                true,
            );
            continue;
        };
        let rel_path = if parent.is_empty() {
            name.clone()
        } else {
            format!("{parent}/{name}")
        };
        if let Some(limit_reason) = state.report.can_continue() {
            state.report.add_finding(rel_path, limit_reason, true);
            return;
        }
        state.report.entries_scanned += 1;
        if rel_path.len() > INVENTORY_MAX_PATH_BYTES {
            state.report.add_finding(
                if parent.is_empty() { "." } else { parent },
                "relative path limit reached",
                true,
            );
            continue;
        }

        let is_control = name == ".htaccess";
        if is_control {
            state.report.record_control_file(rel_path.clone());
        }

        let pinned_path = format!("{dir_proc}/{name}");
        let Ok(entry_fd) = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_PATH | nix::libc::O_NOFOLLOW)
            .open(&pinned_path)
        else {
            state
                .report
                .add_finding(rel_path, "cannot open entry safely", true);
            continue;
        };

        let Ok(info) = entry_fd.metadata() else {
            state
                .report
                .add_finding(rel_path, "cannot stat pinned entry", true);
            continue;
        };

        let ft = info.file_type();
        if ft.is_symlink() {
            state
                .report
                .add_finding(rel_path, "symlink requires review", true);
            continue;
        }
        if mount_id(&entry_fd).ok() != Some(state.root_mount) {
            state
                .report
                .add_finding(rel_path, "filesystem boundary requires review", true);
            continue;
        }
        if is_control && !ft.is_file() {
            state
                .report
                .add_finding(rel_path, ".htaccess is not a regular file", true);
            continue;
        }
        if ft.is_dir() {
            if depth >= INVENTORY_MAX_DEPTH {
                state
                    .report
                    .add_finding(rel_path, "directory depth limit reached", true);
            } else if state.visited.contains(&(info.dev(), info.ino())) {
                state
                    .report
                    .add_finding(rel_path, "repeated directory requires review", true);
            } else {
                match OpenOptions::new()
                    .read(true)
                    .custom_flags(nix::libc::O_DIRECTORY)
                    .open(format!("/proc/self/fd/{}", entry_fd.as_raw_fd()))
                {
                    Ok(child_dir) => scan_dir(&child_dir, &rel_path, depth + 1, state),
                    Err(_) => state
                        .report
                        .add_finding(rel_path, "directory is unreadable", true),
                }
            }
        } else if ft.is_file() {
            let proc_file = format!("/proc/self/fd/{}", entry_fd.as_raw_fd());
            let Ok(mut ro_file) = OpenOptions::new().read(true).open(&proc_file) else {
                state
                    .report
                    .add_finding(rel_path, "entry is unreadable", true);
                continue;
            };
            if is_control {
                if !parent.is_empty() {
                    state.report.evaluate_htaccess(&rel_path, true, &[]);
                } else {
                    let mut buf = Vec::new();
                    if ro_file
                        .by_ref()
                        .take((INVENTORY_MAX_HTACCESS_BYTES + 1) as u64)
                        .read_to_end(&mut buf)
                        .is_err()
                    {
                        state
                            .report
                            .add_finding(rel_path, "cannot read .htaccess", true);
                        continue;
                    }
                    if unchanged(&pinned_path, &info) {
                        state.report.evaluate_htaccess(&rel_path, false, &buf);
                    } else {
                        state
                            .report
                            .add_finding(rel_path, "file changed during inventory", true);
                    }
                }
            }
        } else {
            state
                .report
                .add_finding(rel_path, "special entry requires review", true);
        }
    }

    let dir_changed = dir
        .metadata()
        .map(|now| stamp(&now) != stamp(&before))
        .unwrap_or(true);
    if dir_changed {
        state.report.add_finding(
            if parent.is_empty() { "." } else { parent },
            "directory changed during inventory",
            true,
        );
    }
}

pub fn scan_document_root(root: &str) -> InventoryReport {
    let mut state = ScanState {
        report: InventoryReport::default(),
        visited: HashSet::new(),
        root_mount: 0,
    };
    let root_fd = match open_pinned_root(root) {
        Ok(fd) => fd,
        Err(e) => {
            state.report.add_finding(".", e.to_string(), true);
            state.report.finalize();
            return state.report;
        }
    };
    let Ok(initial) = root_fd.metadata() else {
        state
            .report
            .add_finding(".", "cannot stat document root", true);
        state.report.finalize();
        return state.report;
    };
    let Ok(mnt) = mount_id(&root_fd) else {
        state
            .report
            .add_finding(".", "cannot inspect mount identity", true);
        state.report.finalize();
        return state.report;
    };
    state.root_mount = mnt;
    scan_dir(&root_fd, "", 0, &mut state);

    let unchanged = open_pinned_root(root)
        .and_then(|check_fd| Ok(check_fd.metadata()?))
        .map(|m| m.dev() == initial.dev() && m.ino() == initial.ino())
        .unwrap_or(false);
    if !unchanged {
        state
            .report
            .add_finding(".", "document root changed during inventory", true);
    }
    state.report.finalize();
    state.report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_swapped_file_shows_however_quick_the_swap_was() {
        let dir = std::env::temp_dir().join(format!("coco-scan-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".htaccess").to_str().unwrap().to_owned();
        for round in 0..50 {
            fs::write(&path, "").unwrap();
            let held = OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_PATH | nix::libc::O_NOFOLLOW)
                .open(&path)
                .unwrap();
            let opened = held.metadata().unwrap();
            assert!(unchanged(&path, &opened));
            fs::remove_file(&path).unwrap();
            assert!(!unchanged(&path, &opened));
            if round % 2 == 0 {
                fs::write(&path, "").unwrap();
            } else {
                std::os::unix::fs::symlink("/etc/passwd", &path).unwrap();
            }
            assert!(!unchanged(&path, &opened), "round {round}");
            fs::remove_file(&path).unwrap();
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
