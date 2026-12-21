use coco_agent_core::Result;
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

struct StagedFile {
    path: PathBuf,
    previous_bytes: Option<Vec<u8>>,
    previous_mode: Option<u32>,
    /// Group of the file; `None` for root's.
    gid: Option<u32>,
}

/// Atomic file configuration transaction with deterministic reverse rollback.
#[derive(Default)]
pub struct ConfigTransaction {
    staged: Vec<StagedFile>,
    seq: u64,
}

impl ConfigTransaction {
    fn sync_parent(path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
                .open(parent)?;
            dir.sync_all()?;
        }
        Ok(())
    }

    fn read_existing(path: &Path) -> Result<(Option<Vec<u8>>, Option<u32>)> {
        match OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => {
                let meta = file.metadata()?;
                if !meta.is_file() || meta.uid() != 0 {
                    return Err("existing config path is not a root-owned regular file".into());
                }
                let mode = meta.mode() & 0o777;
                let mut data = Vec::new();
                file.take((1 << 20) + 1).read_to_end(&mut data)?;
                Ok((Some(data), Some(mode)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((None, None)),
            Err(e) => Err(e.into()),
        }
    }

    fn write_file_atomic(
        path: &Path,
        bytes: &[u8],
        mode: u32,
        gid: Option<u32>,
        seq: u64,
    ) -> Result<()> {
        let parent = path.parent().ok_or("config path missing parent")?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent)?;
        let parent_fd = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
            .open(parent)?;
        let parent_meta = parent_fd.metadata()?;
        if parent_meta.uid() != 0 || parent_meta.mode() & 0o022 != 0 {
            return Err("config parent directory is not safely root-owned".into());
        }

        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid config filename")?;
        let tmp = parent.join(format!(".{name}.coco-tmp.{}.{}", std::process::id(), seq));
        let _ = fs::remove_file(&tmp);

        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(bytes)?;
        if gid.is_some() {
            std::os::unix::fs::fchown(&f, None, gid)?;
        }
        f.set_permissions(Permissions::from_mode(mode))?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        parent_fd.sync_all()?;
        Ok(())
    }

    pub fn write_atomic(&mut self, path: impl AsRef<Path>, bytes: &[u8], mode: u32) -> Result<()> {
        self.write(path.as_ref(), bytes, mode, None)
    }

    /// As [`Self::write_atomic`], for a file that group `gid` may read too.
    pub fn write_for_group(
        &mut self,
        path: impl AsRef<Path>,
        bytes: &[u8],
        mode: u32,
        gid: u32,
    ) -> Result<()> {
        self.write(path.as_ref(), bytes, mode, Some(gid))
    }

    fn write(&mut self, path: &Path, bytes: &[u8], mode: u32, gid: Option<u32>) -> Result<()> {
        let (previous_bytes, previous_mode) = Self::read_existing(path)?;
        self.seq += 1;
        Self::write_file_atomic(path, bytes, mode, gid, self.seq)?;
        self.staged.push(StagedFile {
            path: path.to_path_buf(),
            previous_bytes,
            previous_mode,
            gid,
        });
        Ok(())
    }

    pub fn remove_if_exists(&mut self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let (previous_bytes, previous_mode) = Self::read_existing(path)?;
        if previous_bytes.is_none() {
            return Ok(());
        }
        fs::remove_file(path)?;
        Self::sync_parent(path)?;
        self.staged.push(StagedFile {
            path: path.to_path_buf(),
            previous_bytes,
            previous_mode,
            gid: None,
        });
        Ok(())
    }

    pub fn rollback(self) -> Result<()> {
        let mut first_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;
        for (idx, item) in self.staged.into_iter().rev().enumerate() {
            let res = match item.previous_bytes {
                Some(bytes) => Self::write_file_atomic(
                    &item.path,
                    &bytes,
                    item.previous_mode.unwrap_or(0o644),
                    item.gid,
                    10_000 + idx as u64,
                ),
                None => match fs::remove_file(&item.path) {
                    Ok(()) => Self::sync_parent(&item.path),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e.into()),
                },
            };
            if let Err(e) = res {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}
