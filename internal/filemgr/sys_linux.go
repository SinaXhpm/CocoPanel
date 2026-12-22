package filemgr

import (
	"io/fs"
	"syscall"

	"golang.org/x/sys/unix"
)

// openNonblock keeps an open from waiting when a path turned into a named
// pipe after it was looked at. Ordinary files ignore it.
const openNonblock = unix.O_NONBLOCK

// Space reads the account's quota. On ext4 and XFS with project quotas,
// statfs in the home answers with the project's limits, not the disk's.
func (m *Manager) Space() (Space, bool) {
	f, err := m.root.Open(".")
	if err != nil {
		return Space{}, false
	}
	defer f.Close()
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &st); err != nil || st.Bsize <= 0 {
		return Space{}, false
	}
	b := int64(st.Bsize)
	return Space{TotalBytes: int64(st.Blocks) * b, FreeBytes: int64(st.Bavail) * b,
		TotalFiles: int64(st.Files), FreeFiles: int64(st.Ffree)}, true
}

// diskBytes is the space an entry takes, as the quota counts it.
func diskBytes(info fs.FileInfo) int64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Blocks * 512
	}
	return info.Size()
}

// fileID tells hard links of one file apart from separate files.
func fileID(info fs.FileInfo) (id [2]uint64, links uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return [2]uint64{uint64(st.Dev), st.Ino}, uint64(st.Nlink)
	}
	return id, 1
}
