//go:build linux

package panelapi

import "syscall"

// diskFree is the space still free for unprivileged users on dir's
// filesystem, or -1 when it cannot be read.
func diskFree(dir string) int64 {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize)
}
