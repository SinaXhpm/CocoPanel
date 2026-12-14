//go:build linux

package remotemig

import "syscall"

// freeMiB0 returns the MiB available to unprivileged users at dir, or -1.
func freeMiB0(dir string) int64 {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize) >> 20
}
