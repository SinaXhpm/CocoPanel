package acctbackup

import (
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// inNamespace reports whether this process is root of a user namespace that
// is not the server's own: the one of an account's containers.
func inNamespace() bool {
	if os.Geteuid() != 0 {
		return false
	}
	// "0 40000 1" there, and "0 0 4294967295" for the server's own root.
	ids, err := os.ReadFile("/proc/self/uid_map")
	first := strings.Fields(string(ids))
	return err == nil && len(first) > 1 && first[1] != "0"
}

func fileOwner(fi fs.FileInfo) (uid, gid int) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return containerIDs(st.Uid, st.Gid)
	}
	return 0, 0
}
