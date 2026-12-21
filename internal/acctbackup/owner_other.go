//go:build !linux

package acctbackup

import "io/fs"

func inNamespace() bool { return false }

func fileOwner(fs.FileInfo) (uid, gid int) { return 0, 0 }
