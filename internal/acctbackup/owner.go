package acctbackup

import (
	"archive/tar"
	"os"
)

// Programs in an account's containers may run as users of their own, such as
// www-data, and write files as them. The agent packs and unpacks such an
// account's home inside the containers' user namespace, where those users
// show. CocoPanel's format names them in the archive, for each file that is
// not the account's own (which is user 0, as root is in a container).
// Without the namespace every file becomes the account's.

const (
	maxContainerID = 65535
	// nobodyID stands for whoever does not exist in a namespace, such as the
	// server's own web server.
	nobodyID = 65534
)

// containerIDs are the user and group that a backup names for a file: 0 for
// the account and for everybody who is not from its containers.
func containerIDs(uid, gid uint32) (int, int) {
	known := func(id uint32) int {
		if id >= nobodyID {
			return 0
		}
		return int(id)
	}
	return known(uid), known(gid)
}

// giveBack makes a restored file its container user's again.
func (s *Sink) giveBack(root *os.Root, rel string, hdr *tar.Header) {
	if s.chown == nil || hdr.Uid == 0 && hdr.Gid == 0 ||
		hdr.Uid < 0 || hdr.Uid > maxContainerID || hdr.Gid < 0 || hdr.Gid > maxContainerID {
		return
	}
	_ = s.chown(root, rel, hdr.Uid, hdr.Gid)
}
