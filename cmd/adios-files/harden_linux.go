package main

import "golang.org/x/sys/unix"

// harden keeps other programs of the same account from attaching to this
// process or taking its socket, through which the panel talks to it.
func harden() error { return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }
