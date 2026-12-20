//go:build !linux

package main

import "net"

// peerUID works only on Linux, which the panel runs on.
func peerUID(net.Conn) (uint32, bool) { return 0, false }
