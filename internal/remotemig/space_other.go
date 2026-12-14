//go:build !linux

package remotemig

// freeMiB0 is unknown off Linux.
func freeMiB0(string) int64 { return -1 }
