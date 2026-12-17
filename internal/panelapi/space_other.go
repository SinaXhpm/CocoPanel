//go:build !linux

package panelapi

// diskFree is unknown outside Linux; uploads then skip the space check.
func diskFree(string) int64 { return -1 }
