//go:build !linux

package main

import "errors"

func checkState(string, bool) error {
	return errors.New("tenant identity reservations require a Linux host")
}
