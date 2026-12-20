package main

import (
	"errors"
	"os"
	"syscall"
)

func checkState(path string, create bool) error {
	if create {
		if err := os.MkdirAll(path, 0700); err != nil {
			return err
		}
	}
	stat, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !stat.IsDir() || stat.Mode().Perm() != 0700 || stat.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("registry state directory must have mode 0700 and belong to the operator")
	}
	return nil
}
