//go:build !linux

package filemgr

import "io/fs"

// The file manager runs on Linux; these keep the package building and its
// tests running on a developer's machine.

const openNonblock = 0

func (m *Manager) Space() (Space, bool) { return Space{}, false }

func diskBytes(info fs.FileInfo) int64 { return info.Size() }

func fileID(fs.FileInfo) (id [2]uint64, links uint64) { return id, 1 }
