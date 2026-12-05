//go:build !windows

package ids

import (
	"os"
	"syscall"
)

// inode tells files apart, so a rotated log is noticed.
func inode(fi os.FileInfo) uint64 {
	if fi == nil {
		return 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}
