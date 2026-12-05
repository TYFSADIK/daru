//go:build !windows

package control

import "syscall"

// diskFreeGB is the free space, in GB, on the disk holding dir.
func diskFreeGB(dir string) float64 {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return 0
	}
	return float64(st.Bavail) * float64(st.Bsize) / (1 << 30)
}
