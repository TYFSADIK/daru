//go:build windows

package control

// diskFreeGB is not measured on Windows.
func diskFreeGB(string) float64 { return 0 }
