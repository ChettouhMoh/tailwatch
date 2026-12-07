//go:build windows

package setup

// checkRoot is a stub for non-Unix dev builds; setup is only supported on Linux.
func checkRoot() bool { return false }
