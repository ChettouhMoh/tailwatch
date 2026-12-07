//go:build !windows

package setup

import "os"

func checkRoot() bool { return os.Geteuid() == 0 }
