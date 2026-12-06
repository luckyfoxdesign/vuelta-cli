//go:build windows

package dockerexec

import "os"

func validateOwner(os.FileInfo, string) error { return nil }
