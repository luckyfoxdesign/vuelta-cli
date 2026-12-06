//go:build !windows

package dockerexec

import (
	"errors"
	"os"
	"syscall"
)

func validateOwner(info os.FileInfo, label string) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot verify " + label + " owner")
	}
	uid := uint32(os.Geteuid())
	if stat.Uid != 0 && stat.Uid != uid {
		return errors.New(label + " is not owned by root or the current user")
	}
	return nil
}
