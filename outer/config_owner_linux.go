//go:build linux

// SPDX-License-Identifier: MIT
package outer

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

func configOwner(file *os.File) error {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return errors.New("configuration must be owned by the service user")
	}
	return nil
}
