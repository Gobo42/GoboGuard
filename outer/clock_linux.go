//go:build linux

// SPDX-License-Identifier: MIT

package outer

import (
	"golang.org/x/sys/unix"
	"time"
)

func protocolTime() (int64, time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, 0, err
	}
	return time.Now().Unix(), time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec), nil
}
