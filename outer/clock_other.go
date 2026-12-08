//go:build !linux

// SPDX-License-Identifier: MIT

package outer

import (
	"errors"
	"time"
)

func protocolTime() (int64, time.Duration, error) {
	return 0, 0, errors.New("Goboguard requires CLOCK_BOOTTIME on Linux or Android")
}
