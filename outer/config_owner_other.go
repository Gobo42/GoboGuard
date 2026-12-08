//go:build !linux

package outer

import (
	"errors"
	"os"
)

func configOwner(*os.File) error {
	return errors.New("Goboguard configuration requires Linux or Android")
}
