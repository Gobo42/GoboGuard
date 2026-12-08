//go:build !linux && !windows

package main

import "errors"

func createMarker(string) (func(), error) {
	return nil, errors.New("Goboguard lifecycle requires Linux")
}
