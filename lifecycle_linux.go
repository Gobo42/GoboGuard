//go:build linux

// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/outer"
)

func createMarker(iface string) (func(), error) { return createMarkerAt("/run/goboguard", iface) }

func createMarkerAt(directory, iface string) (func(), error) {
	if !interfacePattern.MatchString(iface) {
		return nil, errors.New("invalid interface")
	}
	name := filepath.Join(directory, iface+".pid")
	if info, err := os.Lstat(name); err == nil {
		if err := outer.ValidateConfigMode(info.Mode(), false); err != nil {
			return nil, err
		}
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		p, err := io.ReadAll(io.LimitReader(f, 65))
		f.Close()
		if err != nil || len(p) > 64 {
			return nil, errors.New("invalid ownership marker")
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(p)))
		if err != nil || pid <= 0 {
			return nil, errors.New("invalid ownership marker")
		}
		if err := unix.Kill(pid, 0); err != unix.ESRCH {
			return nil, errors.New("interface ownership is already claimed")
		}
		if err := os.Remove(name); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	fd, err := unix.Open(name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0640)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	if err := f.Chmod(0640); err != nil {
		f.Close()
		os.Remove(name)
		return nil, err
	}
	if _, err := fmt.Fprintf(f, "%d\n", os.Getpid()); err != nil {
		f.Close()
		os.Remove(name)
		return nil, err
	}
	info, err := f.Stat()
	f.Close()
	if err != nil {
		os.Remove(name)
		return nil, err
	}
	return func() {
		if current, err := os.Lstat(name); err == nil && os.SameFile(info, current) {
			os.Remove(name)
		}
	}, nil
}
