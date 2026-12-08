//go:build linux

// SPDX-License-Identifier: MIT

package outer

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

type leases struct {
	dir, registry int
	files         map[string]int
	closed        bool
}

func newLeases(path string) (*leases, error) {
	path = filepath.Clean(path)
	if err := os.Mkdir(path, 0750); err == nil {
		if err := os.Chmod(path, 0750); err != nil {
			return nil, err
		}
	} else if !os.IsExist(err) {
		return nil, err
	}
	dir, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(dir, &st); err != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0027 != 0 || st.Mode&0700 != 0700 {
		unix.Close(dir)
		return nil, errors.New("unsafe lease directory owner or permissions")
	}
	l := &leases{dir: dir, files: make(map[string]int)}
	l.registry, err = l.open(".registry")
	if err != nil {
		unix.Close(dir)
		return nil, err
	}
	return l, nil
}

func (l *leases) open(name string) (int, error) {
	flags := unix.O_RDWR | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Openat(l.dir, name, flags|unix.O_CREAT|unix.O_EXCL, 0640)
	if err == nil {
		if err := unix.Fchmod(fd, 0640); err != nil {
			unix.Close(fd)
			return -1, err
		}
	} else if err == unix.EEXIST {
		fd, err = unix.Openat(l.dir, name, flags, 0)
	}
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0137 != 0 || st.Mode&0600 != 0600 {
		unix.Close(fd)
		return -1, errors.New("unsafe lease file")
	}
	return fd, nil
}

func (l *leases) Replace(names []string) error {
	if l.closed {
		if len(names) == 0 {
			return nil
		}
		return errors.New("lease registry closed")
	}
	wanted := make(map[string]bool)
	for _, name := range names {
		if len(name) > 69 || (!strings.HasPrefix(name, "pair-") && !strings.HasPrefix(name, "psk-")) || strings.IndexFunc(name, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') }) >= 0 {
			return errors.New("invalid lease name")
		}
		wanted[name] = true
	}
	if err := unix.Flock(l.registry, unix.LOCK_EX); err != nil {
		return err
	}
	defer unix.Flock(l.registry, unix.LOCK_UN)
	sort.Strings(names)
	added := make(map[string]int)
	rollback := func() {
		for name, fd := range added {
			unix.Close(fd)
			unix.Unlinkat(l.dir, name, 0)
		}
	}
	for _, name := range names {
		if _, ok := l.files[name]; ok {
			continue
		}
		if _, ok := added[name]; ok {
			continue
		}
		fd, err := l.open(name)
		if err != nil {
			rollback()
			return err
		}
		if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			unix.Close(fd)
			rollback()
			return errors.New("system pair or PSK already leased by another instance")
		}
		added[name] = fd
	}
	for name, fd := range l.files {
		if !wanted[name] {
			unix.Close(fd)
			unix.Unlinkat(l.dir, name, 0)
			delete(l.files, name)
		}
	}
	for name, fd := range added {
		l.files[name] = fd
	}
	return nil
}

func (l *leases) Close() error {
	if l.closed {
		return nil
	}
	err := l.Replace(nil)
	if err != nil {
		return err
	}
	l.closed = true
	unix.Close(l.registry)
	return unix.Close(l.dir)
}

func leaseNames(local [32]byte, policies []PeerConfig, role string) []string {
	names := make([]string, 0, len(policies)*2)
	for _, p := range policies {
		client, server := local, p.Public
		if role == "server" {
			client, server = p.Public, local
		}
		// Connection ownership is independent of which side initiates.
		if bytes.Compare(client[:], server[:]) > 0 {
			client, server = server, client
		}
		pair := digest(client[:], server[:])
		psk := digest([]byte("goboguard/psk-lease/v1\x00"), p.PSK[:])
		names = append(names, "pair-"+hex.EncodeToString(pair[:]), "psk-"+hex.EncodeToString(psk[:]))
	}
	return names
}

func (b *Bind) EnableLeases(directory string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open || len(b.peers) != 0 || b.leases != nil {
		return errors.New("enable leases before configuring or opening the bind")
	}
	l, err := newLeases(directory)
	if err != nil {
		return err
	}
	b.leases = l
	return nil
}
