//go:build linux

package outer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLeaseExclusionAndRelease(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "leases")
	a, err := newLeases(dir + "///")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := newLeases(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := a.Replace([]string{"pair-a", "psk-a"}); err != nil {
		t.Fatal(err)
	}
	if err := b.Replace([]string{"pair-b", "psk-a"}); err == nil {
		t.Fatal("reused PSK lease")
	}
	if err := b.Replace([]string{"pair-a", "psk-b"}); err == nil {
		t.Fatal("parallel pair")
	}
	if err := a.Replace([]string{"pair-a", "psk-a"}); err != nil {
		t.Fatal("self replacement", err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Replace([]string{"pair-a", "psk-a"}); err != nil {
		t.Fatal("lease not released", err)
	}
	info, _ := os.Stat(dir)
	if info.Mode().Perm() != 0750 {
		t.Fatal(info.Mode())
	}
	if err := b.Replace([]string{"../escape"}); err == nil {
		t.Fatal("lease escaped directory")
	}
}

func TestLeaseRefusesSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := newLeases(link); err == nil {
		t.Fatal("followed directory symlink")
	}
	l, err := newLeases(target)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := os.Symlink(filepath.Join(dir, "outside"), filepath.Join(target, "pair-a")); err != nil {
		t.Fatal(err)
	}
	if err := l.Replace([]string{"pair-a"}); err == nil {
		t.Fatal("followed lease symlink")
	}
}

func TestPairLeaseIndependentOfRoles(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	psk := [32]byte{3}
	forward := leaseNames(a, []PeerConfig{{Public: b, PSK: psk}}, "client")
	reversed := leaseNames(a, []PeerConfig{{Public: b, PSK: psk}}, "server")
	if forward[0] != reversed[0] {
		t.Fatal("role reversal bypasses system-pair lease")
	}
}
