//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMarkerOwnershipAndCleanup(t *testing.T) {
	dir := t.TempDir()
	release, err := createMarkerAt(dir, "wg0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := createMarkerAt(dir, "wg0"); err == nil {
		t.Fatal("took over active marker")
	}
	release()
	if _, err := os.Stat(filepath.Join(dir, "wg0.pid")); !os.IsNotExist(err) {
		t.Fatal("marker left behind", err)
	}
	if err := os.Symlink("outside", filepath.Join(dir, "wg0.pid")); err != nil {
		t.Fatal(err)
	}
	if _, err := createMarkerAt(dir, "wg0"); err == nil {
		t.Fatal("followed marker symlink")
	}
}
