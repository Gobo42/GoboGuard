//go:build goboguard_diagnostics

package diagnostics

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func privateDirectory(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "credentials")
	if err := os.Mkdir(d, 0700); err != nil {
		t.Fatal(err)
	}
	return d
}
func TestRecorderCopiesPacketAndKeyAndUsesPrivateFiles(t *testing.T) {
	d := privateDirectory(t)
	r, err := Open(d, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	packet := []byte("original plaintext")
	r.Record("test.packet", map[string]any{"tx_key_hex": hex.EncodeToString(bytes.Repeat([]byte{42}, 32))}, packet)
	clear(packet)
	r.Close()
	r.Close()
	data, err := os.ReadFile(r.Stats().Path)
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]any
	if err = json.Unmarshal(bytes.TrimSpace(data), &event); err != nil {
		t.Fatal(err)
	}
	if event["packet_hex"] != hex.EncodeToString([]byte("original plaintext")) {
		t.Fatal("packet changed", event)
	}
	if event["seq"] != float64(1) || event["unix_ns"].(float64) <= 0 || event["elapsed_ns"].(float64) < 0 {
		t.Fatal(event)
	}
	if event["fields"].(map[string]any)["tx_key_hex"] != hex.EncodeToString(bytes.Repeat([]byte{42}, 32)) {
		t.Fatal("missing key")
	}
	if mode, _ := os.Stat(r.Stats().Path); mode.Mode().Perm() != 0600 {
		t.Fatal(mode.Mode())
	}
	if mode, _ := os.Stat(filepath.Dir(r.Stats().Path)); mode.Mode().Perm() != 0700 {
		t.Fatal(mode.Mode())
	}
	r.Record("after-close", nil, nil)
	if r.Stats().Written != 1 || r.Stats().Dropped != 1 {
		t.Fatal(r.Stats())
	}
}
func TestRecorderBoundsTruncationAndConcurrentClose(t *testing.T) {
	r, err := Open(privateDirectory(t), 8192)
	if err != nil {
		t.Fatal(err)
	}
	r.Record("truncated", nil, bytes.Repeat([]byte{9}, 10000))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 300; j++ {
				r.Record("load", nil, []byte{1})
			}
		}()
	}
	wg.Add(1)
	go func() { defer wg.Done(); r.Close() }()
	wg.Wait()
	r.Close()
	s := r.Stats()
	if s.Bytes > 8192 || s.Dropped == 0 {
		t.Fatal(s)
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	// The 4 KiB snapshot fits a 16 KiB record but not this smaller file budget.
	if len(data) != int(s.Bytes) {
		t.Fatal("incorrect byte count")
	}
	r, err = Open(privateDirectory(t), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	r.Record("truncated", nil, bytes.Repeat([]byte{9}, 10000))
	r.Close()
	data, _ = os.ReadFile(r.Stats().Path)
	var e map[string]any
	if err = json.Unmarshal(bytes.TrimSpace(data), &e); err != nil {
		t.Fatal(err)
	}
	if e["packet_len"] != float64(10000) || e["captured_len"] != float64(4096) || e["truncated"] != true {
		t.Fatal(e)
	}
}
func TestRecorderRefusesUnsafePathsAndRetentionOverflow(t *testing.T) {
	parent := t.TempDir()
	target := privateDirectory(t)
	link := filepath.Join(parent, "symlink")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link, 1024); err == nil {
		t.Fatal("followed symlink")
	}
	if err := os.Chmod(target, 0750); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(target, 1024); err == nil {
		t.Fatal("accepted readable credential directory")
	}
	if err := os.Chmod(target, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		r, err := Open(target, 1024)
		if err != nil {
			t.Fatal(err)
		}
		r.Close()
	}
	if _, err := Open(target, 1024); err == nil {
		t.Fatal("unbounded retained runs")
	}
	if _, err := Open("relative", 1024); err == nil {
		t.Fatal("accepted relative credentials path")
	}
}

func TestRecorderReportsWriteFailure(t *testing.T) {
	r, err := Open(privateDirectory(t), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.file.Close(); err != nil {
		t.Fatal(err)
	}
	r.Record("write-failure", nil, []byte{1})
	r.Close()
	if s := r.Stats(); s.Error == "" || s.Written != 0 || s.Dropped != 1 {
		t.Fatal(s)
	}
}
