//go:build goboguard_diagnostics

package diagnostics

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const Enabled = true
const VersionSuffix = " runtime-diagnostics"
const MaxBytes = 16 << 20
const snapshotBytes = 4096

type Recorder struct {
	mu       sync.Mutex
	file     *os.File
	queue    chan []byte
	done     chan struct{}
	started  time.Time
	closed   bool
	reserved int64
	sequence uint64
	stats    Stats
}

func Open(directory string, limit int64) (*Recorder, error) {
	if !filepath.IsAbs(directory) || limit < 1 || limit > MaxBytes {
		return nil, errors.New("invalid diagnostic directory or byte limit")
	}
	directory = filepath.Clean(directory)
	if err := os.Mkdir(directory, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	st, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode().Perm() != 0700 {
		return nil, errors.New("diagnostics require a private real directory (0700)")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	// Each run is bounded to 16 MiB; retain at most four, without deleting evidence.
	if len(entries) >= 4 {
		return nil, errors.New("diagnostic retention full; extract and remove old runs first")
	}
	run, err := os.MkdirTemp(directory, "run-")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(run, "events.jsonl")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		os.Remove(run)
		return nil, err
	}
	r := &Recorder{file: file, queue: make(chan []byte, 128), done: make(chan struct{}), started: time.Now(), stats: Stats{Path: path, Counts: make(map[string]uint64)}, reserved: limit}
	go r.write()
	return r, nil
}

func (r *Recorder) Record(stage string, fields map[string]any, packet []byte) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stats.Counts[stage]++
	if r.closed {
		r.stats.Dropped++
		return
	}
	r.sequence++
	now := time.Now()
	event := map[string]any{"seq": r.sequence, "unix_ns": now.UnixNano(), "elapsed_ns": now.Sub(r.started).Nanoseconds(), "event": stage}
	if fields != nil {
		event["fields"] = fields
	}
	if packet != nil {
		n := min(len(packet), snapshotBytes)
		hash := sha256.Sum256(packet)
		event["packet_hex"] = hex.EncodeToString(packet[:n])
		event["packet_sha256"] = hex.EncodeToString(hash[:])
		event["packet_len"] = len(packet)
		event["captured_len"] = n
		event["truncated"] = n < len(packet)
	}
	data, err := json.Marshal(event)
	if err != nil || len(data) > 16383 {
		r.stats.Dropped++
		return
	}
	data = append(data, '\n')
	if int64(len(data)) > r.reserved {
		r.stats.Dropped++
		return
	}
	select {
	case r.queue <- data:
		r.reserved -= int64(len(data))
	default:
		r.stats.Dropped++
	}
}

func (r *Recorder) write() {
	defer close(r.done)
	failed := false
	for data := range r.queue {
		if !failed {
			n, err := r.file.Write(data)
			r.mu.Lock()
			r.stats.Bytes += int64(n)
			if err != nil || n != len(data) {
				failed = true
				r.stats.Dropped++
				r.stats.Error = "diagnostic write failed"
			} else {
				r.stats.Written++
			}
			r.mu.Unlock()
		} else {
			r.mu.Lock()
			r.stats.Dropped++
			r.mu.Unlock()
		}
		clear(data)
	}
	err := r.file.Close()
	if err != nil {
		r.mu.Lock()
		r.stats.Error = fmt.Sprintf("diagnostic close failed: %v", err)
		r.mu.Unlock()
	}
}

func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.queue)
	}
	r.mu.Unlock()
	<-r.done
}
func (r *Recorder) Stats() Stats {
	if r == nil {
		return Stats{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stats
	s.Counts = make(map[string]uint64, len(r.stats.Counts))
	for k, v := range r.stats.Counts {
		s.Counts[k] = v
	}
	return s
}
