// SPDX-License-Identifier: MIT

package outer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"time"
)

var ErrBudget = errors.New("outer state budget exhausted")

func (s *Session) Packets(inner []byte, now time.Duration, rng io.Reader) ([][]byte, error) {
	if len(inner) == 0 || len(inner) > s.limits.Reassembled {
		return nil, ErrPacket
	}
	if len(inner)+Overhead <= s.limits.Datagram {
		w, err := s.seal(Data, inner, 0, now, rng)
		if err != nil {
			return nil, err
		}
		return [][]byte{w}, nil
	}
	chunk := s.limits.Datagram - 76
	count := (len(inner) + chunk - 1) / chunk
	if chunk <= 0 || count > s.limits.Fragments || s.messageID == math.MaxUint64 {
		return nil, ErrPacket
	}
	s.messageID++
	wires := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		offset := i * chunk
		p := make([]byte, 20+min(chunk, len(inner)-offset))
		binary.BigEndian.PutUint64(p, s.messageID)
		binary.BigEndian.PutUint32(p[8:], uint32(len(inner)))
		binary.BigEndian.PutUint32(p[12:], uint32(offset))
		binary.BigEndian.PutUint16(p[16:], uint16(i))
		binary.BigEndian.PutUint16(p[18:], uint16(count))
		copy(p[20:], inner[offset:])
		w, err := s.seal(Fragment, p, 0, now, rng)
		if err != nil {
			return nil, err
		}
		wires = append(wires, w)
	}
	return wires, nil
}

type fragmentSet struct {
	data    []byte
	present []bool
	count   int
	started time.Duration
	charge  int64
}

type reassembler struct {
	config Config
	limits Limits
	budget *Budget
	sets   map[uint64]*fragmentSet
	spent  *Replay
	bytes  int64
}

func newReassembler(c Config, l Limits, b *Budget) *reassembler {
	r, _ := NewReplay(uint32(c.Replay.WindowPackets))
	return &reassembler{config: c, limits: l, budget: b, sets: make(map[uint64]*fragmentSet), spent: r}
}

func (r *Replay) seen(n uint64) bool {
	if n == 0 || (n <= r.high && r.high-n >= r.size) {
		return true
	}
	if n > r.high {
		return false
	}
	i := n & (r.size - 1)
	return r.bits[i/64]&(uint64(1)<<(i%64)) != 0
}

func (r *reassembler) discard(id uint64) {
	if set := r.sets[id]; set != nil {
		r.bytes -= set.charge
		r.budget.fragmentBytes -= set.charge
		r.budget.fragmentSets--
		r.budget.release(set.charge)
		delete(r.sets, id)
	}
	r.spent.Accept(id)
}

func (r *reassembler) Expire(now time.Duration) {
	for id, set := range r.sets {
		if now < set.started || now-set.started >= seconds(r.config.Fragmentation.TimeoutSeconds) || r.spent.seen(id) {
			r.discard(id)
		}
	}
}

func (r *reassembler) Clear() {
	for id := range r.sets {
		r.discard(id)
	}
}

func (r *reassembler) Add(p []byte, now time.Duration) ([]byte, error) {
	r.Expire(now)
	if len(p) < 21 {
		return nil, ErrPacket
	}
	id := binary.BigEndian.Uint64(p)
	length := int(binary.BigEndian.Uint32(p[8:]))
	offset := int(binary.BigEndian.Uint32(p[12:]))
	index := int(binary.BigEndian.Uint16(p[16:]))
	count := int(binary.BigEndian.Uint16(p[18:]))
	chunk := r.limits.Datagram - 76
	if r.spent.seen(id) {
		return nil, ErrPacket
	}
	if length <= r.limits.Datagram-Overhead || length > r.limits.Reassembled || count < 1 || count > r.limits.Fragments || count != (length+chunk-1)/chunk || index >= count || offset != index*chunk || offset >= length || len(p)-20 != min(chunk, length-offset) {
		r.discard(id)
		return nil, ErrPacket
	}
	set := r.sets[id]
	if set != nil && (len(set.data) != length || len(set.present) != count) {
		r.discard(id)
		return nil, ErrPacket
	}
	if set == nil {
		// The 256-byte allowance covers the set, slice headers and amortized map
		// storage; 64 bytes per fragment exceeds its one-byte presence marker.
		charge := int64(length + 64*count + 256)
		c := r.config.Fragmentation
		if int64(len(r.sets)) >= c.MaxPendingPerPeer || r.budget.fragmentSets >= c.MaxPendingGlobal || charge > c.MaxBytesPerPeer-r.bytes || charge > c.MaxBytesGlobal-r.budget.fragmentBytes || !r.budget.reserve(charge) {
			r.discard(id)
			return nil, ErrBudget
		}
		set = &fragmentSet{data: make([]byte, length), present: make([]bool, count), started: now, charge: charge}
		r.sets[id] = set
		r.bytes += charge
		r.budget.fragmentBytes += charge
		r.budget.fragmentSets++
	}
	if set.present[index] {
		if !bytes.Equal(set.data[offset:offset+len(p)-20], p[20:]) {
			r.discard(id)
			return nil, ErrPacket
		}
		return nil, nil
	}
	copy(set.data[offset:], p[20:])
	set.present[index] = true
	set.count++
	if set.count != count {
		return nil, nil
	}
	data := set.data
	r.discard(id)
	return data, nil
}
