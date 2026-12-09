// SPDX-License-Identifier: MIT

package outer

import (
	"encoding/binary"
	"golang.zx2c4.com/wireguard/internal/diagnostics"
	"io"
	"time"
)

type generation struct {
	key             [32]byte
	number, counter uint32
	born            time.Duration
	replay          *Replay
	fragments       *reassembler
}

// Session is single-owner state. The runtime serializes all accesses.
type Session struct {
	recorder         *diagnostics.Recorder
	keys             TrafficKeys
	id               [16]byte
	config           Config
	limits           Limits
	direction        byte
	tx, rx           generation
	messageID        uint64
	previous, staged *generation
	update           *sendUpdate
	overlapUntil     time.Duration
	rotateNotBefore  time.Duration
	overlapPackets   int64
	clock            func() (int64, time.Duration, error)
}

func (s *Session) clear() {
	clear(s.tx.key[:])
	clear(s.rx.key[:])
	clear(s.keys.client[:])
	clear(s.keys.server[:])
	if s.rx.replay != nil {
		clear(s.rx.replay.bits)
	}
	for _, g := range []*generation{&s.rx, s.previous, s.staged} {
		if g != nil {
			clear(g.key[:])
			if g.fragments != nil {
				g.fragments.Clear()
			}
			if g.replay != nil {
				clear(g.replay.bits)
			}
		}
	}
	if s.update != nil {
		clear(s.update.key[:])
	}
	s.update = nil
	s.previous = nil
	s.staged = nil
}

func newSession(keys TrafficKeys, id [16]byte, c Config, limits Limits, now time.Duration) (*Session, error) {
	r, err := NewReplay(uint32(c.Replay.WindowPackets))
	if err != nil {
		return nil, err
	}
	s := &Session{keys: keys, id: id, config: c, limits: limits, tx: generation{key: keys.client, born: now}, rx: generation{key: keys.server, born: now, replay: r}}
	if c.General.Role == "server" {
		s.direction = 1
		s.tx.key = keys.server
		s.rx.key = keys.client
	}
	// Only the directional generation objects retain traffic key buffers.
	clear(s.keys.client[:])
	clear(s.keys.server[:])
	return s, nil
}

func (s *Session) seal(kind Kind, payload []byte, padding uint16, now time.Duration, rng io.Reader) ([]byte, error) {
	if s.clock != nil {
		_, fresh, err := s.clock()
		if err != nil {
			return nil, err
		}
		now = fresh
	}
	if now < s.tx.born || now-s.tx.born >= seconds(s.config.Rekey.MaxKeyAgeSeconds) || int64(s.tx.counter) >= s.config.Rekey.MaxPacketsPerKey {
		return nil, ErrExpired
	}
	if Overhead+len(payload)+int(padding) > s.limits.Datagram {
		return nil, ErrPacket
	}
	s.tx.counter++
	var nonce [24]byte
	if err := readRandom(rng, nonce[:]); err != nil {
		return nil, err
	}
	if s.clock != nil {
		epoch, fresh, err := s.clock()
		if err != nil {
			return nil, err
		}
		if fresh < s.tx.born || fresh-s.tx.born >= seconds(s.config.Rekey.MaxKeyAgeSeconds) {
			return nil, ErrExpired
		}
		if kind == HeartbeatReply {
			if epoch < 0 || len(payload) != 16 {
				return nil, ErrPacket
			}
			payload = join(payload[:8], make([]byte, 8))
			binary.BigEndian.PutUint64(payload[8:], uint64(epoch))
		}
	}
	frame := Frame{Kind: kind, Generation: s.tx.number, Counter: s.tx.counter, Payload: payload, Padding: padding}
	wire, err := Seal(s.tx.key, nonce, frame, s.keys.AAD(s.direction))
	if err == nil {
		s.captureFrame("outer.frame.tx", frame)
	}
	return wire, err
}

func (s *Session) open(wire []byte, now time.Duration) (Frame, error) {
	if len(wire) > s.limits.Datagram {
		return Frame{}, ErrExpired
	}
	s.prune(now)
	for _, g := range []*generation{&s.rx, s.previous, s.staged} {
		if g == nil || now < g.born || now-g.born >= seconds(s.config.Rekey.MaxKeyAgeSeconds) {
			continue
		}
		f, err := Open(g.key, wire, s.keys.AAD(1-s.direction))
		if err != nil {
			continue
		}
		if f.Kind == Data && len(f.Payload) > s.limits.Reassembled {
			return Frame{}, ErrPacket
		}
		if f.Generation != g.number || f.Counter == 0 || int64(f.Counter) > s.config.Rekey.MaxPacketsPerKey {
			return Frame{}, ErrPacket
		}
		if f.Kind == ServerHello || f.Kind == ClientFinish || (s.direction == 1 && (f.Kind == ServerReady || f.Kind == HeartbeatReply)) || (s.direction == 0 && f.Kind == HeartbeatBurst) || (g == s.staged && f.Kind != Data) {
			return Frame{}, ErrPacket
		}
		if !g.replay.Accept(uint64(f.Counter)) {
			return Frame{}, ErrPacket
		}
		if s.previous != nil {
			s.overlapPackets++
		}
		s.captureFrame("outer.frame.rx", f)
		return f, nil
	}
	return Frame{}, ErrPacket
}
