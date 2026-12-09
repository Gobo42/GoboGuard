// SPDX-License-Identifier: MIT

package outer

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"time"
)

type Opcode byte

const (
	Update Opcode = iota + 1
	StagedAck
	Activate
	ActiveAck
)

type Control struct {
	Op         Opcode
	Direction  byte
	SessionID  [16]byte
	Generation uint32
	Key        [32]byte
}

func (c Control) Marshal() []byte {
	n := 32
	if c.Op == Update {
		n = 64
	}
	p := make([]byte, n)
	copy(p[1:5], "GGOC")
	p[5] = 1
	p[6] = byte(c.Op)
	p[7] = c.Direction
	binary.BigEndian.PutUint16(p[8:], uint16(n))
	copy(p[12:28], c.SessionID[:])
	binary.BigEndian.PutUint32(p[28:], c.Generation)
	if n == 64 {
		copy(p[32:], c.Key[:])
	}
	return p
}

func ParseControl(p []byte) (Control, error) {
	if len(p) < 32 || p[0] != 0 || !bytes.Equal(p[1:5], []byte("GGOC")) || p[5] != 1 || p[6] < 1 || p[6] > 4 || p[7] > 1 || p[10] != 0 || p[11] != 0 {
		return Control{}, ErrPacket
	}
	n := 32
	if Opcode(p[6]) == Update {
		n = 64
	}
	if int(binary.BigEndian.Uint16(p[8:])) != n || len(p) < n || len(p) > n+15 {
		return Control{}, ErrPacket
	}
	for _, b := range p[n:] {
		if b != 0 {
			return Control{}, ErrPacket
		}
	}
	c := Control{Op: Opcode(p[6]), Direction: p[7], SessionID: [16]byte(p[12:28]), Generation: binary.BigEndian.Uint32(p[28:])}
	if c.Generation == 0 {
		return Control{}, ErrPacket
	}
	if n == 64 {
		c.Key = [32]byte(p[32:64])
	}
	return c, nil
}

type sendUpdate struct {
	key           [32]byte
	number        uint32
	phase         Opcode
	started, next time.Duration
	sends         int64
}

func (s *Session) control(c Control, outerGeneration uint32, now time.Duration) (Control, error) {
	if c.SessionID != s.id {
		return Control{}, ErrPacket
	}
	s.prune(now)
	if (s.update != nil && now-s.update.started >= seconds(s.config.Rekey.TimeoutSeconds)) || (s.staged != nil && now-s.staged.born >= seconds(s.config.Rekey.TimeoutSeconds)) {
		return Control{}, ErrExpired
	}
	reply := Control{Direction: c.Direction, SessionID: s.id, Generation: c.Generation}
	switch c.Op {
	case Update:
		if c.Direction != 1-s.direction {
			return Control{}, ErrPacket
		}
		if s.rx.number == c.Generation && s.rx.key == c.Key {
			reply.Op = StagedAck
			return reply, nil
		}
		if s.staged != nil {
			if s.staged.number != c.Generation || s.staged.key != c.Key {
				return Control{}, ErrPacket
			}
		} else {
			if s.previous != nil || s.rx.number == math.MaxUint32 || c.Generation != s.rx.number+1 || c.Key == s.rx.key || c.Key == [32]byte{} {
				return Control{}, ErrPacket
			}
			r, _ := NewReplay(uint32(s.config.Replay.WindowPackets))
			s.staged = &generation{key: c.Key, number: c.Generation, born: now, replay: r}
		}
		reply.Op = StagedAck
		return reply, nil
	case StagedAck:
		if c.Direction != s.direction || s.update == nil || s.update.number != c.Generation {
			return Control{}, ErrPacket
		}
		if s.update.phase == Update {
			clear(s.tx.key[:])
			s.tx = generation{key: s.update.key, number: s.update.number, born: now}
			s.messageID = 0
			s.update.phase = Activate
			s.update.sends = 1
			s.update.next = now + seconds(s.config.Rekey.RetryIntervalSeconds)
			reply.Op = Activate
			return reply, nil
		}
		return Control{}, nil
	case Activate:
		if c.Direction != 1-s.direction || outerGeneration != c.Generation {
			return Control{}, ErrPacket
		}
		if s.staged != nil && s.staged.number == c.Generation {
			old := s.rx
			s.previous = &old
			s.rx = *s.staged
			clear(s.staged.key[:])
			s.staged = nil
			s.overlapUntil = now + seconds(s.config.Rekey.OverlapSeconds)
			s.overlapPackets = 0
		} else if s.rx.number != c.Generation {
			return Control{}, ErrPacket
		}
		reply.Op = ActiveAck
		return reply, nil
	case ActiveAck:
		if c.Direction != s.direction || s.update == nil || s.update.phase != Activate || s.tx.number != c.Generation {
			return Control{}, ErrPacket
		}
		clear(s.update.key[:])
		s.update = nil
		// ACTIVE_ACK follows promotion; wait for the remote receive overlap.
		s.rotateNotBefore = now + seconds(s.config.Rekey.OverlapSeconds)
		return Control{}, nil
	default:
		return Control{}, ErrPacket
	}
}

func (s *Session) rekeyTick(now time.Duration, rng io.Reader) ([][]byte, error) {
	s.prune(now)
	if s.staged != nil && (now < s.staged.born || now-s.staged.born >= seconds(s.config.Rekey.TimeoutSeconds)) {
		return nil, ErrExpired
	}
	if s.update == nil && now >= s.rotateNotBefore && (now-s.tx.born >= seconds(s.config.Rekey.AfterSeconds) || int64(s.tx.counter) >= s.config.Rekey.AfterPackets) {
		if s.tx.number == math.MaxUint32 {
			return nil, ErrExpired
		}
		var k [32]byte
		if err := readRandom(rng, k[:]); err != nil {
			return nil, err
		}
		if k == s.tx.key || k == [32]byte{} {
			return nil, ErrPacket
		}
		s.update = &sendUpdate{key: k, number: s.tx.number + 1, phase: Update, started: now, next: now}
	}
	u := s.update
	if u == nil {
		return nil, nil
	}
	if now < u.started || now-u.started >= seconds(s.config.Rekey.TimeoutSeconds) {
		return nil, ErrExpired
	}
	if now < u.next || u.sends >= s.config.Rekey.MaxAttempts {
		return nil, nil
	}
	c := Control{Op: u.phase, Direction: s.direction, SessionID: s.id, Generation: u.number}
	if c.Op == Update {
		c.Key = u.key
	}
	u.sends++
	u.next = now + seconds(s.config.Rekey.RetryIntervalSeconds)
	return [][]byte{c.Marshal()}, nil
}

func (s *Session) permitData(generation uint32) bool {
	return generation == s.rx.number || (s.previous != nil && generation == s.previous.number)
}

func (s *Session) prune(now time.Duration) {
	if s.previous != nil && (now >= s.overlapUntil || s.overlapPackets >= s.config.Rekey.OverlapPackets || now-s.previous.born >= seconds(s.config.Rekey.MaxKeyAgeSeconds)) {
		if s.previous.fragments != nil {
			s.previous.fragments.Clear()
		}
		clear(s.previous.key[:])
		clear(s.previous.replay.bits)
		s.previous = nil
	}
}

func (s *Session) fragmentsFor(number uint32) *reassembler {
	if number == s.rx.number {
		return s.rx.fragments
	}
	if s.previous != nil && number == s.previous.number {
		return s.previous.fragments
	}
	return nil
}

// HandleControl is called only after inner WireGuard authentication and replay
// validation. PacketEndpoint carries the matching outer generation/session.
func (b *Bind) HandleControl(public [32]byte, endpoint *PacketEndpoint, record []byte) bool {
	c, err := ParseControl(record)
	if err != nil {
		return false
	}
	b.mu.Lock()
	if !b.open || !b.ready {
		b.mu.Unlock()
		return false
	}
	p := b.peers[public]
	_, now, clockErr := b.clock()
	if clockErr != nil || endpoint == nil || p == nil || endpoint.Public != public || p.session == nil || endpoint.SessionID != p.session.id || endpointString(endpoint) != endpointString(p.endpoint) {
		b.mu.Unlock()
		return false
	}
	b.checkExpiry(p, now)
	if p.session == nil {
		b.mu.Unlock()
		return false
	}
	if p.session.staged != nil && endpoint.Generation == p.session.staged.number && c.Op != Activate {
		b.mu.Unlock()
		return false
	}
	oldGeneration := p.session.rx.number
	reply, err := p.session.control(c, endpoint.Generation, now)
	b.trace("event=rekey_rx op=%d direction=%d generation=%d accepted=%t", c.Op, c.Direction, c.Generation, err == nil)
	if err == ErrExpired {
		b.recoverPeer(p, now, "HandleControl")
	}
	if err == nil {
		p.session.captureKeys("outer.keys.update")
		p.lastLive = now
		if p.session.rx.number != oldGeneration {
			p.session.rx.fragments = newReassembler(b.config, p.session.limits, b.budget)
			p.fragments = p.session.rx.fragments
		}
		if p.session.update == nil {
			b.releaseQueue(p, now)
		}
	}
	sender := b.controlSender
	b.mu.Unlock()
	if err == nil && reply.Op != 0 && sender != nil {
		sender(public, reply.Marshal())
	}
	return err == nil
}

// PermitInner must precede inner dispatch and TUN output. Staged generations
// can carry a candidate activation control, never ordinary application data.
func (b *Bind) PermitInner(public [32]byte, endpoint *PacketEndpoint, control bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open || !b.ready {
		return false
	}
	p := b.peers[public]
	if endpoint == nil || endpoint.Public != public || p == nil || p.session == nil || endpoint.SessionID != p.session.id || endpointString(endpoint) != endpointString(p.endpoint) {
		return false
	}
	_, now, err := b.clock()
	if err != nil {
		return false
	}
	b.checkExpiry(p, now)
	if p.session == nil {
		return false
	}
	p.session.prune(now)
	if p.session.permitData(endpoint.Generation) {
		return true
	}
	return control && p.session.staged != nil && endpoint.Generation == p.session.staged.number
}
