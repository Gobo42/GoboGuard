// SPDX-License-Identifier: MIT

package outer

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"golang.zx2c4.com/wireguard/internal/keyexchange"
	"io"
	"math"
	"math/big"
	"time"
)

var ErrExpired = errors.New("outer state expired")
var ErrCapabilities = errors.New("incompatible outer capabilities")

func seconds(n int64) time.Duration { return time.Duration(n) * time.Second }

func randomInt(rng io.Reader, lo, hi int64) (int64, error) {
	if hi < lo {
		return 0, ErrPacket
	}
	n, err := rand.Int(rng, big.NewInt(hi-lo+1))
	if err != nil {
		return 0, errors.Join(ErrRandom, err)
	}
	return n.Int64() + lo, nil
}

// EffectiveEpoch checks signed arithmetic; protocol epochs are nonnegative.
func EffectiveEpoch(epoch, fudge int64) (int64, error) {
	if epoch < 0 || (fudge > 0 && epoch > math.MaxInt64-fudge) || (fudge < 0 && epoch < -fudge) || fudge == math.MinInt64 {
		return 0, errors.New("invalid corrected epoch")
	}
	return epoch + fudge, nil
}

type Capabilities struct {
	Datagram, Fragments                    uint16
	Reassembled, Interval, Delay, Liveness uint32
}

func (c Config) Capabilities() Capabilities {
	return Capabilities{uint16(c.Fragmentation.MaxDatagramBytes), uint16(c.Fragmentation.MaxFragmentsPerPacket), uint32(c.Fragmentation.MaxReassembledPacketBytes), uint32(c.Heartbeat.IntervalMaxSeconds), uint32(c.Heartbeat.ResponseDelayMaxSeconds), uint32(c.Heartbeat.LivenessTimeoutSeconds)}
}

func (c Capabilities) marshal() []byte {
	p := make([]byte, 20)
	binary.BigEndian.PutUint16(p, c.Datagram)
	binary.BigEndian.PutUint16(p[2:], c.Fragments)
	for i, n := range []uint32{c.Reassembled, c.Interval, c.Delay, c.Liveness} {
		binary.BigEndian.PutUint32(p[4+i*4:], n)
	}
	return p
}

func parseCapabilities(p []byte) (Capabilities, error) {
	if len(p) != 20 {
		return Capabilities{}, ErrPacket
	}
	c := Capabilities{binary.BigEndian.Uint16(p), binary.BigEndian.Uint16(p[2:]), binary.BigEndian.Uint32(p[4:]), binary.BigEndian.Uint32(p[8:]), binary.BigEndian.Uint32(p[12:]), binary.BigEndian.Uint32(p[16:])}
	if c.Datagram < 512 || c.Datagram > 65507 || c.Fragments < 1 || c.Fragments > 1024 || c.Reassembled < 64 || c.Reassembled > 65535 || c.Interval < 1 || c.Interval > 3600 || c.Delay > 3600 || c.Liveness < 1 || c.Liveness > 86400 {
		return Capabilities{}, ErrPacket
	}
	return c, nil
}

type Limits struct{ Datagram, Fragments, Reassembled, Padding int }

func (c Config) CheckMTU(mtu int) error {
	if mtu < 68 || int64(mtu)+47 > c.Fragmentation.MaxReassembledPacketBytes {
		return errors.New("MTU does not fit outer reassembly bound")
	}
	return nil
}

func negotiate(c Config, mtu int, remote Capabilities) (Limits, error) {
	if err := c.CheckMTU(mtu); err != nil {
		return Limits{}, errors.Join(ErrCapabilities, err)
	}
	if _, err := parseCapabilities(remote.marshal()); err != nil {
		return Limits{}, errors.Join(ErrCapabilities, err)
	}
	local := c.Capabilities()
	m := min(int(local.Datagram), int(remote.Datagram))
	f := min(int(local.Fragments), int(remote.Fragments))
	r := min(int(local.Reassembled), int(remote.Reassembled))
	packetSize := mtu + 47
	if keyexchange.Hybrid {
		packetSize = max(packetSize, 1348)
	}
	interval, delay := int64(local.Interval), int64(remote.Delay)
	if c.General.Role == "server" {
		interval, delay = int64(remote.Interval), int64(local.Delay)
	}
	if int64(local.Liveness) < 3*interval+delay || int64(remote.Liveness) < 3*interval+delay || (c.General.Role == "client" && c.Heartbeat.ClockSampleMaxAgeSeconds <= delay) || packetSize > r || (packetSize+m-77)/(m-76) > f || int(c.Heartbeat.PaddingMinBytes) > m-64 {
		return Limits{}, ErrCapabilities
	}
	return Limits{m, f, r, min(int(c.Heartbeat.PaddingMaxBytes), m-64)}, nil
}

type exchange struct {
	secrets                  Secrets
	config                   Config
	mtu                      int
	started, next            time.Duration
	sends                    int64
	wire                     []byte
	admission, hello, finish []byte
	confirmation             Confirmation
	keys                     TrafficKeys
	limits                   Limits
	state                    byte
}

func (e *exchange) live(now time.Duration) bool {
	return now >= e.started && now-e.started < seconds(e.config.Establishment.TimeoutSeconds)
}

func (e *exchange) cache(wire []byte, now time.Duration) []byte {
	e.wire = bytes.Clone(wire)
	e.sends = 1
	e.next = now + seconds(e.config.Establishment.RetryIntervalSeconds)
	return wire
}

func (e *exchange) Retry(now time.Duration) ([]byte, error) {
	if !e.live(now) {
		return nil, ErrExpired
	}
	if now < e.next || e.sends >= e.config.Establishment.MaxAttempts {
		return nil, nil
	}
	e.sends++
	e.next = now + seconds(e.config.Establishment.RetryIntervalSeconds)
	return bytes.Clone(e.wire), nil
}

type ClientExchange struct {
	exchange
	bucket uint64
}
type ServerExchange struct {
	exchange
	committed  time.Duration
	ready      []byte
	readySends int64
}

func StartClient(s Secrets, c Config, mtu int, epoch, fudge int64, now time.Duration, rng io.Reader) (*ClientExchange, []byte, error) {
	if err := c.Validate(); err != nil {
		return nil, nil, err
	}
	if err := c.CheckMTU(mtu); err != nil {
		return nil, nil, err
	}
	if c.General.Role != "client" {
		return nil, nil, errors.New("only client initiates")
	}
	epoch, err := EffectiveEpoch(epoch, fudge)
	if err != nil {
		return nil, nil, err
	}
	var n [24]byte
	if err := readRandom(rng, n[:]); err != nil {
		return nil, nil, err
	}
	bucket := uint64(epoch / c.Admission.TimeBucketSeconds)
	padding, err := randomInt(rng, max(20, c.Establishment.PaddingMinBytes), c.Establishment.PaddingMaxBytes)
	if err != nil {
		return nil, nil, err
	}
	pad := make([]byte, padding)
	if err := readRandom(rng, pad); err != nil {
		return nil, nil, err
	}
	a := s.Admission(n, bucket, pad)
	e := &ClientExchange{exchange: exchange{secrets: s, config: c, mtu: mtu, started: now, admission: bytes.Clone(a)}, bucket: bucket}
	return e, e.cache(a, now), nil
}

func AcceptClient(s Secrets, c Config, mtu int, a []byte, epoch int64, now time.Duration, rng io.Reader) (*ServerExchange, []byte, error) {
	if err := c.Validate(); err != nil {
		return nil, nil, err
	}
	if err := c.CheckMTU(mtu); err != nil {
		return nil, nil, err
	}
	if c.General.Role != "server" {
		return nil, nil, errors.New("only server accepts admission")
	}
	bucket, err := s.CheckAdmission(a, epoch, uint32(c.Admission.TimeBucketSeconds), uint32(c.Admission.ClockSkewSeconds))
	if err != nil {
		return nil, nil, err
	}
	return acceptClient(s, c, mtu, a, bucket, now, rng)
}

// The runtime calls this only after the RID-selected admission HMAC verifies.
func acceptClient(s Secrets, c Config, mtu int, a []byte, bucket uint64, now time.Duration, rng io.Reader) (*ServerExchange, []byte, error) {
	var n [24]byte
	if err := readRandom(rng, n[:]); err != nil {
		return nil, nil, err
	}
	conf := s.Confirm(a, n, bucket)
	payload := join(conf.hash[:16], c.Capabilities().marshal())
	padding, err := randomInt(rng, 0, int64(len(a)-92))
	if err != nil {
		return nil, nil, err
	}
	frame := Frame{Kind: ServerHello, Payload: payload, Padding: uint16(padding)}
	hello, err := Seal(conf.server, n, frame, s.ConfirmationAAD(conf, ServerHello))
	if err != nil {
		return nil, nil, err
	}
	e := &ServerExchange{exchange: exchange{secrets: s, config: c, mtu: mtu, started: now, admission: bytes.Clone(a), hello: bytes.Clone(hello), confirmation: conf}}
	return e, e.cache(hello, now), nil
}

func (e *ClientExchange) ReceiveHello(wire []byte, now time.Duration, rng io.Reader) ([]byte, error) {
	if !e.live(now) || e.state == 2 {
		return nil, ErrExpired
	}
	if e.state == 1 {
		if !bytes.Equal(wire, e.hello) {
			return nil, ErrPacket
		}
		return e.Retry(now)
	}
	if len(wire) < 92 || len(wire) > AdmissionMaxSize || len(wire) > len(e.admission) {
		return nil, ErrPacket
	}
	c := e.secrets.Confirm(e.admission, [24]byte(wire[:24]), e.bucket)
	f, err := Open(c.server, wire, e.secrets.ConfirmationAAD(c, ServerHello))
	if err != nil || f.Kind != ServerHello || !bytes.Equal(f.Payload[:16], c.hash[:16]) {
		return nil, ErrPacket
	}
	cap, err := parseCapabilities(f.Payload[16:])
	if err != nil {
		return nil, errors.Join(ErrCapabilities, err)
	}
	limits, err := negotiate(e.config, e.mtu, cap)
	if err != nil {
		return nil, err
	}
	h := digest(wire)
	p := join(c.hash[:16], e.config.Capabilities().marshal(), h[:])
	var n [24]byte
	if err := readRandom(rng, n[:]); err != nil {
		return nil, err
	}
	padding, err := randomInt(rng, e.config.Establishment.PaddingMinBytes, e.config.Establishment.PaddingMaxBytes)
	if err != nil {
		return nil, err
	}
	frame := Frame{Kind: ClientFinish, Payload: p, Padding: uint16(padding)}
	finish, err := Seal(c.client, n, frame, e.secrets.ConfirmationAAD(c, ClientFinish))
	if err != nil {
		return nil, err
	}
	e.confirmation = c
	e.hello = bytes.Clone(wire)
	e.finish = bytes.Clone(finish)
	e.limits = limits
	e.keys = e.secrets.Traffic(c, e.hello, e.finish)
	e.state = 1
	return e.cache(finish, now), nil
}

func (e *ServerExchange) ReceiveFinish(wire []byte, now time.Duration, rng io.Reader) (*Session, []byte, error) {
	if e.state == 1 {
		if now < e.committed || now-e.committed >= seconds(e.config.Establishment.TimeoutSeconds) || e.readySends >= e.config.Establishment.MaxAttempts || !bytes.Equal(wire, e.finish) {
			return nil, nil, ErrPacket
		}
		e.readySends++
		return nil, bytes.Clone(e.ready), nil
	}
	if !e.live(now) {
		return nil, nil, ErrExpired
	}
	if len(wire) < 124 || len(wire) > 508 {
		return nil, nil, ErrPacket
	}
	f, err := Open(e.confirmation.client, wire, e.secrets.ConfirmationAAD(e.confirmation, ClientFinish))
	if err != nil || f.Kind != ClientFinish || !bytes.Equal(f.Payload[:16], e.confirmation.hash[:16]) {
		return nil, nil, ErrPacket
	}
	h := digest(e.hello)
	if !bytes.Equal(f.Payload[36:], h[:]) {
		return nil, nil, ErrPacket
	}
	cap, err := parseCapabilities(f.Payload[16:36])
	if err != nil {
		return nil, nil, errors.Join(ErrCapabilities, err)
	}
	limits, err := negotiate(e.config, e.mtu, cap)
	if err != nil {
		return nil, nil, err
	}
	keys := e.secrets.Traffic(e.confirmation, e.hello, wire)
	s, err := newSession(keys, [16]byte(e.confirmation.hash[:16]), e.config, limits, now)
	if err != nil {
		return nil, nil, err
	}
	padding, err := randomInt(rng, 0, int64(len(wire)-72))
	if err != nil {
		s.clear()
		return nil, nil, err
	}
	ready, err := s.seal(ServerReady, e.confirmation.hash[:16], uint16(padding), now, rng)
	if err != nil {
		s.clear()
		return nil, nil, err
	}
	e.state = 1
	e.committed = now
	e.readySends = 1
	e.finish = bytes.Clone(wire)
	e.ready = bytes.Clone(ready)
	e.keys = keys
	e.limits = limits
	e.clearSecrets()
	return s, ready, nil
}

func (e *ClientExchange) ReceiveReady(wire []byte, now time.Duration) (*Session, error) {
	if !e.live(now) || e.state != 1 {
		return nil, ErrExpired
	}
	if len(wire) < 72 || len(wire) > 508 || len(wire) > len(e.finish) {
		return nil, ErrPacket
	}
	f, err := Open(e.keys.server, wire, e.keys.AAD(1))
	if err != nil || f.Kind != ServerReady || !bytes.Equal(f.Payload, e.confirmation.hash[:16]) {
		return nil, ErrPacket
	}
	s, err := newSession(e.keys, [16]byte(e.confirmation.hash[:16]), e.config, e.limits, now)
	if err != nil {
		return nil, err
	}
	s.rx.replay.Accept(1)
	e.state = 2
	e.clearSecrets()
	return s, nil
}

func (e *exchange) clearSecrets() {
	clear(e.secrets.admission[:])
	clear(e.secrets.base[:])
	clear(e.secrets.idKey[:])
	clear(e.confirmation.server[:])
	clear(e.confirmation.client[:])
	clear(e.keys.client[:])
	clear(e.keys.server[:])
}
