// SPDX-License-Identifier: MIT

// Package outer implements Goboguard's authenticated outer protocol.
package outer

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const NonceSize = 24
const Overhead = 56
const AdmissionSize = 72
const AdmissionMinSize = AdmissionSize + 20
const AdmissionMaxSize = AdmissionSize + 384

var ErrPacket = errors.New("invalid outer packet")

var ErrRandom = errors.New("outer randomness unavailable")

func readRandom(rng io.Reader, dst []byte) error {
	if _, err := io.ReadFull(rng, dst); err != nil {
		clear(dst)
		return errors.Join(ErrRandom, err)
	}
	return nil
}

type Kind uint8

const (
	Data Kind = iota + 1
	ServerHello
	ClientFinish
	ServerReady
	HeartbeatBurst
	HeartbeatReply
	Fragment
)

type Profile [7]uint32

// Secrets contains purpose-separated derived secrets. Never log this value.
type Secrets struct {
	context                []byte
	admission, base, idKey [32]byte
	id                     [16]byte
}

type Confirmation struct{ hash, server, client [32]byte }
type TrafficKeys struct {
	hash, server, client [32]byte
	context              []byte
}

func PeerIdentifier(public [32]byte) [16]byte {
	h := blake2s.Sum256(join([]byte("goboguard/id/v1\x00"), public[:]))
	return [16]byte(h[:16])
}

func join(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func digest(parts ...[]byte) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return [32]byte(h.Sum(nil))
}

func expand(key []byte, label string, context []byte) [32]byte {
	var out [32]byte
	// The fixed-size HKDF expansion is always below the RFC output limit.
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, key, join([]byte(label+"\x00"), context)), out[:]); err != nil {
		panic(err)
	}
	return out
}

func NewSecrets(client, server, psk [32]byte, profile Profile) (Secrets, error) {
	if client == server || client == [32]byte{} || server == [32]byte{} || psk == [32]byte{} {
		return Secrets{}, errors.New("invalid outer credentials")
	}
	p := make([]byte, len(profile)*4)
	for i, n := range profile {
		binary.BigEndian.PutUint32(p[i*4:], n)
	}
	c := join([]byte("goboguard/outer/v2\x00"), client[:], server[:], p)
	salt := digest(c)
	root := hkdf.Extract(sha256.New, psk[:], salt[:])
	return Secrets{context: c, admission: expand(root, "admission", c), base: expand(root, "session-base", c), idKey: expand(root, "admission-id", c), id: PeerIdentifier(client)}, nil
}

func bucketBytes(bucket uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], bucket)
	return b[:]
}

func (s *Secrets) rotatingIdentifier(bucket uint64) [16]byte {
	h := hmac.New(sha256.New, s.idKey[:])
	h.Write([]byte("goboguard/rid/v2\x00"))
	h.Write(bucketBytes(bucket))
	return [16]byte(h.Sum(nil)[:16])
}

func (s *Secrets) admissionTag(nonce, rid, padding []byte, bucket uint64) []byte {
	h := hmac.New(sha256.New, s.admission[:])
	h.Write(nonce)
	h.Write(rid)
	h.Write(bucketBytes(bucket))
	h.Write(padding)
	return h.Sum(nil)
}

func (s *Secrets) Admission(nonce [24]byte, bucket uint64, padding []byte) []byte {
	id := s.rotatingIdentifier(bucket)
	return join(nonce[:], id[:], s.admissionTag(nonce[:], id[:], padding, bucket), padding)
}

func (s *Secrets) verifyAdmission(wire []byte, bucket uint64) bool {
	return len(wire) >= AdmissionMinSize && len(wire) <= AdmissionMaxSize && hmac.Equal(wire[40:72], s.admissionTag(wire[:24], wire[24:40], wire[72:], bucket))
}

// CheckAdmission returns the matched bucket, which remains fixed for this exchange.
func (s *Secrets) CheckAdmission(wire []byte, epoch int64, width, skew uint32) (uint64, error) {
	if len(wire) < AdmissionMinSize || len(wire) > AdmissionMaxSize || epoch < 0 || width == 0 || skew%width != 0 || skew/width > 10 {
		return 0, ErrPacket
	}
	current := epoch / int64(width)
	for delta := -int64(skew / width); delta <= int64(skew/width); delta++ {
		candidate := current + delta
		if candidate < 0 {
			continue
		}
		id := s.rotatingIdentifier(uint64(candidate))
		if hmac.Equal(id[:], wire[24:40]) && s.verifyAdmission(wire, uint64(candidate)) {
			return uint64(candidate), nil
		}
	}
	return 0, ErrPacket
}

func (s *Secrets) Confirm(admission []byte, serverNonce [24]byte, bucket uint64) Confirmation {
	t := digest(s.context, admission, serverNonce[:], bucketBytes(bucket))
	p := hkdf.Extract(sha256.New, s.base[:], t[:])
	return Confirmation{hash: t, server: expand(p, "server-confirm", t[:]), client: expand(p, "client-confirm", t[:])}
}

func (s *Secrets) ConfirmationAAD(c Confirmation, kind Kind) []byte {
	return join(s.context, c.hash[:], []byte{byte(kind)})
}

func (s *Secrets) Traffic(c Confirmation, hello, finish []byte) TrafficKeys {
	t := digest(c.hash[:], hello, finish)
	p := hkdf.Extract(sha256.New, s.base[:], t[:])
	return TrafficKeys{hash: t, client: expand(p, "traffic/c2s/0", t[:]), server: expand(p, "traffic/s2c/0", t[:]), context: s.context}
}

func (k *TrafficKeys) AAD(direction byte) []byte {
	return join(k.context, k.hash[:], []byte{direction})
}

type Frame struct {
	Kind                Kind
	Generation, Counter uint32
	Payload             []byte
	Padding             uint16
}

func validFrame(f Frame) bool {
	if len(f.Payload) > 65535 {
		return false
	}
	switch f.Kind {
	case ServerHello:
		return f.Generation == 0 && f.Counter == 0 && f.Padding <= 364 && len(f.Payload) == 36
	case ClientFinish:
		return f.Generation == 0 && f.Counter == 0 && f.Padding <= 384 && len(f.Payload) == 68
	case ServerReady:
		return f.Generation == 0 && f.Counter == 1 && f.Padding <= 436 && len(f.Payload) == 16
	case Data:
		return f.Counter != 0 && len(f.Payload) > 0 && f.Padding == 0
	case HeartbeatBurst:
		return f.Counter != 0 && len(f.Payload) == 8
	case HeartbeatReply:
		return f.Counter != 0 && len(f.Payload) == 16 && f.Padding == 0
	case Fragment:
		return f.Counter != 0 && len(f.Payload) > 20 && f.Padding == 0
	default:
		return false
	}
}

func encodeFrame(f Frame) ([]byte, error) {
	if !validFrame(f) {
		return nil, ErrPacket
	}
	p := make([]byte, 16+len(f.Payload)+int(f.Padding))
	p[0] = 1
	p[1] = byte(f.Kind)
	binary.BigEndian.PutUint32(p[4:8], f.Generation)
	binary.BigEndian.PutUint32(p[8:12], f.Counter)
	binary.BigEndian.PutUint16(p[12:14], uint16(len(f.Payload)))
	binary.BigEndian.PutUint16(p[14:16], f.Padding)
	copy(p[16:], f.Payload)
	return p, nil
}

func decodeFrame(p []byte) (Frame, error) {
	if len(p) < 16 || p[0] != 1 || p[2] != 0 || p[3] != 0 {
		return Frame{}, ErrPacket
	}
	n := int(binary.BigEndian.Uint16(p[12:14]))
	padding := binary.BigEndian.Uint16(p[14:16])
	if len(p) != 16+n+int(padding) {
		return Frame{}, ErrPacket
	}
	f := Frame{Kind: Kind(p[1]), Generation: binary.BigEndian.Uint32(p[4:8]), Counter: binary.BigEndian.Uint32(p[8:12]), Payload: p[16 : 16+n], Padding: padding}
	if !validFrame(f) {
		return Frame{}, ErrPacket
	}
	for _, b := range p[16+n:] {
		if b != 0 {
			return Frame{}, ErrPacket
		}
	}
	return f, nil
}

// Seal requires a freshly generated nonce for every new encryption. Retransmit
// cached wire bytes rather than calling Seal with an earlier nonce.
func Seal(key [32]byte, nonce [24]byte, f Frame, aad []byte) ([]byte, error) {
	if Overhead+len(f.Payload)+int(f.Padding) > 65507 {
		return nil, ErrPacket
	}
	p, err := encodeFrame(f)
	if err != nil {
		return nil, err
	}
	a, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, err
	}
	return append(nonce[:], a.Seal(nil, nonce[:], p, aad)...), nil
}

func Open(key [32]byte, wire, aad []byte) (Frame, error) {
	if len(wire) < Overhead || len(wire) > 65507 {
		return Frame{}, ErrPacket
	}
	a, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return Frame{}, err
	}
	p, err := a.Open(nil, wire[:24], wire[24:], aad)
	if err != nil {
		return Frame{}, ErrPacket
	}
	return decodeFrame(p)
}
