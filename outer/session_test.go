package outer

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

type randomFunc func([]byte) (int, error)

func (f randomFunc) Read(p []byte) (int, error) { return f(p) }

func TestHeartbeatTimestampSampledAfterNonceGeneration(t *testing.T) {
	c, s := sessionPair(t)
	epoch := int64(1800000000)
	now := time.Second
	s.clock = func() (int64, time.Duration, error) { return epoch, now, nil }
	rng := randomFunc(func(p []byte) (int, error) { clear(p); epoch += 7; now += 7 * time.Second; return len(p), nil })
	wire, err := s.seal(HeartbeatReply, join(bucketBytes(1), bucketBytes(uint64(epoch))), 0, now, rng)
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.open(wire, now)
	if err != nil || binary.BigEndian.Uint64(f.Payload[8:]) != uint64(epoch) {
		t.Fatal("stale server timestamp", err)
	}
}

type advancingRandom struct{ at *time.Duration }

func (r advancingRandom) Read(p []byte) (int, error) {
	clear(p)
	*r.at = 181 * time.Second
	return len(p), nil
}

func TestSuspendDuringRandomnessCannotUseExpiredKey(t *testing.T) {
	c, _ := sessionPair(t)
	now := time.Second
	c.clock = func() (int64, time.Duration, error) { return 1800000000, now, nil }
	if _, err := c.seal(Data, []byte("inner"), 0, now, advancingRandom{&now}); err != ErrExpired {
		t.Fatal("encrypted after suspend crossed hard key expiry", err)
	}
}

func sessionPair(t *testing.T) (*Session, *Session) {
	t.Helper()
	v := vectors(t)
	b := func(k string) []byte { return vector(t, v, k) }
	keys := TrafficKeys{context: b("context"), hash: [32]byte(b("transcript_hash")), client: [32]byte(b("client_to_server_key")), server: [32]byte(b("server_to_client_key"))}
	cc := testConfig("client")
	sc := testConfig("server")
	limits := Limits{1232, 64, 2048, 256}
	c, err := newSession(keys, [16]byte(b("session_id")), cc, limits, 0)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSession(keys, [16]byte(b("session_id")), sc, limits, 0)
	if err != nil {
		t.Fatal(err)
	}
	return c, s
}

func TestTrafficCountersReplayAndExpiry(t *testing.T) {
	c, s := sessionPair(t)
	rng := bytes.NewReader(make([]byte, 240))
	w, err := c.seal(Data, []byte("inner"), 0, time.Second, rng)
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.open(w, time.Second)
	if err != nil || string(f.Payload) != "inner" || f.Counter != 1 {
		t.Fatal(f, err)
	}
	if _, err := s.open(w, 2*time.Second); err == nil {
		t.Fatal("accepted replay")
	}
	if _, err := c.open(w, 2*time.Second); err == nil {
		t.Fatal("accepted reflected direction")
	}
	if _, err := c.seal(Data, []byte("inner"), 0, 181*time.Second, rng); err == nil {
		t.Fatal("used expired transmit key")
	}
	if _, err := s.open(w, 181*time.Second); err == nil {
		t.Fatal("used expired receive key")
	}
	c, s = sessionPair(t)
	c.tx.counter = uint32(c.config.Rekey.MaxPacketsPerKey)
	if _, err := c.seal(Data, []byte("inner"), 0, time.Second, rng); err == nil {
		t.Fatal("counter exceeded limit")
	}
	c, s = sessionPair(t)
	if _, err := c.seal(Data, []byte("inner"), 0, time.Second, bytes.NewReader(nil)); err == nil {
		t.Fatal("random error hidden")
	}
	w, err = c.seal(Data, []byte("inner"), 0, time.Second, rng)
	if err != nil {
		t.Fatal(err)
	}
	f, err = s.open(w, time.Second)
	if err != nil || f.Counter != 2 {
		t.Fatal("counter reused after random failure", f, err)
	}
}
