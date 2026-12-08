package outer

import (
	"bytes"
	"testing"
	"time"
)

func TestDirectionalRekeyRequiresInnerActivation(t *testing.T) {
	c, s := sessionPair(t)
	old := s.rx.key
	records, err := c.rekeyTick(121*time.Second, bytes.NewReader(bytes.Repeat([]byte{7}, 32)))
	if err != nil || len(records) != 1 {
		t.Fatal(err, len(records))
	}
	u, err := ParseControl(records[0])
	if err != nil || u.Op != Update || u.Direction != 0 || u.Generation != 1 {
		t.Fatal(u, err)
	}
	ack, err := s.control(u, 0, 121*time.Second)
	if err != nil || ack.Op != StagedAck {
		t.Fatal(ack, err)
	}
	activate, err := c.control(ack, 0, 122*time.Second)
	if err != nil || activate.Op != Activate {
		t.Fatal(activate, err)
	}
	w, err := c.seal(Data, []byte("application"), 0, 122*time.Second, bytes.NewReader(make([]byte, 24)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.open(w, 122*time.Second)
	if err != nil || f.Generation != 1 {
		t.Fatal(f, err)
	}
	if s.rx.number != 0 || s.rx.key != old {
		t.Fatal("outer decryption committed staged key")
	}
	if s.permitData(f.Generation) {
		t.Fatal("staged ordinary data permitted")
	}
	active, err := s.control(activate, 1, 122*time.Second)
	if err != nil || active.Op != ActiveAck {
		t.Fatal(active, err)
	}
	if s.rx.number != 1 || s.previous == nil || s.previous.key != old {
		t.Fatal("promotion/overlap")
	}
	if _, err := c.control(active, 0, 123*time.Second); err != nil {
		t.Fatal(err)
	}
	if c.update != nil || !s.permitData(1) {
		t.Fatal("rekey incomplete")
	}
	c.config.Rekey.AfterSeconds = 1
	if records, err := c.rekeyTick(125*time.Second, bytes.NewReader(bytes.Repeat([]byte{9}, 32))); err != nil || len(records) != 0 {
		t.Fatal("began a third generation before receive overlap could end", err)
	}
	s.prune(133 * time.Second)
	if s.previous != nil {
		t.Fatal("old generation retained")
	}
}

func TestControlRejectsMalformedAndWrongContext(t *testing.T) {
	c, s := sessionPair(t)
	record := Control{Op: Update, Direction: 0, SessionID: c.id, Generation: 1, Key: [32]byte{1}}.Marshal()
	for _, index := range []int{0, 1, 5, 6, 7, 8, 10} {
		bad := bytes.Clone(record)
		bad[index] ^= 0xff
		if _, err := ParseControl(bad); err == nil {
			t.Fatalf("invalid control byte %d", index)
		}
	}
	u, _ := ParseControl(record)
	u.SessionID[0] ^= 1
	if _, err := s.control(u, 0, time.Second); err == nil {
		t.Fatal("wrong session")
	}
	u.SessionID = c.id
	u.Generation = 2
	if _, err := s.control(u, 0, time.Second); err == nil {
		t.Fatal("skipped generation")
	}
	if _, err := c.rekeyTick(121*time.Second, bytes.NewReader(nil)); err == nil {
		t.Fatal("random failure")
	}
}

func TestLostActivationAcknowledgementConvergesWithoutRestartingOverlap(t *testing.T) {
	c, s := sessionPair(t)
	records, err := c.rekeyTick(121*time.Second, bytes.NewReader(bytes.Repeat([]byte{4}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := ParseControl(records[0])
	ack, err := s.control(u, 0, 121*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	activate, err := c.control(ack, 0, 122*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.control(activate, 1, 122*time.Second); err != nil {
		t.Fatal(err)
	}
	until := s.overlapUntil
	retry, err := c.rekeyTick(123*time.Second, bytes.NewReader(nil))
	if err != nil || len(retry) != 1 {
		t.Fatal(err)
	}
	duplicate, _ := ParseControl(retry[0])
	active, err := s.control(duplicate, 1, 123*time.Second)
	if err != nil || active.Op != ActiveAck || s.overlapUntil != until {
		t.Fatal("activation duplicate changed overlap", err)
	}
	if _, err := c.control(active, 0, 124*time.Second); err != nil || c.update != nil {
		t.Fatal("lost acknowledgement did not converge", err)
	}
}
