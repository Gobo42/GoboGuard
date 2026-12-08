package outer

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestFragmentsReorderDuplicatesExpiryAndBudget(t *testing.T) {
	c, s := sessionPair(t)
	data := bytes.Repeat([]byte{0x5a}, 1500)
	wires, err := c.Packets(data, time.Second, bytes.NewReader(make([]byte, 240)))
	if err != nil || len(wires) != 2 {
		t.Fatal(len(wires), err)
	}
	budget := NewBudget(s.config.General.MaxStateBytes)
	r := newReassembler(s.config, s.limits, budget)
	var frames []Frame
	for _, w := range wires {
		if len(w) > 1232 {
			t.Fatal("oversized fragment")
		}
		f, err := s.open(w, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, f)
	}
	if p, err := r.Add(frames[1].Payload, time.Second); err != nil || p != nil {
		t.Fatal(err)
	}
	used := budget.Used()
	if p, err := r.Add(frames[1].Payload, 2*time.Second); err != nil || p != nil || budget.Used() != used {
		t.Fatal("duplicate allocation", err)
	}
	p, err := r.Add(frames[0].Payload, 2*time.Second)
	if err != nil || !bytes.Equal(p, data) || budget.Used() != 0 {
		t.Fatal("reassembly", err, budget.Used())
	}
	if _, err := r.Add(frames[0].Payload, 2*time.Second); err == nil {
		t.Fatal("replayed message")
	}
	r = newReassembler(s.config, s.limits, budget)
	if _, err := r.Add(frames[0].Payload, 0); err != nil {
		t.Fatal(err)
	}
	r.Expire(6 * time.Second)
	if budget.Used() != 0 {
		t.Fatal("leaked expired allocation")
	}
	if _, err := r.Add(frames[1].Payload, 6*time.Second); err == nil {
		t.Fatal("revived expired message")
	}
	r = newReassembler(s.config, s.limits, NewBudget(1))
	if _, err := r.Add(frames[0].Payload, 0); err == nil {
		t.Fatal("exceeded global state budget")
	}
	bad := bytes.Clone(frames[0].Payload)
	binary.BigEndian.PutUint32(bad[12:], 1)
	r = newReassembler(s.config, s.limits, budget)
	if _, err := r.Add(bad, 0); err == nil {
		t.Fatal("noncanonical offset")
	}
}

func TestRecoveryQueueOwnsBuffersAndGlobalPressure(t *testing.T) {
	cfg := testConfig("client")
	cfg.Recovery.QueueMaxPackets = 2
	cfg.Recovery.QueueDropPolicy = "drop-oldest"
	budget := NewBudget(cfg.General.MaxStateBytes)
	a, b := newPacketQueue(cfg, budget), newPacketQueue(cfg, budget)
	p := []byte("one")
	if !a.Push(p, 0) {
		t.Fatal("push")
	}
	p[0] = 'X'
	a.Push([]byte("two"), 0)
	a.Push([]byte("three"), time.Second)
	packets := a.Drain(2 * time.Second)
	if len(packets) != 2 || string(packets[0]) != "two" || string(packets[1]) != "three" {
		t.Fatal(packets)
	}
	a.Push(p, 0)
	if got := a.Drain(11 * time.Second); len(got) != 0 {
		t.Fatal("released expired packet")
	}
	if budget.Used() != 0 {
		t.Fatal("leaked queue budget")
	}
	cfg.Recovery.QueueMaxPacketsGlobal = 1
	a, b = newPacketQueue(cfg, budget), newPacketQueue(cfg, budget)
	if !a.Push([]byte("one"), 0) || b.Push([]byte("two"), 0) {
		t.Fatal("global pressure")
	}
	if got := a.Drain(0); len(got) != 1 || string(got[0]) != "one" {
		t.Fatal("evicted another peer")
	}
	if !a.Push([]byte("old"), 0) || !a.Push([]byte("new"), time.Second) {
		t.Fatal("drop-oldest did not reclaim own global quota")
	}
	if got := a.Drain(time.Second); len(got) != 1 || string(got[0]) != "new" {
		t.Fatal("wrong global-pressure eviction")
	}
	a.Push(p, 0)
	p[0] = 'Y'
	if string(a.Drain(0)[0]) != "Xne" {
		t.Fatal("borrowed mutable buffer")
	}
}

func FuzzFragments(f *testing.F) {
	p := make([]byte, 1176)
	binary.BigEndian.PutUint64(p, 1)
	binary.BigEndian.PutUint32(p[8:], 1500)
	binary.BigEndian.PutUint16(p[18:], 2)
	f.Add(p, []byte{})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		cfg := testConfig("client")
		budget := NewBudget(1048576)
		r := newReassembler(cfg, Limits{1232, 64, 2048, 256}, budget)
		_, _ = r.Add(a, 0)
		_, _ = r.Add(b, time.Second)
		r.Clear()
		if budget.Used() != 0 || budget.fragmentSets != 0 || budget.fragmentBytes != 0 {
			t.Fatal("fragment budget leaked")
		}
	})
}
