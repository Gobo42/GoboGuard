package outer

import (
	"math"
	"testing"
)

func TestReplayReorderJumpAndNoWrap(t *testing.T) {
	r, err := NewReplay(64)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []uint64{1, 3, 2, 64, 63} {
		if !r.Accept(n) {
			t.Fatal("fresh", n)
		}
	}
	for _, n := range []uint64{0, 1, 2, 3, 63, 64} {
		if r.Accept(n) {
			t.Fatal("duplicate", n)
		}
	}
	if !r.Accept(128) || r.Accept(64) || !r.Accept(127) {
		t.Fatal("jump window")
	}
	if !r.Accept(math.MaxUint64) || r.Accept(1) || r.Accept(math.MaxUint64) {
		t.Fatal("counter wrap")
	}
	if _, err := NewReplay(63); err == nil {
		t.Fatal("bad window")
	}
}
