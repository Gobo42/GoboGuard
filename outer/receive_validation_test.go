package outer

import (
	"bytes"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"
)

type metadataBind struct {
	conn.Bind
	count, size int
}

func (b metadataBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	return []conn.ReceiveFunc{func(p [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		sizes[0] = b.size
		endpoints[0] = bindtest.ChannelEndpoint(1)
		return b.count, nil
	}}, 0, nil
}

func TestReceiveDropsInvalidBatchMetadata(t *testing.T) {
	for _, test := range []struct {
		name        string
		count, size int
		wantCount   int
	}{
		{"negative count", -1, 0, 0},
		{"excess count", 2, 0, 0},
		{"negative size", 1, -1, 1},
		{"size exceeds buffer", 1, 65, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := metadataBind{Bind: bindtest.NewChannelBinds()[0], count: test.count, size: test.size}
			b, err := NewBind(raw, testConfig("server"))
			if err != nil {
				t.Fatal(err)
			}
			fns, _, err := b.Open(0)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			sizes := []int{0}
			n, err := fns[0]([][]byte{make([]byte, 64)}, sizes, make([]conn.Endpoint, 1))
			if err != nil || n != test.wantCount || sizes[0] != 0 {
				t.Fatalf("invalid metadata was not dropped: n=%d size=%d err=%v", n, sizes[0], err)
			}
		})
	}
}

func TestReceiveRejectsOversizeDataBeforeReplayMutation(t *testing.T) {
	c, s := sessionPair(t)
	c.limits.Datagram, s.limits.Datagram = 4096, 4096
	wire, err := Seal(c.tx.key, [24]byte{1}, Frame{Kind: Data, Counter: 1, Payload: make([]byte, 2049)}, c.keys.AAD(c.direction))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.open(wire, time.Second); err == nil {
		t.Fatal("accepted data exceeding the negotiated 2048-byte inner limit")
	}
	valid, err := Seal(c.tx.key, [24]byte{2}, Frame{Kind: Data, Counter: 1, Payload: []byte("valid")}, c.keys.AAD(c.direction))
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.open(valid, time.Second)
	if err != nil || !bytes.Equal(f.Payload, []byte("valid")) {
		t.Fatal("invalid data changed replay state or prevented the next valid packet", err)
	}
}
