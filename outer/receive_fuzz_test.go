package outer

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	mathrand "math/rand"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.zx2c4.com/wireguard/conn"
)

type receiveHarness struct {
	binds    [2]*Bind
	peers    [2]*runtimePeer
	raw      [2]*heartbeatCaptureBind
	endpoint [2]conn.Endpoint
	baseline [2]int64
	now      time.Duration
}

func newReceiveHarness(t testing.TB) *receiveHarness {
	t.Helper()
	h := &receiveHarness{now: time.Second}
	v := vectors(t)
	keys := [2][32]byte{[32]byte(vector(t, v, "client_public")), [32]byte(vector(t, v, "server_public"))}
	psk := [32]byte(vector(t, v, "psk"))
	for i, role := range []string{"client", "server"} {
		h.raw[i] = &heartbeatCaptureBind{Bind: conn.NewStdNetBind()}
		b, err := NewBind(h.raw[i], testConfig(role))
		if err != nil {
			t.Fatal(err)
		}
		h.binds[i] = b
		b.rng = mathrand.New(mathrand.NewSource(int64(i + 1)))
		b.clock = func() (int64, time.Duration, error) { return 1800000000 + int64(h.now/time.Second), h.now, nil }
		b.open = true // Synchronous harness; no sockets, timers or goroutines.
		h.endpoint[i], err = b.ParseEndpoint([]string{"127.0.0.1:2", "127.0.0.1:1"}[i])
		if err != nil {
			t.Fatal(err)
		}
		policy := PeerConfig{Public: keys[1-i], PSK: psk}
		if i == 0 {
			policy.Endpoint = h.endpoint[i]
		}
		if err := b.Configure(keys[i], []PeerConfig{policy}, 1500); err != nil {
			t.Fatal(err)
		}
		h.peers[i] = b.peers[keys[1-i]]
		h.baseline[i] = b.budget.Used()
	}
	t.Cleanup(func() {
		for i, b := range h.binds {
			b.recoverPeer(h.peers[i], h.now, "fuzz cleanup")
			h.peers[i].queue.Clear()
			if b.budget.Used() != h.baseline[i] || b.budget.fragmentSets != 0 || b.budget.fragmentBytes != 0 || b.responses != 0 {
				t.Fatal("receive sequence leaked retained state")
			}
		}
	})
	return h
}

func (h *receiveHarness) flight(t testing.TB, sender int) {
	t.Helper()
	if len(h.raw[sender].wires) != 1 {
		t.Fatalf("expected one establishment flight, got %d", len(h.raw[sender].wires))
	}
	wire := h.raw[sender].wires[0]
	h.raw[sender].wires = nil
	h.binds[1-sender].receive(wire, h.endpoint[1-sender], 1800000001, h.now)
}

func (h *receiveHarness) establish(t testing.TB) {
	t.Helper()
	h.binds[0].start(h.peers[0], 1800000001, h.now)
	for _, sender := range []int{0, 1, 0, 1} {
		h.flight(t, sender)
	}
	if h.peers[0].session == nil || h.peers[1].session == nil {
		t.Fatal("valid handshake failed after malformed traffic")
	}
}

func (h *receiveHarness) check(t *testing.T) {
	t.Helper()
	for _, b := range h.binds {
		if b.budget.Used() < 0 || b.budget.Used() > b.config.General.MaxStateBytes || b.responses < 0 || b.responses > b.config.Heartbeat.MaxPendingResponsesGlobal || len(b.endpoints) > 3 {
			t.Fatal("receive sequence exceeded state bounds")
		}
	}
}

func TestMalformedPacketsDoNotPreventEstablishment(t *testing.T) {
	h := newReceiveHarness(t)
	for _, size := range []int{0, 1, 23, 40, 55, 56, 71, 72, 73, 92, 124, 1232, 1233, 65535} {
		for i, b := range h.binds {
			b.receive(bytes.Repeat([]byte{0xff}, size), h.endpoint[i], 1800000001, h.now)
			if b.budget.Used() != h.baseline[i] || h.peers[i].session != nil || len(h.raw[i].wires) != 0 {
				t.Fatal("unauthenticated junk allocated session state or generated a reply")
			}
		}
	}
	h.establish(t)
}

func FuzzReceiveDatagrams(f *testing.F) {
	h := newReceiveHarness(f)
	h.binds[0].start(h.peers[0], 1800000001, h.now)
	for _, sender := range []int{0, 1, 0, 1} {
		wire := bytes.Clone(h.raw[sender].wires[0])
		f.Add(wire)
		f.Add(wire[:len(wire)-1])
		h.flight(f, sender)
	}
	data, err := os.ReadFile("testdata/establishment.json")
	if err != nil {
		f.Fatal(err)
	}
	var fixture map[string]json.RawMessage
	if err := json.Unmarshal(data, &fixture); err != nil {
		f.Fatal(err)
	}
	for _, name := range []string{"admission", "server_hello", "client_finish", "server_ready"} {
		var hexWire string
		if err := json.Unmarshal(fixture[name], &hexWire); err != nil {
			f.Fatal(err)
		}
		wire, err := hex.DecodeString(hexWire)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(wire)
		f.Add(wire[:len(wire)-1])
	}
	for _, size := range []int{0, 1, 55, 72, 92, 124, 1232, 1233} {
		f.Add(make([]byte, size))
	}
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 65535 {
			t.Skip()
		}
		for phase := 0; phase < 4; phase++ {
			h := newReceiveHarness(t)
			if phase == 1 {
				h.binds[0].start(h.peers[0], 1800000001, h.now)
				h.flight(t, 0)
			} else if phase == 2 {
				h.binds[0].start(h.peers[0], 1800000001, h.now)
				h.flight(t, 0)
				h.flight(t, 1)
			} else if phase == 3 {
				h.establish(t)
			}
			for i, b := range h.binds {
				b.receive(wire, h.endpoint[i], 1800000001, h.now)
				b.receive(wire, h.endpoint[i], 1800000001, h.now)
			}
			h.check(t)
		}
	})
}

func FuzzReceiveAuthenticatedSequence(f *testing.F) {
	f.Add([]byte{2, 0, 1, 1, 2, 0, 1, 1, 3, 0, 1, 181})
	for _, frame := range []Frame{
		{Kind: Data, Counter: 1, Payload: []byte("inner")},
		{Kind: HeartbeatBurst, Counter: 1, Payload: bucketBytes(1)},
		{Kind: HeartbeatReply, Counter: 1, Payload: join(bucketBytes(1), bucketBytes(1800000001))},
		{Kind: Fragment, Counter: 1, Payload: make([]byte, 21)},
	} {
		p, err := encodeFrame(frame)
		if err != nil {
			f.Fatal(err)
		}
		// op 0: authenticated plaintext; op 2: inner control; op 3: timer.
		seed := []byte{0, byte(len(p) >> 8), byte(len(p))}
		seed = append(seed, p...)
		seed = append(seed, 2, 0, 32)
		seed = append(seed, make([]byte, 32)...)
		seed = append(seed, 3, 0, 1, 181)
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 16384 {
			t.Skip()
		}
		h := newReceiveHarness(t)
		h.establish(t)
		for step := 0; step < 32 && len(input) >= 3; step++ {
			op, size := input[0], int(binary.BigEndian.Uint16(input[1:3]))
			input = input[3:]
			size = min(size, len(input), 4096)
			p := input[:size]
			input = input[size:]
			i := int(op>>7) & 1
			b, peer := h.binds[i], h.peers[i]
			sender := h.peers[1-i].session
			switch op & 3 {
			case 0:
				if sender != nil {
					// Deliberately bypass frame encoding to authenticate malformed fields.
					a, err := chacha20poly1305.NewX(sender.tx.key[:])
					if err != nil {
						t.Fatal(err)
					}
					nonce := [24]byte{byte(step + 1)}
					wire := a.Seal(nonce[:], nonce[:], p, sender.keys.AAD(sender.direction))
					b.receive(wire, h.endpoint[i], 1800000000+int64(h.now/time.Second), h.now)
					b.receive(wire, h.endpoint[i], 1800000000+int64(h.now/time.Second), h.now)
				}
			case 1:
				b.receive(p, h.endpoint[i], 1800000000+int64(h.now/time.Second), h.now)
			case 2:
				if peer.session != nil {
					tag := &PacketEndpoint{Endpoint: h.endpoint[i], Public: peer.policy.Public, SessionID: peer.session.id, Generation: peer.session.rx.number}
					if len(p) > 0 && p[0] == 1 {
						p = (Control{Op: Update, Direction: 1 - peer.session.direction, SessionID: peer.session.id, Generation: peer.session.rx.number + 1, Key: digest(p)}).Marshal()
					}
					b.HandleControl(peer.policy.Public, tag, p)
				}
			case 3:
				if len(p) > 0 {
					h.now += time.Duration(p[0]) * time.Second
				}
				b.tick(1800000000+int64(h.now/time.Second), h.now)
			}
			h.check(t)
			for _, raw := range h.raw {
				raw.wires = nil
			}
		}
	})
}
