package outer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"
)

type heartbeatCaptureBind struct {
	conn.Bind
	wires     [][]byte
	afterSend func()
}

func (b *heartbeatCaptureBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	for _, wire := range bufs {
		b.wires = append(b.wires, bytes.Clone(wire))
	}
	if b.afterSend != nil {
		b.afterSend()
	}
	return nil
}

func heartbeatReplyTestPeer(t *testing.T, c Config) (*Bind, *runtimePeer, *Session, *heartbeatCaptureBind) {
	t.Helper()
	client, server := sessionPair(t)
	raw := &heartbeatCaptureBind{Bind: bindtest.NewChannelBinds()[0]}
	b, err := NewBind(raw, c)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := b.ParseEndpoint("127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	p := &runtimePeer{session: server, endpoint: ep, queue: newPacketQueue(c, b.budget), fragments: newReassembler(c, server.limits, b.budget)}
	b.peers[[32]byte{1}] = p
	epoch := int64(1800000000)
	b.clock = func() (int64, time.Duration, error) {
		epoch++
		return epoch, time.Second, nil
	}
	server.clock = b.clock
	return b, p, client, raw
}

func TestServerHeartbeatReplyBurst(t *testing.T) {
	for _, count := range []int{3, 5} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			config := testConfig("server")
			config.Heartbeat.ResponseDelayMinSeconds = 1
			config.Heartbeat.ResponseDelayMaxSeconds = 1
			b, p, receiver, raw := heartbeatReplyTestPeer(t, config)
			b.acceptBurst(p, bucketBytes(7), 0)
			b.acceptBurst(p, bucketBytes(7), 100*time.Millisecond)
			if len(p.replies) != 1 || b.responses != 1 || p.replies[0].at != time.Second {
				t.Fatal("duplicate request scheduled another reply burst")
			}
			b.tick(1800000000, time.Second-time.Nanosecond)
			if len(raw.wires) != 0 {
				t.Fatal("reply sent before scheduled delay")
			}
			// The first draw selects the low/high endpoint of the default 3..5 range.
			entropy := []byte{byte(count - 3)}
			for n := 0; n < count; n++ {
				entropy = append(entropy, bytes.Repeat([]byte{byte(n + 1)}, NonceSize)...)
			}
			b.rng = bytes.NewReader(entropy)
			b.tick(1800000000, time.Second)
			if len(raw.wires) != count || len(p.replies) != 0 || b.responses != 0 {
				t.Fatalf("reply packets=%d, want %d; pending=%d/global=%d", len(raw.wires), count, len(p.replies), b.responses)
			}
			cb, err := NewBind(bindtest.NewChannelBinds()[0], testConfig("client"))
			if err != nil {
				t.Fatal(err)
			}
			cp := &runtimePeer{outstanding: map[uint64]time.Duration{7: 0}}
			var lastEpoch uint64
			var firstFudge int64
			nonces := make(map[[NonceSize]byte]bool)
			for n, wire := range raw.wires {
				nonce := [NonceSize]byte(wire[:NonceSize])
				if nonces[nonce] {
					t.Fatal("reply burst reused nonce")
				}
				nonces[nonce] = true
				f, err := receiver.open(wire, time.Second)
				if err != nil || f.Kind != HeartbeatReply || f.Counter != uint32(n+1) || len(wire) != 72 || binary.BigEndian.Uint64(f.Payload) != 7 {
					t.Fatal("invalid independently encrypted reply", f, err)
				}
				epoch := binary.BigEndian.Uint64(f.Payload[8:])
				if epoch <= lastEpoch {
					t.Fatal("reply timestamp was not sampled per packet")
				}
				lastEpoch = epoch
				cb.acceptReply(cp, f.Payload, 1800000000, time.Duration(n+2)*time.Second)
				if n == 0 {
					firstFudge = int64(epoch) - 1800000000
				}
				if cp.fudge != firstFudge || cp.lastClockID != 7 || cp.lastLive != 2*time.Second || len(cp.outstanding) != 0 {
					t.Fatal("extra reply altered clock or extended liveness")
				}
			}
			b.tick(1800000000, 2*time.Second)
			b.acceptBurst(p, bucketBytes(7), 3*time.Second)
			if len(raw.wires) != count || len(p.replies) != 0 {
				t.Fatal("completed heartbeat was scheduled or sent again")
			}
		})
	}
}

func TestServerHeartbeatReplyBurstStopsOnFailure(t *testing.T) {
	for _, reason := range []string{"randomness", "key-expiry"} {
		t.Run(reason, func(t *testing.T) {
			config := testConfig("server")
			b, p, _, raw := heartbeatReplyTestPeer(t, config)
			p.replies = []delayedReply{{1, 0}, {2, 0}}
			b.responses = 2
			b.rng = bytes.NewReader(append([]byte{0}, make([]byte, NonceSize)...))
			if reason == "key-expiry" {
				b.rng = bytes.NewReader(make([]byte, 256))
				raw.afterSend = func() {
					b.clock = func() (int64, time.Duration, error) { return 1800000181, 181 * time.Second, nil }
					p.session.clock = b.clock
				}
			}
			b.tick(1800000000, time.Second)
			if len(raw.wires) != 1 || p.session != nil || len(p.replies) != 0 || b.responses != 0 {
				t.Fatalf("failed burst not stopped/cleared: sent=%d active=%v pending=%d/global=%d", len(raw.wires), p.session != nil, len(p.replies), b.responses)
			}
		})
	}
}

func TestServerHeartbeatReplyBurstUsesConfiguredCount(t *testing.T) {
	for _, count := range []int64{1, 7, 64} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			config := testConfig("server")
			config.Heartbeat.ResponseBurstMinPackets = count
			config.Heartbeat.ResponseBurstMaxPackets = count
			b, p, receiver, raw := heartbeatReplyTestPeer(t, config)
			p.replies = []delayedReply{{1, 0}}
			b.responses = 1
			b.tick(1800000000, time.Second)
			if int64(len(raw.wires)) != count || b.responses != 0 {
				t.Fatalf("configured %d replies, sent %d; pending %d", count, len(raw.wires), b.responses)
			}
			for _, wire := range raw.wires {
				if _, err := receiver.open(wire, time.Second); err != nil {
					t.Fatal("configured burst packet failed authentication", err)
				}
			}
		})
	}
}
