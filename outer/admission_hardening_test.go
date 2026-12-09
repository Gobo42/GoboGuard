package outer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/internal/keyexchange"
)

func TestV2AdmissionPaddingAndRotation(t *testing.T) {
	h := newReceiveHarness(t)
	cfg := h.binds[0].config
	s := h.peers[0].secrets
	if !bytes.HasPrefix(s.context, []byte("goboguard/outer/v2\x00")) {
		t.Fatal("old outer derivation context")
	}
	var prior []byte
	for _, epoch := range []int64{1800000000, 1800000030} {
		_, a, err := StartClient(s, cfg, 1500, epoch, 0, time.Second, bytes.NewReader(make([]byte, 2048)))
		if err != nil || len(a) < 92 || len(a) > 456 {
			t.Fatal("admission bounds", len(a), err)
		}
		if prior != nil && bytes.Equal(prior[24:40], a[24:40]) {
			t.Fatal("identifier did not rotate")
		}
		if _, err := s.CheckAdmission(a, epoch, 30, 30); err != nil {
			t.Fatal(err)
		}
		a[len(a)-1] ^= 1
		if _, err := s.CheckAdmission(a, epoch, 30, 30); err == nil {
			t.Fatal("unauthenticated admission padding")
		}
		a[len(a)-1] ^= 1
		prior = a
	}
}

func TestAdmissionHardeningSettings(t *testing.T) {
	for _, text := range []string{
		"[Admission]\nReplayCacheEntries=8\n[Establishment]\nPaddingMinBytes=20\nPaddingMaxBytes=20\n",
		"[Admission]\nReplayCacheEntries=4096\n[Establishment]\nPaddingMinBytes=384\nPaddingMaxBytes=384\n",
	} {
		if _, err := ParseConfig(strings.NewReader("[General]\nRole=server\n" + text)); err != nil {
			t.Fatal(err)
		}
	}
	for _, text := range []string{
		"[Admission]\nReplayCacheEntries=7", "[Admission]\nReplayCacheEntries=4097",
		"[Establishment]\nPaddingMaxBytes=19", "[Establishment]\nPaddingMaxBytes=385",
		"[Establishment]\nPaddingMinBytes=21\nPaddingMaxBytes=20",
	} {
		if _, err := ParseConfig(strings.NewReader("[General]\nRole=server\n" + text)); err == nil {
			t.Fatal("accepted invalid admission setting", text)
		}
	}
}

func TestForgedAdmissionFloodDoesNotSpendLimits(t *testing.T) {
	for _, knownID := range []bool{false, true} {
		t.Run(map[bool]string{false: "random", true: "known identifier"}[knownID], func(t *testing.T) {
			h := newReceiveHarness(t)
			h.binds[0].start(h.peers[0], 1800000001, h.now)
			a := h.raw[0].wires[0]
			forged := bytes.Repeat([]byte{0xff}, len(a))
			if knownID {
				copy(forged[24:40], a[24:40])
			}
			for range 10000 {
				h.binds[1].receive(forged, h.endpoint[1], 1800000001, h.now)
			}
			h.flight(t, 0)
			if len(h.raw[1].wires) != 1 {
				t.Fatal("forgery flood suppressed legitimate admission")
			}
		})
	}
}

func TestServerHelloHasNoTimerRetransmission(t *testing.T) {
	h := newReceiveHarness(t)
	h.binds[0].start(h.peers[0], 1800000001, h.now)
	h.flight(t, 0)
	h.raw[1].wires = nil
	h.now += 3 * time.Second
	h.binds[1].tick(1800000004, h.now)
	if len(h.raw[1].wires) != 0 {
		t.Fatal("server sent unsolicited HELLO retransmission")
	}
}

func TestSelectedInnerHandshakeBypassesRekeyQueue(t *testing.T) {
	h := newReceiveHarness(t)
	h.establish(t)
	for _, kind := range []uint32{keyexchange.InitiationType, keyexchange.ResponseType, 3} {
		p := h.peers[0]
		p.session.update = &sendUpdate{}
		inner := make([]byte, 32)
		binary.LittleEndian.PutUint32(inner, kind)
		if err := h.binds[0].sendInner(p, inner, false, h.now); err != nil {
			t.Fatal(err)
		}
		if len(p.queue.packets) != 0 || len(h.raw[0].wires) == 0 {
			t.Fatal("selected handshake queued during rekey", kind)
		}
		h.raw[0].wires = nil
	}
}

func testAdmission(h *receiveHarness, nonce byte, epoch int64) []byte {
	return h.peers[0].secrets.Admission([24]byte{nonce}, uint64(epoch/30), make([]byte, 20))
}

func TestAdmissionReplayAndPendingReplacement(t *testing.T) {
	h := newReceiveHarness(t)
	b, p := h.binds[1], h.peers[1]
	a := testAdmission(h, 1, 1800000001)
	b.receive(a, h.endpoint[1], 1800000001, h.now)
	old := p.pending
	if old == nil {
		t.Fatal("original admission not accepted")
	}
	h.raw[1].wires = nil
	other, _ := b.ParseEndpoint("127.0.0.1:999")
	b.receive(a, other, 1800000001, h.now)
	if len(h.raw[1].wires) != 0 || p.pending != old || len(b.endpoints) != 1 {
		t.Fatal("replay changed pending state or caused a reply")
	}
	e, fresh, err := StartClient(h.peers[0].secrets, h.binds[0].config, 1500, 1800000001, 0, h.now, h.binds[0].rng)
	if err != nil {
		t.Fatal(err)
	}
	h.peers[0].client, h.peers[0].candidate = e, h.endpoint[0]
	b.receive(fresh, h.endpoint[1], 1800000001, h.now)
	if p.pending == old || old.secrets.admission != [32]byte{} {
		t.Fatal("fresh admission did not replace and clear stale pending exchange")
	}
	for _, sender := range []int{1, 0, 1} {
		h.flight(t, sender)
	}
	if h.peers[0].session == nil || p.session == nil {
		t.Fatal("replacement exchange did not complete")
	}
}

func TestCommittedReadySurvivesNewAdmission(t *testing.T) {
	h := newReceiveHarness(t)
	h.establish(t)
	b, p := h.binds[1], h.peers[1]
	committed := p.committed
	other, _ := b.ParseEndpoint("127.0.0.1:999")
	b.receive(testAdmission(h, 7, 1800000001), other, 1800000001, h.now)
	if p.pending == nil || p.committed != committed {
		t.Fatal("new admission discarded committed exchange")
	}
	h.raw[1].wires = nil
	b.receive(committed.finish, h.endpoint[1], 1800000001, h.now)
	if len(h.raw[1].wires) != 1 || !bytes.Equal(h.raw[1].wires[0], committed.ready) || p.pending == nil {
		t.Fatal("lost READY could not be retransmitted while new exchange is pending")
	}
}

func TestAdmissionRetransmissionBoundAndByteBudget(t *testing.T) {
	h := newReceiveHarness(t)
	b := h.binds[1]
	a := testAdmission(h, 1, 1800000001)
	for i := 0; i < 12; i++ {
		h.now = time.Duration(1+i%5*2) * time.Second
		b.receive(a, h.endpoint[1], 1800000001, h.now)
		if i == 4 && len(h.raw[1].wires) != int(b.config.Establishment.MaxAttempts) {
			t.Fatal("cached HELLO retries missing")
		}
	}
	if len(h.raw[1].wires) != 5 {
		t.Fatal("unbounded HELLO retransmission", len(h.raw[1].wires))
	}
	for _, wire := range h.raw[1].wires {
		if len(wire) > len(a) {
			t.Fatal("HELLO amplification")
		}
	}
}

func TestReplayCacheFullExpiryAndRateLimitRetry(t *testing.T) {
	h := newReceiveHarness(t)
	b, p := h.binds[1], h.peers[1]
	b.config.Admission.ReplayCacheEntries = 8
	p.rate = tokenBucket{initialized: true, at: h.now}
	a := testAdmission(h, 1, 1800000001)
	b.receive(a, h.endpoint[1], 1800000001, h.now)
	if len(p.admissions) != 0 || b.global.initialized {
		t.Fatal("rate-rejected admission recorded or global limit spent")
	}
	h.now += time.Second
	for nonce := byte(1); nonce <= 8; nonce++ {
		b.receive(testAdmission(h, nonce, 1800000001), h.endpoint[1], 1800000001, h.now)
		h.now += time.Second
	}
	if len(p.admissions) != 8 {
		t.Fatal("cache did not fill", len(p.admissions))
	}
	h.raw[1].wires = nil
	b.receive(testAdmission(h, 9, 1800000001), h.endpoint[1], 1800000001, h.now)
	if len(p.admissions) != 8 || len(h.raw[1].wires) != 0 {
		t.Fatal("full replay cache evicted a live nonce or accepted a new one")
	}
	b.receive(testAdmission(h, 9, 1800000061), h.endpoint[1], 1800000061, h.now)
	if len(p.admissions) != 1 || len(h.raw[1].wires) != 1 || b.StateUsed() != h.baseline[1] {
		t.Fatal("cache did not expire or leaked state")
	}
}

func TestStartupBucketAndReplaySurviveReconfiguration(t *testing.T) {
	h := newReceiveHarness(t)
	b, p := h.binds[1], h.peers[1]
	b.startupBucket = 60000000
	b.receive(testAdmission(h, 1, 1800000001), h.endpoint[1], 1800000001, h.now)
	if p.pending != nil || len(p.admissions) != 0 {
		t.Fatal("startup bucket admitted captured pre-restart packet")
	}
	a := testAdmission(h, 2, 1800000031)
	b.receive(a, h.endpoint[1], 1800000031, h.now)
	if p.pending == nil {
		t.Fatal("next bucket not admitted")
	}
	policies := []PeerConfig{p.policy, {Public: [32]byte{41}, PSK: [32]byte{42}}}
	if err := b.Configure(b.local, policies, b.mtu); err != nil {
		t.Fatal(err)
	}
	h.peers[1] = b.peers[p.policy.Public]
	h.baseline[1] = b.StateUsed()
	h.raw[1].wires = nil
	b.receive(a, h.endpoint[1], 1800000031, h.now)
	if len(h.raw[1].wires) != 0 || h.peers[1].pending != nil || b.startupBucket != 60000000 {
		t.Fatal("reconfiguration reset replay/startup protection")
	}
}

func TestRotatingIdentifierClockAndCollisionBounds(t *testing.T) {
	h := newReceiveHarness(t)
	b := h.binds[1]
	for _, epoch := range []int64{1800000001, 1800000031, 1799999971, 1800000301, 1800000001} {
		b.refreshIdentifiers(epoch)
		lo, hi := b.bucketRange(epoch)
		if len(b.identifiers) != 3 || b.StateUsed() != h.baseline[1] {
			t.Fatal("RID table exceeds fixed budget")
		}
		for bucket := lo; bucket <= hi; bucket++ {
			id := h.peers[1].secrets.rotatingIdentifier(bucket)
			if len(b.identifiers[id]) != 1 || b.identifiers[id][0].bucket != bucket {
				t.Fatal("clock step left stale or missing identifier")
			}
		}
	}
	id := h.peers[1].secrets.rotatingIdentifier(60000000)
	delete(b.identifiers, id)
	for i := 0; i < 3; i++ {
		b.addIdentifier(id, admissionCandidate{&runtimePeer{}, 60000000})
	}
	b.addIdentifier(id, admissionCandidate{h.peers[1], 60000000})
	b.addIdentifier(id, admissionCandidate{&runtimePeer{}, 60000000})
	if len(b.identifiers[id]) != 4 {
		t.Fatal("collision chain exceeded four candidates")
	}
	b.receive(testAdmission(h, 1, 1800000001), h.endpoint[1], 1800000001, h.now)
	if h.peers[1].pending == nil {
		t.Fatal("valid fourth colliding candidate not tried")
	}
}

func TestAdmissionLookupAndCacheBudgetRefusedBeforeMutation(t *testing.T) {
	h := newReceiveHarness(t)
	b := h.binds[1]
	before := b.StateUsed()
	policies := make([]PeerConfig, 512)
	for i := range policies {
		policies[i] = PeerConfig{Public: [32]byte{byte(i), byte(i >> 8), 1}, PSK: [32]byte{byte(i), byte(i >> 8), 2}}
	}
	b.config.Admission.ReplayCacheEntries = 4096
	b.config.Admission.ClockSkewSeconds = 300
	if err := b.Configure(b.local, policies, b.mtu); err != ErrBudget {
		t.Fatal("unfunded cache/RID allocation not refused", err)
	}
	if b.StateUsed() != before || len(b.peers) != 1 || len(b.identifiers) != 0 {
		t.Fatal("budget failure mutated configured peer state")
	}
}

func TestAdmissionAndEncryptedFlightSizeBounds(t *testing.T) {
	h := newReceiveHarness(t)
	b := h.binds[1]
	for _, padding := range []int{0, 19, 385} {
		a := h.peers[0].secrets.Admission([24]byte{byte(padding)}, 60000000, make([]byte, padding))
		b.receive(a, h.endpoint[1], 1800000001, h.now)
		if len(h.raw[1].wires) != 0 || h.peers[1].pending != nil {
			t.Fatal("accepted out-of-range admission", len(a))
		}
	}
	for _, admissionPadding := range []int64{20, 384} {
		for _, finishPadding := range []int64{0, 384} {
			for _, highHelloPadding := range []bool{false, true} {
				for _, highReadyPadding := range []bool{false, true} {
					t.Run(fmt.Sprintf("%d/%d/%t/%t", admissionPadding, finishPadding, highHelloPadding, highReadyPadding), func(t *testing.T) {
						cfg := testConfig("client")
						cfg.Establishment.PaddingMinBytes, cfg.Establishment.PaddingMaxBytes = admissionPadding, admissionPadding
						client, a, err := StartClient(h.peers[0].secrets, cfg, 1500, 1800000001, 0, 0, bytes.NewReader(make([]byte, 2048)))
						if err != nil {
							t.Fatal(err)
						}
						choice := func(max int, high bool) []byte {
							if max == 0 {
								return nil
							}
							n := 0
							if high {
								n = max
							}
							if max > 255 {
								return []byte{byte(n >> 8), byte(n)}
							}
							return []byte{byte(n)}
						}
						server, hello, err := AcceptClient(h.peers[0].secrets, testConfig("server"), 1500, a, 1800000001, 0, bytes.NewReader(join(make([]byte, 24), choice(len(a)-92, highHelloPadding), make([]byte, 512))))
						wantHello := 92
						if highHelloPadding {
							wantHello = len(a)
						}
						if err != nil || len(hello) != wantHello {
							t.Fatal("HELLO bounds", len(hello), wantHello, err)
						}
						client.config.Establishment.PaddingMinBytes, client.config.Establishment.PaddingMaxBytes = finishPadding, max(20, finishPadding)
						finish, err := client.ReceiveHello(hello, time.Second, bytes.NewReader(make([]byte, 2048)))
						if err != nil || len(finish) != 124+int(finishPadding) {
							t.Fatal("FINISH bounds", len(finish), err)
						}
						session, ready, err := server.ReceiveFinish(finish, 2*time.Second, bytes.NewReader(join(choice(len(finish)-72, highReadyPadding), make([]byte, 536))))
						wantReady := 72
						if highReadyPadding {
							wantReady = len(finish)
						}
						if err != nil || len(ready) != wantReady || len(ready) > 508 {
							t.Fatal("READY bounds", len(ready), wantReady, err)
						}
						defer session.clear()
						other, err := client.ReceiveReady(ready, 3*time.Second)
						if err != nil {
							t.Fatal(err)
						}
						other.clear()
					})
				}
			}
		}
	}
}

func TestPaddedHandshakeRecoversEveryLostFlight(t *testing.T) {
	for lost := 0; lost < 4; lost++ {
		t.Run(fmt.Sprint(lost), func(t *testing.T) {
			h := newReceiveHarness(t)
			h.binds[0].start(h.peers[0], 1800000001, h.now)
			clientBytes, serverBytes, clientPackets, serverPackets := 0, 0, 0, 0
			for flight, sender := range []int{0, 1, 0, 1} {
				if len(h.raw[sender].wires) != 1 {
					t.Fatal("missing flight", flight)
				}
				wire := bytes.Clone(h.raw[sender].wires[0])
				if flight == lost {
					h.raw[sender].wires = nil
					if sender == 1 {
						serverBytes += len(wire)
						serverPackets++
					}
					h.now += 2 * time.Second
					h.binds[0].tick(1800000000+int64(h.now/time.Second), h.now)
					if sender == 1 {
						request := h.raw[0].wires[0]
						clientBytes += len(request)
						clientPackets++
						h.flight(t, 0)
					}
					if !bytes.Equal(h.raw[sender].wires[0], wire) {
						t.Fatal("retry did not preserve exact authenticated bytes")
					}
				}
				if sender == 0 {
					clientBytes += len(wire)
					clientPackets++
				} else {
					serverBytes += len(wire)
					serverPackets++
				}
				h.flight(t, sender)
			}
			if h.peers[0].session == nil || h.peers[1].session == nil || serverBytes > clientBytes || serverPackets > clientPackets {
				t.Fatal("loss recovery failed or handshake amplified traffic", clientBytes, serverBytes, clientPackets, serverPackets)
			}
		})
	}
}

func TestCommittedReadyRetransmissionLimit(t *testing.T) {
	h := newReceiveHarness(t)
	h.establish(t)
	p := h.peers[1]
	for range 20 {
		h.binds[1].receive(p.committed.finish, h.endpoint[1], 1800000001, h.now)
	}
	if len(h.raw[1].wires) != int(h.binds[1].config.Establishment.MaxAttempts)-1 {
		t.Fatal("unbounded READY retransmissions", len(h.raw[1].wires))
	}
}

func TestHandshakePaddingContentsAndAuthentication(t *testing.T) {
	h := newReceiveHarness(t)
	cfg := testConfig("client")
	cfg.Establishment.PaddingMinBytes, cfg.Establishment.PaddingMaxBytes = 64, 64
	s := h.peers[0].secrets
	client, admission, err := StartClient(s, cfg, 1500, 1800000001, 0, 0, bytes.NewReader(bytes.Repeat([]byte{0xa5}, 1024)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(admission[72:], bytes.Repeat([]byte{0xa5}, 64)) {
		t.Fatal("unencrypted admission padding did not use supplied randomness")
	}
	server, hello, err := AcceptClient(s, testConfig("server"), 1500, admission, 1800000001, 0, bytes.NewReader(join(make([]byte, 24), []byte{16})))
	if err != nil {
		t.Fatal(err)
	}
	finish, err := client.ReceiveHello(hello, time.Second, bytes.NewReader(bytes.Repeat([]byte{0xa7}, 24)))
	if err != nil {
		t.Fatal(err)
	}
	session, ready, err := server.ReceiveFinish(finish, 2*time.Second, bytes.NewReader(join([]byte{16}, make([]byte, 24))))
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	for _, flight := range []struct {
		wire, aad []byte
		key       [32]byte
		padding   []byte
	}{
		{hello, s.ConfirmationAAD(client.confirmation, ServerHello), client.confirmation.server, make([]byte, 16)},
		{finish, s.ConfirmationAAD(client.confirmation, ClientFinish), client.confirmation.client, make([]byte, 64)},
		{ready, client.keys.AAD(1), client.keys.server, make([]byte, 16)},
	} {
		f, err := Open(flight.key, flight.wire, flight.aad)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := encodeFrame(f)
		if err != nil || !bytes.Equal(plain[16+len(f.Payload):], flight.padding) {
			t.Fatal("encrypted handshake padding was not zero-filled", f.Kind, err)
		}
		plain[len(plain)-1] = 1
		if _, err := decodeFrame(plain); err == nil {
			t.Fatal("accepted nonzero frame padding", f.Kind)
		}
		bad := bytes.Clone(flight.wire)
		bad[len(bad)-17] ^= 1
		if _, err := Open(flight.key, bad, flight.aad); err == nil {
			t.Fatal("accepted altered encrypted padding", f.Kind)
		}
	}
	if _, err := client.ReceiveReady(ready, 3*time.Second); err != nil {
		t.Fatal(err)
	}
}
