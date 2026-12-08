//go:build goboguard_mlkem

package device

import (
	"bytes"
	"golang.zx2c4.com/wireguard/internal/keyexchange"
	"testing"

	"golang.zx2c4.com/wireguard/tai64n"
)

func hybridPair(t *testing.T) (*Device, *Device, *Peer, *Peer) {
	t.Helper()
	a, b := randDevice(t), randDevice(t)
	t.Cleanup(a.Close)
	t.Cleanup(b.Close)
	ap, err := a.NewPeer(b.staticIdentity.publicKey)
	assertNil(t, err)
	bp, err := b.NewPeer(a.staticIdentity.publicKey)
	assertNil(t, err)
	ap.handshake.presharedKey[0] = 9
	bp.handshake.presharedKey[0] = 9
	ap.Start()
	bp.Start()
	return a, b, ap, bp
}

func TestHybridWireAndTampering(t *testing.T) {
	if MessageInitiationType != 5 || MessageResponseType != 6 || MessageInitiationSize != 1348 || MessageResponseSize != 1196 {
		t.Fatal("wrong hybrid wire constants")
	}
	a, b, ap, bp := hybridPair(t)
	init, err := a.CreateMessageInitiation(ap)
	assertNil(t, err)
	packet := make([]byte, 1348)
	assertNil(t, init.marshal(packet))
	var decoded MessageInitiation
	assertNil(t, decoded.unmarshal(packet))
	if decoded != *init {
		t.Fatal("initiation round trip")
	}
	for _, offset := range []int{0, 4, 8, 40, 1240, 1288} {
		bad := append([]byte{}, packet...)
		bad[offset] ^= 1
		if err := decoded.unmarshal(bad); err == nil && b.ConsumeMessageInitiation(&decoded) != nil {
			t.Fatalf("accepted tampering at %d", offset)
		}
	}
	if b.ConsumeMessageInitiation(init) != bp {
		t.Fatal("valid initiation rejected")
	}
	if b.ConsumeMessageInitiation(init) != nil {
		t.Fatal("replay accepted")
	}
	response, err := b.CreateMessageResponse(bp)
	assertNil(t, err)
	actualKey := ap.handshake.localKEM
	wrongKey, _, err := keyexchange.Generate()
	assertNil(t, err)
	ap.handshake.localKEM = wrongKey
	if a.ConsumeMessageResponse(response) != nil {
		t.Fatal("incorrect ML-KEM contribution accepted")
	}
	ap.handshake.localKEM = actualKey
	wrongKey.Close()
	ap.handshake.localEphemeral[16] ^= 1
	if a.ConsumeMessageResponse(response) != nil {
		t.Fatal("incorrect X25519 contribution accepted")
	}
	ap.handshake.localEphemeral[16] ^= 1
	packet = make([]byte, 1196)
	assertNil(t, response.marshal(packet))
	var answer MessageResponse
	assertNil(t, answer.unmarshal(packet))
	if answer != *response {
		t.Fatal("response round trip")
	}
	for _, offset := range []int{0, 4, 8, 12, 44, 1148} {
		bad := append([]byte{}, packet...)
		bad[offset] ^= 1
		if err := answer.unmarshal(bad); err == nil && a.ConsumeMessageResponse(&answer) != nil {
			t.Fatalf("accepted response tampering at %d", offset)
		}
		if ap.handshake.localKEM == nil {
			t.Fatal("invalid response destroyed pending key")
		}
	}
	if a.ConsumeMessageResponse(response) != ap {
		t.Fatal("valid response rejected after invalid replies")
	}
	key := ap.handshake.localKEM
	assertNil(t, ap.BeginSymmetricSession())
	assertNil(t, bp.BeginSymmetricSession())
	if ap.handshake.localKEM != nil {
		t.Fatal("successful exchange retained KEM key")
	}
	if _, err := key.Decapsulate(make([]byte, 1088)); err == nil {
		t.Fatal("closed KEM key accepted")
	}
	if a.ConsumeMessageResponse(response) != nil {
		t.Fatal("response replay accepted")
	}
}

func TestHybridKeyReplacementAndWrongPSK(t *testing.T) {
	a, b, ap, bp := hybridPair(t)
	first, err := a.CreateMessageInitiation(ap)
	assertNil(t, err)
	old := ap.handshake.localKEM
	second, err := a.CreateMessageInitiation(ap)
	assertNil(t, err)
	if old == ap.handshake.localKEM {
		t.Fatal("ephemeral key reused")
	}
	if _, err := old.Decapsulate(make([]byte, 1088)); err == nil {
		t.Fatal("replaced key still live")
	}
	if bytes.Equal(first.KEMPublic[:], second.KEMPublic[:]) {
		t.Fatal("KEM contribution reused")
	}
	if b.ConsumeMessageInitiation(second) == nil {
		t.Fatal("initiation failed")
	}
	response, err := b.CreateMessageResponse(bp)
	assertNil(t, err)
	ap.handshake.presharedKey[0] ^= 1
	if a.ConsumeMessageResponse(response) != nil {
		t.Fatal("wrong PSK accepted")
	}
	ap.handshake.presharedKey[0] ^= 1
	if a.ConsumeMessageResponse(response) == nil {
		t.Fatal("valid response rejected")
	}
	old = ap.handshake.localKEM
	ap.ZeroAndFlushAll()
	if ap.handshake.localKEM != nil {
		t.Fatal("clear retained key")
	}
	if _, err := old.Decapsulate(make([]byte, 1088)); err == nil {
		t.Fatal("clear did not free key")
	}
}

func TestHybridRejectsLegacyLengths(t *testing.T) {
	var init MessageInitiation
	var response MessageResponse
	for _, size := range []int{0, 148, 1347, 1349} {
		if init.unmarshal(make([]byte, size)) == nil {
			t.Fatal("invalid initiation length", size)
		}
	}
	for _, size := range []int{0, 92, 1195, 1197} {
		if response.unmarshal(make([]byte, size)) == nil {
			t.Fatal("invalid response length", size)
		}
	}
	a, b, ap, bp := hybridPair(t)
	first, err := a.CreateMessageInitiation(ap)
	assertNil(t, err)
	if b.ConsumeMessageInitiation(first) == nil {
		t.Fatal("initial exchange")
	}
	old, err := b.CreateMessageResponse(bp)
	assertNil(t, err)
	_, err = a.CreateMessageInitiation(ap)
	assertNil(t, err)
	if a.ConsumeMessageResponse(old) != nil {
		t.Fatal("stale response accepted")
	}
	// Accepted opposite initiation must release a pending local KEM key.
	bp.handshake.lastTimestamp = tai64n.Timestamp{}
	opposite, err := b.CreateMessageInitiation(bp)
	assertNil(t, err)
	key := ap.handshake.localKEM
	if a.ConsumeMessageInitiation(opposite) == nil {
		t.Fatal("opposite initiation rejected")
	}
	if ap.handshake.localKEM != nil {
		t.Fatal("opposite initiation retained local key")
	}
	if _, err := key.Decapsulate(make([]byte, 1088)); err == nil {
		t.Fatal("opposite initiation leaked key")
	}
}

func TestHybridPeerAndDeviceCleanup(t *testing.T) {
	for _, operation := range []string{"expire", "remove", "shutdown"} {
		t.Run(operation, func(t *testing.T) {
			a, _, peer, _ := hybridPair(t)
			_, err := a.CreateMessageInitiation(peer)
			assertNil(t, err)
			key := peer.handshake.localKEM
			switch operation {
			case "expire":
				peer.ExpireCurrentKeypairs()
			case "remove":
				a.RemovePeer(peer.handshake.remoteStatic)
			case "shutdown":
				a.Close()
			}
			if _, err := key.Decapsulate(make([]byte, 1088)); err == nil {
				t.Fatal("KEM private key retained after", operation)
			}
		})
	}
}

func TestHybridPrimitiveAndIdentityFailures(t *testing.T) {
	a, b, peer, remote := hybridPair(t)
	init, err := a.CreateMessageInitiation(peer)
	assertNil(t, err)
	invalid := *init
	invalid.Ephemeral = NoisePublicKey{}
	if b.ConsumeMessageInitiation(&invalid) != nil {
		t.Fatal("low-order X25519 key accepted")
	}
	wrongIdentity := NoisePublicKey{42}
	if b.consumeMessageInitiation(init, &wrongIdentity) != nil {
		t.Fatal("wrong outer peer identity accepted")
	}
	if b.ConsumeMessageInitiation(init) != remote {
		t.Fatal("valid identity rejected")
	}
	for i := range remote.handshake.remoteKEM {
		remote.handshake.remoteKEM[i] = 255
	}
	if _, err := b.CreateMessageResponse(remote); err == nil {
		t.Fatal("ML-KEM encapsulation failure ignored")
	}
	if remote.handshake.state != handshakeZeroed || remote.handshake.localIndex != 0 {
		t.Fatal("failed hybrid responder state retained")
	}
	old := peer.handshake.localKEM
	peer.handshake.remoteStatic = NoisePublicKey{}
	if _, err := a.CreateMessageInitiation(peer); err == nil {
		t.Fatal("X25519 operation failure ignored")
	}
	if peer.handshake.localKEM != nil || peer.handshake.state != handshakeZeroed {
		t.Fatal("failed hybrid initiation retained state")
	}
	if _, err := old.Decapsulate(make([]byte, 1088)); err == nil {
		t.Fatal("failed replacement retained KEM key")
	}
}

func TestHybridStoppedPeerCannotAllocateKey(t *testing.T) {
	a, _, peer, _ := hybridPair(t)
	peer.Stop()
	t.Cleanup(peer.ZeroAndFlushAll)
	if _, err := a.CreateMessageInitiation(peer); err == nil {
		t.Fatal("stopped peer allocated a KEM handshake key")
	}
	if peer.handshake.localKEM != nil {
		t.Fatal("KEM key retained after peer stop")
	}
}
