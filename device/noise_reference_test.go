//go:build go1.24

package device

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"encoding/binary"
	stdhash "hash"
	"testing"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.zx2c4.com/wireguard/internal/keyexchange"
)

// This responder uses raw wire offsets, its own key schedule and Go ML-KEM.
// It checks agreement independently of the production responder and its KDF helpers.
func TestIndependentHandshakeTranscript(t *testing.T) {
	a, b := randDevice(t), randDevice(t)
	defer a.Close()
	defer b.Close()
	peer, err := a.NewPeer(b.staticIdentity.publicKey)
	assertNil(t, err)
	peer.Start()
	peer.handshake.presharedKey[0] = 9
	init, err := a.CreateMessageInitiation(peer)
	assertNil(t, err)
	packet := make([]byte, MessageInitiationSize)
	assertNil(t, init.marshal(packet))
	construction, identifier := "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s", "WireGuard v1 zx2c4 Jason@zx2c4.com"
	response := make([]byte, 92)
	binary.LittleEndian.PutUint32(response, 2)
	if keyexchange.Hybrid {
		construction, identifier = "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s", "Goboguard v2"
		response = make([]byte, 1196)
		binary.LittleEndian.PutUint32(response, 6)
	}
	ck := blake2s.Sum256([]byte(construction))
	hash := ck
	mix := func(data []byte) { hash = blake2s.Sum256(append(append([]byte{}, hash[:]...), data...)) }
	// Local HKDF implementation avoids production KDF/mix helpers.
	kdf := func(input []byte) (first, second, third [32]byte) {
		prf := func(key, data []byte) [32]byte {
			h := hmac.New(func() stdhash.Hash { h, _ := blake2s.New256(nil); return h }, key)
			h.Write(data)
			var out [32]byte
			copy(out[:], h.Sum(nil))
			return out
		}
		secret := prf(ck[:], input)
		first = prf(secret[:], []byte{1})
		second = prf(secret[:], append(append([]byte{}, first[:]...), 2))
		third = prf(secret[:], append(append([]byte{}, second[:]...), 3))
		return
	}
	mixKey := func(data []byte) [32]byte { var key [32]byte; ck, key, _ = kdf(data); return key }
	dh := func(private *ecdh.PrivateKey, raw []byte) []byte {
		public, err := ecdh.X25519().NewPublicKey(raw)
		assertNil(t, err)
		secret, err := private.ECDH(public)
		assertNil(t, err)
		return secret
	}
	crypt := func(key [32]byte, counter byte, data []byte, encrypt bool) []byte {
		aead, err := chacha20poly1305.New(key[:])
		assertNil(t, err)
		var nonce [12]byte
		nonce[4] = counter
		if encrypt {
			return aead.Seal(nil, nonce[:], data, hash[:])
		}
		plain, err := aead.Open(nil, nonce[:], data, hash[:])
		assertNil(t, err)
		return plain
	}
	static, err := ecdh.X25519().NewPrivateKey(b.staticIdentity.privateKey[:])
	assertNil(t, err)
	ephemeral, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{42}, 32))
	assertNil(t, err)
	mix([]byte(identifier))
	mix(static.PublicKey().Bytes())
	if keyexchange.Hybrid {
		mix(append([]byte("initiator-header\x00"), packet[:8]...))
	}
	mixKey(packet[8:40])
	mix(packet[8:40])
	key := mixKey(dh(static, packet[8:40]))
	offset, staticNonce := 40, byte(0)
	var kemPublic *mlkem.EncapsulationKey768
	if keyexchange.Hybrid {
		plain := crypt(key, 0, packet[40:1240], false)
		kemPublic, err = mlkem.NewEncapsulationKey768(plain)
		assertNil(t, err)
		mix(packet[40:1240])
		offset, staticNonce = 1240, 1
	}
	public := crypt(key, staticNonce, packet[offset:offset+48], false)
	if !bytes.Equal(public, a.staticIdentity.publicKey[:]) {
		t.Fatal("wrong authenticated initiator")
	}
	mix(packet[offset : offset+48])
	offset += 48
	key = mixKey(dh(static, public))
	crypt(key, 0, packet[offset:offset+28], false)
	mix(packet[offset : offset+28])
	binary.LittleEndian.PutUint32(response[4:], 999)
	copy(response[8:12], packet[4:8])
	if keyexchange.Hybrid {
		mix(append([]byte("responder-header\x00"), response[:12]...))
	}
	copy(response[12:44], ephemeral.PublicKey().Bytes())
	mix(response[12:44])
	mixKey(response[12:44])
	key = mixKey(dh(ephemeral, packet[8:40]))
	offset = 44
	if keyexchange.Hybrid {
		secret, ciphertext := kemPublic.Encapsulate()
		copy(response[44:1148], crypt(key, 0, ciphertext, true))
		mix(response[44:1148])
		mixKey(secret)
		offset = 1148
	}
	mixKey(dh(ephemeral, public))
	var tau [32]byte
	ck, tau, key = kdf(peer.handshake.presharedKey[:])
	mix(tau[:])
	copy(response[offset:offset+16], crypt(key, 0, nil, true))
	mix(response[offset : offset+16])
	wantSend, wantReceive, _ := kdf(nil)
	var answer MessageResponse
	assertNil(t, answer.unmarshal(response))
	if a.ConsumeMessageResponse(&answer) != peer {
		t.Fatal("independent response rejected")
	}
	if hash != peer.handshake.hash || ck != peer.handshake.chainKey {
		t.Fatal("transcript or chaining key differs")
	}
	assertNil(t, peer.BeginSymmetricSession())
	var nonce [12]byte
	for _, pair := range []struct {
		key     [32]byte
		encrypt func([]byte, []byte, []byte, []byte) []byte
	}{{wantSend, peer.keypairs.current.send.Seal}, {wantReceive, peer.keypairs.current.receive.Seal}} {
		aead, err := chacha20poly1305.New(pair.key[:])
		assertNil(t, err)
		if !bytes.Equal(aead.Seal(nil, nonce[:], []byte("reference"), nil), pair.encrypt(nil, nonce[:], []byte("reference"), nil)) {
			t.Fatal("traffic key differs")
		}
	}
}
