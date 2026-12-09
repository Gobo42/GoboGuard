/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/poly1305"
	"golang.zx2c4.com/wireguard/internal/keyexchange"

	"golang.zx2c4.com/wireguard/tai64n"
)

type handshakeState int

const (
	handshakeZeroed = handshakeState(iota)
	handshakeInitiationCreated
	handshakeInitiationConsumed
	handshakeResponseCreated
	handshakeResponseConsumed
)

func (hs handshakeState) String() string {
	switch hs {
	case handshakeZeroed:
		return "handshakeZeroed"
	case handshakeInitiationCreated:
		return "handshakeInitiationCreated"
	case handshakeInitiationConsumed:
		return "handshakeInitiationConsumed"
	case handshakeResponseCreated:
		return "handshakeResponseCreated"
	case handshakeResponseConsumed:
		return "handshakeResponseConsumed"
	default:
		return fmt.Sprintf("Handshake(UNKNOWN:%d)", int(hs))
	}
}

const (
	NoiseConstruction = keyexchange.Construction
	WGIdentifier      = keyexchange.Identifier
	WGLabelMAC1       = "mac1----"
	WGLabelCookie     = "cookie--"
)

const (
	MessageInitiationType  = keyexchange.InitiationType
	MessageResponseType    = keyexchange.ResponseType
	MessageCookieReplyType = 3
	MessageTransportType   = 4
)

const (
	MessageInitiationSize      = 148 + keyexchange.PublicFieldSize             // selected initiation wire size
	MessageResponseSize        = 92 + keyexchange.CiphertextFieldSize          // selected response wire size
	MessageCookieReplySize     = 64                                            // size of cookie reply message
	MessageTransportHeaderSize = 16                                            // size of data preceding content in transport message
	MessageTransportSize       = MessageTransportHeaderSize + poly1305.TagSize // size of empty transport
	MessageKeepaliveSize       = MessageTransportSize                          // size of keepalive
	MessageHandshakeSize       = MessageInitiationSize                         // size of largest handshake related message
)

const (
	MessageTransportOffsetReceiver = 4
	MessageTransportOffsetCounter  = 8
	MessageTransportOffsetContent  = 16
)

/* Type is an 8-bit field, followed by 3 nul bytes,
 * by marshalling the messages in little-endian byteorder
 * we can treat these as a 32-bit unsigned int (for now)
 *
 */

type MessageInitiation struct {
	Type      uint32
	Sender    uint32
	Ephemeral NoisePublicKey
	KEMPublic [keyexchange.PublicFieldSize]byte
	Static    [NoisePublicKeySize + poly1305.TagSize]byte
	Timestamp [tai64n.TimestampSize + poly1305.TagSize]byte
	MAC1      [blake2s.Size128]byte
	MAC2      [blake2s.Size128]byte
}

type MessageResponse struct {
	Type          uint32
	Sender        uint32
	Receiver      uint32
	Ephemeral     NoisePublicKey
	KEMCiphertext [keyexchange.CiphertextFieldSize]byte
	Empty         [poly1305.TagSize]byte
	MAC1          [blake2s.Size128]byte
	MAC2          [blake2s.Size128]byte
}

type MessageTransport struct {
	Type     uint32
	Receiver uint32
	Counter  uint64
	Content  []byte
}

type MessageCookieReply struct {
	Type     uint32
	Receiver uint32
	Nonce    [chacha20poly1305.NonceSizeX]byte
	Cookie   [blake2s.Size128 + poly1305.TagSize]byte
}

var errMessageLengthMismatch = errors.New("message length mismatch")

func (msg *MessageInitiation) unmarshal(b []byte) error {
	if len(b) != MessageInitiationSize {
		return errMessageLengthMismatch
	}

	msg.Type = binary.LittleEndian.Uint32(b)
	msg.Sender = binary.LittleEndian.Uint32(b[4:])
	copy(msg.Ephemeral[:], b[8:])
	offset := 8 + len(msg.Ephemeral)
	offset += copy(msg.KEMPublic[:], b[offset:])
	offset += copy(msg.Static[:], b[offset:])
	offset += copy(msg.Timestamp[:], b[offset:])
	offset += copy(msg.MAC1[:], b[offset:])
	copy(msg.MAC2[:], b[offset:])

	return nil
}

func (msg *MessageInitiation) marshal(b []byte) error {
	if len(b) != MessageInitiationSize {
		return errMessageLengthMismatch
	}

	binary.LittleEndian.PutUint32(b, msg.Type)
	binary.LittleEndian.PutUint32(b[4:], msg.Sender)
	copy(b[8:], msg.Ephemeral[:])
	offset := 8 + len(msg.Ephemeral)
	offset += copy(b[offset:], msg.KEMPublic[:])
	offset += copy(b[offset:], msg.Static[:])
	offset += copy(b[offset:], msg.Timestamp[:])
	offset += copy(b[offset:], msg.MAC1[:])
	copy(b[offset:], msg.MAC2[:])

	return nil
}

func (msg *MessageResponse) unmarshal(b []byte) error {
	if len(b) != MessageResponseSize {
		return errMessageLengthMismatch
	}

	msg.Type = binary.LittleEndian.Uint32(b)
	msg.Sender = binary.LittleEndian.Uint32(b[4:])
	msg.Receiver = binary.LittleEndian.Uint32(b[8:])
	copy(msg.Ephemeral[:], b[12:])
	offset := 12 + len(msg.Ephemeral)
	offset += copy(msg.KEMCiphertext[:], b[offset:])
	offset += copy(msg.Empty[:], b[offset:])
	offset += copy(msg.MAC1[:], b[offset:])
	copy(msg.MAC2[:], b[offset:])

	return nil
}

func (msg *MessageResponse) marshal(b []byte) error {
	if len(b) != MessageResponseSize {
		return errMessageLengthMismatch
	}

	binary.LittleEndian.PutUint32(b, msg.Type)
	binary.LittleEndian.PutUint32(b[4:], msg.Sender)
	binary.LittleEndian.PutUint32(b[8:], msg.Receiver)
	copy(b[12:], msg.Ephemeral[:])
	offset := 12 + len(msg.Ephemeral)
	offset += copy(b[offset:], msg.KEMCiphertext[:])
	offset += copy(b[offset:], msg.Empty[:])
	offset += copy(b[offset:], msg.MAC1[:])
	copy(b[offset:], msg.MAC2[:])

	return nil
}

func (msg *MessageCookieReply) unmarshal(b []byte) error {
	if len(b) != MessageCookieReplySize {
		return errMessageLengthMismatch
	}

	msg.Type = binary.LittleEndian.Uint32(b)
	msg.Receiver = binary.LittleEndian.Uint32(b[4:])
	copy(msg.Nonce[:], b[8:])
	copy(msg.Cookie[:], b[8+len(msg.Nonce):])

	return nil
}

func (msg *MessageCookieReply) marshal(b []byte) error {
	if len(b) != MessageCookieReplySize {
		return errMessageLengthMismatch
	}

	binary.LittleEndian.PutUint32(b, msg.Type)
	binary.LittleEndian.PutUint32(b[4:], msg.Receiver)
	copy(b[8:], msg.Nonce[:])
	copy(b[8+len(msg.Nonce):], msg.Cookie[:])

	return nil
}

type Handshake struct {
	state                     handshakeState
	mutex                     sync.RWMutex
	hash                      [blake2s.Size]byte // hash value
	chainKey                  [blake2s.Size]byte // chain key
	presharedKey              NoisePresharedKey  // psk
	localEphemeral            NoisePrivateKey    // ephemeral secret key
	localKEM                  *keyexchange.Key
	remoteKEM                 [keyexchange.PublicKeySize]byte
	localIndex                uint32                   // used to clear hash-table
	remoteIndex               uint32                   // index for sending
	remoteStatic              NoisePublicKey           // long term key
	remoteEphemeral           NoisePublicKey           // ephemeral public key
	precomputedStaticStatic   [NoisePublicKeySize]byte // precomputed shared secret
	lastTimestamp             tai64n.Timestamp
	lastInitiationConsumption time.Time
	lastSentHandshake         time.Time
}

var (
	InitialChainKey [blake2s.Size]byte
	InitialHash     [blake2s.Size]byte
	ZeroNonce       [chacha20poly1305.NonceSize]byte
)

func mixKey(dst, c *[blake2s.Size]byte, data []byte) {
	KDF1(dst, c[:], data)
}

func mixHash(dst, h *[blake2s.Size]byte, data []byte) {
	hash, _ := blake2s.New256(nil)
	hash.Write(h[:])
	hash.Write(data)
	hash.Sum(dst[:0])
	hash.Reset()
}

func (h *Handshake) Clear() {
	h.localKEM.Close()
	h.localKEM = nil
	clear(h.remoteKEM[:])
	setZero(h.localEphemeral[:])
	setZero(h.remoteEphemeral[:])
	setZero(h.chainKey[:])
	setZero(h.hash[:])
	h.localIndex = 0
	h.state = handshakeZeroed
}

func (h *Handshake) mixHash(data []byte) {
	mixHash(&h.hash, &h.hash, data)
}

func (h *Handshake) mixKey(data []byte) {
	mixKey(&h.chainKey, &h.chainKey, data)
}

/* Do basic precomputations
 */
func init() {
	InitialChainKey = blake2s.Sum256([]byte(NoiseConstruction))
	mixHash(&InitialHash, &InitialChainKey, []byte(WGIdentifier))
}

func (device *Device) CreateMessageInitiation(peer *Peer) (*MessageInitiation, error) {
	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	if keyexchange.Hybrid {
		if !peer.isRunning.Load() {
			return nil, errors.New("cannot initiate hybrid handshake on a stopped peer")
		}
		device.indexTable.Delete(handshake.localIndex)
		handshake.Clear()
		defer func() {
			if handshake.state != handshakeInitiationCreated {
				device.indexTable.Delete(handshake.localIndex)
				handshake.Clear()
			}
		}()
	}

	// create ephemeral key
	var err error
	handshake.hash = InitialHash
	handshake.chainKey = InitialChainKey
	handshake.localEphemeral, err = newPrivateKey()
	if err != nil {
		return nil, err
	}

	handshake.mixHash(handshake.remoteStatic[:])

	msg := MessageInitiation{
		Type:      MessageInitiationType,
		Ephemeral: handshake.localEphemeral.publicKey(),
	}
	if keyexchange.Hybrid {
		msg.Sender, err = device.indexTable.NewIndexForHandshake(peer, handshake)
		if err != nil {
			return nil, err
		}
		handshake.localIndex = msg.Sender
		mixInitiationHeader(&handshake.hash, &msg)
	}

	handshake.mixKey(msg.Ephemeral[:])
	handshake.mixHash(msg.Ephemeral[:])

	// encrypt static key
	ss, err := handshake.localEphemeral.sharedSecret(handshake.remoteStatic)
	defer func() { setZero(ss[:]) }()
	if err != nil {
		return nil, err
	}
	var key [chacha20poly1305.KeySize]byte
	defer setZero(key[:])
	KDF2(
		&handshake.chainKey,
		&key,
		handshake.chainKey[:],
		ss[:],
	)
	aead, _ := chacha20poly1305.New(key[:])
	staticNonce := ZeroNonce
	if keyexchange.Hybrid {
		var public []byte
		handshake.localKEM, public, err = keyexchange.Generate()
		if err != nil {
			return nil, err
		}
		aead.Seal(msg.KEMPublic[:0], ZeroNonce[:], public, handshake.hash[:])
		handshake.mixHash(msg.KEMPublic[:])
		staticNonce[4] = 1
	}
	aead.Seal(msg.Static[:0], staticNonce[:], device.staticIdentity.publicKey[:], handshake.hash[:])
	handshake.mixHash(msg.Static[:])

	// encrypt timestamp
	if isZero(handshake.precomputedStaticStatic[:]) {
		return nil, errInvalidPublicKey
	}
	KDF2(
		&handshake.chainKey,
		&key,
		handshake.chainKey[:],
		handshake.precomputedStaticStatic[:],
	)
	timestamp := tai64n.Now()
	aead, _ = chacha20poly1305.New(key[:])
	aead.Seal(msg.Timestamp[:0], ZeroNonce[:], timestamp[:], handshake.hash[:])

	// assign index
	if !keyexchange.Hybrid {
		device.indexTable.Delete(handshake.localIndex)
		msg.Sender, err = device.indexTable.NewIndexForHandshake(peer, handshake)
		if err != nil {
			return nil, err
		}
		handshake.localIndex = msg.Sender
	}

	handshake.mixHash(msg.Timestamp[:])
	handshake.state = handshakeInitiationCreated
	return &msg, nil
}

func (device *Device) ConsumeMessageInitiation(msg *MessageInitiation) *Peer {
	return device.consumeMessageInitiation(msg, nil)
}

func (device *Device) consumeMessageInitiation(msg *MessageInitiation, expected *NoisePublicKey) *Peer {
	var (
		hash     [blake2s.Size]byte
		chainKey [blake2s.Size]byte
	)

	if msg.Type != MessageInitiationType {
		return nil
	}

	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	mixHash(&hash, &InitialHash, device.staticIdentity.publicKey[:])
	if keyexchange.Hybrid {
		mixInitiationHeader(&hash, msg)
	}
	mixHash(&hash, &hash, msg.Ephemeral[:])
	mixKey(&chainKey, &InitialChainKey, msg.Ephemeral[:])

	// decrypt static key
	var peerPK NoisePublicKey
	var key [chacha20poly1305.KeySize]byte
	defer setZero(key[:])
	ss, err := device.staticIdentity.privateKey.sharedSecret(msg.Ephemeral)
	defer func() { setZero(ss[:]) }()
	if err != nil {
		return nil
	}
	KDF2(&chainKey, &key, chainKey[:], ss[:])
	aead, _ := chacha20poly1305.New(key[:])
	var remoteKEM [keyexchange.PublicKeySize]byte
	staticNonce := ZeroNonce
	if keyexchange.Hybrid {
		if _, err := aead.Open(remoteKEM[:0], ZeroNonce[:], msg.KEMPublic[:], hash[:]); err != nil {
			return nil
		}
		mixHash(&hash, &hash, msg.KEMPublic[:])
		staticNonce[4] = 1
	}
	_, err = aead.Open(peerPK[:0], staticNonce[:], msg.Static[:], hash[:])
	if err != nil {
		return nil
	}
	mixHash(&hash, &hash, msg.Static[:])

	// lookup peer
	if expected != nil && !peerPK.Equals(*expected) {
		return nil
	}

	peer := device.LookupPeer(peerPK)
	if peer == nil || !peer.isRunning.Load() {
		return nil
	}

	handshake := &peer.handshake

	// verify identity

	var timestamp tai64n.Timestamp

	handshake.mutex.RLock()

	if isZero(handshake.precomputedStaticStatic[:]) {
		handshake.mutex.RUnlock()
		return nil
	}
	KDF2(
		&chainKey,
		&key,
		chainKey[:],
		handshake.precomputedStaticStatic[:],
	)
	aead, _ = chacha20poly1305.New(key[:])
	_, err = aead.Open(timestamp[:0], ZeroNonce[:], msg.Timestamp[:], hash[:])
	if err != nil {
		handshake.mutex.RUnlock()
		return nil
	}
	mixHash(&hash, &hash, msg.Timestamp[:])

	// protect against replay & flood

	replay := !timestamp.After(handshake.lastTimestamp)
	flood := time.Since(handshake.lastInitiationConsumption) <= HandshakeInitationRate
	handshake.mutex.RUnlock()
	if replay {
		device.log.Verbosef("%v - ConsumeMessageInitiation: handshake replay @ %v", peer, timestamp)
		return nil
	}
	if flood {
		device.log.Verbosef("%v - ConsumeMessageInitiation: handshake flood", peer)
		return nil
	}

	// update handshake state

	handshake.mutex.Lock()

	if keyexchange.Hybrid {
		if !timestamp.After(handshake.lastTimestamp) || time.Since(handshake.lastInitiationConsumption) <= HandshakeInitationRate {
			handshake.mutex.Unlock()
			return nil
		}
		handshake.localKEM.Close()
		handshake.localKEM = nil
		handshake.remoteKEM = remoteKEM
	}
	handshake.hash = hash
	handshake.chainKey = chainKey
	handshake.remoteIndex = msg.Sender
	handshake.remoteEphemeral = msg.Ephemeral
	if timestamp.After(handshake.lastTimestamp) {
		handshake.lastTimestamp = timestamp
	}
	now := time.Now()
	if now.After(handshake.lastInitiationConsumption) {
		handshake.lastInitiationConsumption = now
	}
	handshake.state = handshakeInitiationConsumed

	handshake.mutex.Unlock()

	setZero(hash[:])
	setZero(chainKey[:])

	return peer
}

func (device *Device) CreateMessageResponse(peer *Peer) (*MessageResponse, error) {
	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	if handshake.state != handshakeInitiationConsumed {
		return nil, errors.New("handshake initiation must be consumed first")
	}
	if keyexchange.Hybrid {
		defer func() {
			if handshake.state != handshakeResponseCreated {
				device.indexTable.Delete(handshake.localIndex)
				handshake.Clear()
			}
		}()
	}

	// assign index

	var err error
	device.indexTable.Delete(handshake.localIndex)
	handshake.localIndex, err = device.indexTable.NewIndexForHandshake(peer, handshake)
	if err != nil {
		return nil, err
	}

	var msg MessageResponse
	msg.Type = MessageResponseType
	msg.Sender = handshake.localIndex
	msg.Receiver = handshake.remoteIndex
	if keyexchange.Hybrid {
		mixResponseHeader(&handshake.hash, &msg)
	}

	// create ephemeral key

	handshake.localEphemeral, err = newPrivateKey()
	if err != nil {
		return nil, err
	}
	msg.Ephemeral = handshake.localEphemeral.publicKey()
	handshake.mixHash(msg.Ephemeral[:])
	handshake.mixKey(msg.Ephemeral[:])

	ss, err := handshake.localEphemeral.sharedSecret(handshake.remoteEphemeral)
	defer func() { setZero(ss[:]) }()
	if err != nil {
		return nil, err
	}
	if keyexchange.Hybrid {
		var cipherKey [32]byte
		KDF2(&handshake.chainKey, &cipherKey, handshake.chainKey[:], ss[:])
		ciphertext, secret, err := keyexchange.Encapsulate(handshake.remoteKEM[:])
		if err != nil {
			clear(cipherKey[:])
			return nil, err
		}
		aead, _ := chacha20poly1305.New(cipherKey[:])
		aead.Seal(msg.KEMCiphertext[:0], ZeroNonce[:], ciphertext, handshake.hash[:])
		handshake.mixHash(msg.KEMCiphertext[:])
		handshake.mixKey(secret[:])
		clear(secret[:])
		clear(cipherKey[:])
		clear(handshake.remoteKEM[:])
	} else {
		handshake.mixKey(ss[:])
	}
	ss, err = handshake.localEphemeral.sharedSecret(handshake.remoteStatic)
	if err != nil {
		return nil, err
	}
	handshake.mixKey(ss[:])

	// add preshared key

	var tau [blake2s.Size]byte
	var key [chacha20poly1305.KeySize]byte
	defer setZero(tau[:])
	defer setZero(key[:])

	KDF3(
		&handshake.chainKey,
		&tau,
		&key,
		handshake.chainKey[:],
		handshake.presharedKey[:],
	)

	handshake.mixHash(tau[:])

	aead, _ := chacha20poly1305.New(key[:])
	aead.Seal(msg.Empty[:0], ZeroNonce[:], nil, handshake.hash[:])
	handshake.mixHash(msg.Empty[:])

	handshake.state = handshakeResponseCreated

	return &msg, nil
}

func (device *Device) ConsumeMessageResponse(msg *MessageResponse) (peer *Peer) {
	if msg.Type != MessageResponseType {
		return nil
	}

	// lookup handshake by receiver

	lookup := device.indexTable.Lookup(msg.Receiver)
	handshake := lookup.handshake
	if handshake == nil {
		return nil
	}

	var (
		hash           [blake2s.Size]byte
		chainKey       [blake2s.Size]byte
		localEphemeral NoisePrivateKey
		localKEM       *keyexchange.Key
	)

	ok := func() bool {
		// lock handshake state

		handshake.mutex.RLock()
		defer handshake.mutex.RUnlock()

		if handshake.state != handshakeInitiationCreated {
			return false
		}

		// lock private key for reading

		device.staticIdentity.RLock()
		defer device.staticIdentity.RUnlock()

		// finish 3-way DH

		hash = handshake.hash
		if keyexchange.Hybrid {
			mixResponseHeader(&hash, msg)
		}
		mixHash(&hash, &hash, msg.Ephemeral[:])
		mixKey(&chainKey, &handshake.chainKey, msg.Ephemeral[:])

		ss, err := handshake.localEphemeral.sharedSecret(msg.Ephemeral)
		if err != nil {
			return false
		}
		if keyexchange.Hybrid {
			var cipherKey [32]byte
			KDF2(&chainKey, &cipherKey, chainKey[:], ss[:])
			aead, _ := chacha20poly1305.New(cipherKey[:])
			clear(cipherKey[:])
			ciphertext, err := aead.Open(nil, ZeroNonce[:], msg.KEMCiphertext[:], hash[:])
			if err != nil {
				clear(ss[:])
				return false
			}
			secret, err := handshake.localKEM.Decapsulate(ciphertext)
			if err != nil {
				clear(ss[:])
				return false
			}
			mixHash(&hash, &hash, msg.KEMCiphertext[:])
			mixKey(&chainKey, &chainKey, secret[:])
			clear(secret[:])
		} else {
			mixKey(&chainKey, &chainKey, ss[:])
		}
		setZero(ss[:])

		ss, err = device.staticIdentity.privateKey.sharedSecret(msg.Ephemeral)
		if err != nil {
			return false
		}
		mixKey(&chainKey, &chainKey, ss[:])
		setZero(ss[:])

		// add preshared key (psk)

		var tau [blake2s.Size]byte
		var key [chacha20poly1305.KeySize]byte
		defer setZero(tau[:])
		defer setZero(key[:])
		KDF3(
			&chainKey,
			&tau,
			&key,
			chainKey[:],
			handshake.presharedKey[:],
		)
		mixHash(&hash, &hash, tau[:])

		// authenticate transcript

		aead, _ := chacha20poly1305.New(key[:])
		_, err = aead.Open(nil, ZeroNonce[:], msg.Empty[:], hash[:])
		if err != nil {
			return false
		}
		mixHash(&hash, &hash, msg.Empty[:])

		// allow unlocking temporarily
		copy(localEphemeral[:], handshake.localEphemeral[:])
		if keyexchange.Hybrid {
			localKEM = handshake.localKEM
		}

		return true
	}()

	if !ok {
		return nil
	}

	// update handshake state

	handshake.mutex.Lock()
	if handshake.state == handshakeInitiationCreated &&
		handshake.localEphemeral.Equals(localEphemeral) &&
		(!keyexchange.Hybrid || handshake.localKEM == localKEM) {
		handshake.hash = hash
		handshake.chainKey = chainKey
		handshake.remoteIndex = msg.Sender
		handshake.state = handshakeResponseConsumed
		peer = lookup.peer
	}

	handshake.mutex.Unlock()

	setZero(hash[:])
	setZero(chainKey[:])
	setZero(localEphemeral[:])

	return
}

/* Derives a new keypair from the current handshake state
 *
 */
func (peer *Peer) BeginSymmetricSession() error {
	device := peer.device
	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	// derive keys

	var isInitiator bool
	var sendKey [chacha20poly1305.KeySize]byte
	var recvKey [chacha20poly1305.KeySize]byte

	if handshake.state == handshakeResponseConsumed {
		KDF2(
			&sendKey,
			&recvKey,
			handshake.chainKey[:],
			nil,
		)
		isInitiator = true
	} else if handshake.state == handshakeResponseCreated {
		KDF2(
			&recvKey,
			&sendKey,
			handshake.chainKey[:],
			nil,
		)
		isInitiator = false
	} else {
		return fmt.Errorf("invalid state for keypair derivation: %v", handshake.state)
	}

	peer.captureKeys(sendKey, recvKey, isInitiator)

	// zero handshake

	handshake.localKEM.Close()
	handshake.localKEM = nil
	clear(handshake.remoteKEM[:])
	setZero(handshake.chainKey[:])
	setZero(handshake.hash[:]) // Doesn't necessarily need to be zeroed. Could be used for something interesting down the line.
	setZero(handshake.localEphemeral[:])
	peer.handshake.state = handshakeZeroed

	// create AEAD instances

	keypair := new(Keypair)
	keypair.send, _ = chacha20poly1305.New(sendKey[:])
	keypair.receive, _ = chacha20poly1305.New(recvKey[:])

	setZero(sendKey[:])
	setZero(recvKey[:])

	keypair.created = time.Now()
	keypair.replayFilter.Reset()
	keypair.isInitiator = isInitiator
	keypair.localIndex = peer.handshake.localIndex
	keypair.remoteIndex = peer.handshake.remoteIndex

	// remap index

	device.indexTable.SwapIndexForKeypair(handshake.localIndex, keypair)
	handshake.localIndex = 0

	// rotate key pairs

	keypairs := &peer.keypairs
	keypairs.Lock()
	defer keypairs.Unlock()

	previous := keypairs.previous
	next := keypairs.next.Load()
	current := keypairs.current

	if isInitiator {
		if next != nil {
			keypairs.next.Store(nil)
			keypairs.previous = next
			device.DeleteKeypair(current)
		} else {
			keypairs.previous = current
		}
		device.DeleteKeypair(previous)
		keypairs.current = keypair
	} else {
		keypairs.next.Store(keypair)
		device.DeleteKeypair(next)
		keypairs.previous = nil
		device.DeleteKeypair(previous)
	}

	return nil
}

func (peer *Peer) ReceivedWithKeypair(receivedKeypair *Keypair) bool {
	keypairs := &peer.keypairs

	if keypairs.next.Load() != receivedKeypair {
		return false
	}
	keypairs.Lock()
	defer keypairs.Unlock()
	if keypairs.next.Load() != receivedKeypair {
		return false
	}
	old := keypairs.previous
	keypairs.previous = keypairs.current
	peer.device.DeleteKeypair(old)
	keypairs.current = keypairs.next.Load()
	keypairs.next.Store(nil)
	return true
}
