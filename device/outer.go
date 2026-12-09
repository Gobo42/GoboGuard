// SPDX-License-Identifier: MIT

package device

import (
	"encoding/binary"
	"errors"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/outer"
)

func (device *Device) syncOuterConfig() error {
	if device.outer == nil {
		return nil
	}
	device.staticIdentity.RLock()
	local := [32]byte(device.staticIdentity.publicKey)
	device.staticIdentity.RUnlock()
	device.peers.RLock()
	peers := make([]outer.PeerConfig, 0, len(device.peers.keyMap))
	for key, p := range device.peers.keyMap {
		p.handshake.mutex.RLock()
		psk := [32]byte(p.handshake.presharedKey)
		p.handshake.mutex.RUnlock()
		p.endpoint.Lock()
		ep := p.endpoint.val
		p.endpoint.Unlock()
		peers = append(peers, outer.PeerConfig{Public: [32]byte(key), PSK: psk, Endpoint: ep})
	}
	device.peers.RUnlock()
	return device.outer.Configure(local, peers, int(device.tun.mtu.Load()))
}

func (device *Device) permitOuter(peer *Peer, ep conn.Endpoint, control bool) bool {
	if device.outer == nil {
		return true
	}
	tag, ok := ep.(*outer.PacketEndpoint)
	return ok && peer != nil && device.outer.PermitInner([32]byte(peer.handshake.remoteStatic), tag, control)
}

// sendOuterControl is the only producer of non-IP inner control plaintext.
// It uses the existing inner keypair and nonce space without entering TUN.
func (device *Device) sendOuterControl(public [32]byte, record []byte) error {
	c, err := outer.ParseControl(record)
	if err != nil {
		return err
	}
	value, ok := device.outerPeers.Load(NoisePublicKey(public))
	if !ok {
		return errors.New("control peer removed")
	}
	peer := value.(*Peer)
	if device.isClosed() || !peer.isRunning.Load() {
		return errors.New("control peer stopped")
	}
	kp := peer.keypairs.Current()
	if kp == nil || time.Since(kp.created) >= RejectAfterTime {
		return errors.New("authenticated inner channel unavailable")
	}
	n := kp.sendNonce.Add(1) - 1
	if n >= RejectAfterMessages {
		return errors.New("inner nonce exhausted")
	}
	header := make([]byte, MessageTransportHeaderSize)
	binary.LittleEndian.PutUint32(header, MessageTransportType)
	binary.LittleEndian.PutUint32(header[4:], kp.remoteIndex)
	binary.LittleEndian.PutUint64(header[8:], n)
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], n)
	device.capture("inner.control.tx", record, peer)
	packet := kp.send.Seal(header, nonce[:], record, nil)
	device.capture("inner.tx.control", packet, peer)
	if err := device.outer.SendControl(public, c.SessionID, packet); err != nil {
		return err
	}
	peer.txBytes.Add(uint64(len(packet)))
	peer.timersAnyAuthenticatedPacketTraversal()
	peer.timersAnyAuthenticatedPacketSent()
	return nil
}
