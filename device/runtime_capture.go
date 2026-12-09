//go:build goboguard_diagnostics

package device

import (
	"fmt"
	"golang.zx2c4.com/wireguard/internal/keyexchange"
)

func (d *Device) capture(stage string, packet []byte, peer *Peer) {
	if d.recorder == nil {
		return
	}
	var f map[string]any
	if peer != nil {
		f = map[string]any{"peer_hex": fmt.Sprintf("%x", peer.handshake.remoteStatic)}
	}
	d.recorder.Record(stage, f, packet)
}
func (d *Device) captureTUNWrite(bufs [][]byte, offset, n int, err error) {
	if d.recorder == nil {
		return
	}
	for i, b := range bufs {
		f := map[string]any{"written": i < n, "write_count": n}
		if err != nil {
			f["error"] = err.Error()
		}
		d.recorder.Record("tun.tx", f, b[offset:])
	}
}
func (p *Peer) captureKeys(send, recv [32]byte, initiator bool) {
	if p.device.recorder == nil {
		return
	}
	p.device.recorder.Record("inner.keys", map[string]any{
		"exchange": keyexchange.Name, "peer_hex": fmt.Sprintf("%x", p.handshake.remoteStatic),
		"tx_key_hex": fmt.Sprintf("%x", send), "rx_key_hex": fmt.Sprintf("%x", recv),
		"local_index": p.handshake.localIndex, "remote_index": p.handshake.remoteIndex, "initiator": initiator,
		"chain_key_hex": fmt.Sprintf("%x", p.handshake.chainKey), "transcript_hex": fmt.Sprintf("%x", p.handshake.hash),
	}, nil)
}
