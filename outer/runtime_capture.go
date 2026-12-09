//go:build goboguard_diagnostics

package outer

import (
	"fmt"
	"golang.zx2c4.com/wireguard/conn"
	"time"
)

func (b *Bind) capture(stage string, packet []byte, ep conn.Endpoint, err error) {
	if b.recorder == nil {
		return
	}
	f := map[string]any{"endpoint": endpointString(ep)}
	if err != nil {
		f["error"] = err.Error()
	}
	b.recorder.Record(stage, f, packet)
}
func (b *Bind) captureSecrets(p *runtimePeer) {
	if b.recorder == nil {
		return
	}
	b.recorder.Record("outer.derived", map[string]any{
		"peer_hex": fmt.Sprintf("%x", p.policy.Public), "peer_id_hex": fmt.Sprintf("%x", p.secrets.id),
		"context_hex": fmt.Sprintf("%x", p.secrets.context), "admission_key_hex": fmt.Sprintf("%x", p.secrets.admission),
		"admission_id_key_hex": fmt.Sprintf("%x", p.secrets.idKey), "outer_version": 2,
		"session_base_hex": fmt.Sprintf("%x", p.secrets.base), "profile": b.config.Profile(),
	}, nil)
}
func (b *Bind) captureExchange(e *exchange, bucket uint64) {
	if b.recorder == nil {
		return
	}
	b.recorder.Record("outer.confirmation", map[string]any{
		"bucket": bucket, "admission_hex": fmt.Sprintf("%x", e.admission), "hello_hex": fmt.Sprintf("%x", e.hello), "finish_hex": fmt.Sprintf("%x", e.finish),
		"transcript_hex": fmt.Sprintf("%x", e.confirmation.hash), "server_key_hex": fmt.Sprintf("%x", e.confirmation.server), "client_key_hex": fmt.Sprintf("%x", e.confirmation.client),
		"server_aad_hex": fmt.Sprintf("%x", e.secrets.ConfirmationAAD(e.confirmation, ServerHello)),
		"client_aad_hex": fmt.Sprintf("%x", e.secrets.ConfirmationAAD(e.confirmation, ClientFinish)),
	}, nil)
}
func (b *Bind) captureQueue(p *runtimePeer, packet []byte, accepted bool) {
	if b.recorder == nil {
		return
	}
	b.recorder.Record("outer.queue", map[string]any{"accepted": accepted, "packets": len(p.queue.packets), "bytes": p.queue.bytes}, packet)
}
func (b *Bind) captureReset(p *runtimePeer, now time.Duration, reason string) {
	if b.recorder == nil {
		return
	}
	f := map[string]any{"reason": reason, "boot_ns": int64(now), "queued": len(p.queue.packets), "fudge_s": p.fudge, "active": p.session != nil}
	if p.session != nil {
		f["session_hex"] = fmt.Sprintf("%x", p.session.id)
		f["tx_generation"] = p.session.tx.number
		f["rx_generation"] = p.session.rx.number
	}
	b.recorder.Record("outer.reset", f, nil)
}
func (s *Session) captureKeys(stage string) {
	if s.recorder == nil {
		return
	}
	f := map[string]any{
		"session_hex": fmt.Sprintf("%x", s.id), "direction": s.direction, "transcript_hex": fmt.Sprintf("%x", s.keys.hash),
		"tx_key_hex": fmt.Sprintf("%x", s.tx.key), "rx_key_hex": fmt.Sprintf("%x", s.rx.key),
		"tx_generation": s.tx.number, "rx_generation": s.rx.number, "tx_counter": s.tx.counter,
		"tx_aad_hex": fmt.Sprintf("%x", s.keys.AAD(s.direction)), "rx_aad_hex": fmt.Sprintf("%x", s.keys.AAD(1-s.direction)),
	}
	if s.staged != nil {
		f["staged_rx_key_hex"] = fmt.Sprintf("%x", s.staged.key)
		f["staged_rx_generation"] = s.staged.number
	}
	if s.previous != nil {
		f["previous_rx_key_hex"] = fmt.Sprintf("%x", s.previous.key)
		f["previous_rx_generation"] = s.previous.number
	}
	s.recorder.Record(stage, f, nil)
}
func (s *Session) captureFrame(stage string, f Frame) {
	if s.recorder == nil {
		return
	}
	p, _ := encodeFrame(f)
	s.recorder.Record(stage, map[string]any{"session_hex": fmt.Sprintf("%x", s.id), "kind": f.Kind, "generation": f.Generation, "counter": f.Counter}, p)
}

func (b *Bind) captureAcceptedExchange(p *runtimePeer, e *ServerExchange, wire []byte, epoch int64) {
	if b.recorder == nil {
		return
	}
	bucket, _ := p.secrets.CheckAdmission(wire, epoch, uint32(b.config.Admission.TimeBucketSeconds), uint32(b.config.Admission.ClockSkewSeconds))
	b.captureExchange(&e.exchange, bucket)
}
