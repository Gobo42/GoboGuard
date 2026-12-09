// SPDX-License-Identifier: MIT

package outer

import (
	"fmt"
	"golang.zx2c4.com/wireguard/internal/diagnostics"
	"strings"
	"sync/atomic"
)

type debugCounters struct {
	log                                                                    func(string, ...any)
	rx, tx, rejected, data, heartbeat, reply, fragmentRejected, sendErrors uint64
	receiveErrors                                                          atomic.Uint64
}

// SetDebugLogger is configured before Open. Only the Android client opts in.
func (b *Bind) SetDebugLogger(logger func(string, ...any)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.config.General.LogLevel == "debug" && logger != nil {
		b.debug = &debugCounters{log: logger}
	}
}

func (b *Bind) trace(format string, args ...any) {
	if b.debug != nil {
		b.debug.log("Goboguard outer "+format, args...)
	}
}

// DebugSnapshot never waits for protocol work, including a blocked UDP send.
// It reports numeric state only; no keys, identities, nonces or packet bytes.
func (b *Bind) DebugSnapshot() (uint64, string) {
	ticks := b.debugTicks.Load()
	if !b.mu.TryLock() {
		return ticks, fmt.Sprintf("loop_ticks=%d lock=busy", ticks)
	}
	defer b.mu.Unlock()
	var out strings.Builder
	fmt.Fprintf(&out, "loop_ticks=%d open=%t ready=%t", ticks, b.open, b.ready)
	if d := b.debug; d != nil {
		fmt.Fprintf(&out, " rx=%d tx=%d rejected=%d data=%d heartbeat=%d replies=%d fragment_rejected=%d send_errors=%d receive_errors=%d", d.rx, d.tx, d.rejected, d.data, d.heartbeat, d.reply, d.fragmentRejected, d.sendErrors, d.receiveErrors.Load())
	}
	epoch, now, err := b.clock()
	fmt.Fprintf(&out, " epoch=%d boot_ms=%d clock_ok=%t peers=%d", epoch, now.Milliseconds(), err == nil, len(b.peers))
	i := 0
	for _, p := range b.peers {
		if i == 4 {
			break
		}
		fmt.Fprintf(&out, " peer%d={active=%t pending=%t queued=%d fudge_s=%d last_live_age_ms=%d heartbeat_due_ms=%d outstanding=%d", i, p.session != nil, p.client != nil || p.pending != nil, len(p.queue.packets), p.fudge, (now - p.lastLive).Milliseconds(), (p.nextHeartbeat - now).Milliseconds(), len(p.outstanding))
		if s := p.session; s != nil {
			fmt.Fprintf(&out, " tx_generation=%d rx_generation=%d tx_counter=%d tx_age_ms=%d rx_age_ms=%d updating=%t staged=%t", s.tx.number, s.rx.number, s.tx.counter, (now - s.tx.born).Milliseconds(), (now - s.rx.born).Milliseconds(), s.update != nil, s.staged != nil)
		}
		out.WriteString("}")
		i++
	}
	return ticks, out.String()
}

// SetRuntimeRecorder must precede NewDevice/Open. Normal builds have no recorder.
func (b *Bind) SetRuntimeRecorder(r *diagnostics.Recorder) { b.recorder = r }
func (b *Bind) RuntimeRecorder() *diagnostics.Recorder     { return b.recorder }
