package outer

import (
	"bytes"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"
)

type failingDiagnosticBind struct{ conn.Bind }

func (b failingDiagnosticBind) Send([][]byte, conn.Endpoint) error { return syscall.ENETUNREACH }

func TestDebugDiagnosticsCountRejectedPacketsAndSendErrors(t *testing.T) {
	config := testConfig("server")
	config.General.LogLevel = "debug"
	b, p, _, raw := heartbeatReplyTestPeer(t, config)
	var log strings.Builder
	b.SetDebugLogger(func(f string, a ...any) { fmt.Fprintf(&log, f, a...) })
	payload := []byte("PRIVATE_PACKET_CONTENTS")
	b.receive(payload, p.endpoint, 1800000000, time.Second)
	b.raw = failingDiagnosticBind{Bind: raw.Bind}
	if err := b.emit(payload, p.endpoint); err != syscall.ENETUNREACH {
		t.Fatal(err)
	}
	_, status := b.DebugSnapshot()
	for _, want := range []string{"rx=1", "rejected=1", "send_errors=1"} {
		if !strings.Contains(status, want) {
			t.Fatal(status)
		}
	}
	if bytes.Contains([]byte(log.String()+status), payload) {
		t.Fatal("packet plaintext in diagnostic output")
	}
}

func TestDebugDiagnosticsOptInAndNonblocking(t *testing.T) {
	config := testConfig("client")
	b, err := NewBind(bindtest.NewChannelBinds()[0], config)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	logger := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	b.SetDebugLogger(logger)
	b.trace("event=must_stay_disabled")
	if len(lines) != 0 {
		t.Fatal("info configuration enabled debug events")
	}
	b.config.General.LogLevel = "debug"
	b.SetDebugLogger(logger)
	b.trace("event=enabled")
	if len(lines) != 1 || !strings.Contains(lines[0], "event=enabled") {
		t.Fatal(lines)
	}
	b.mu.Lock()
	result := make(chan string, 1)
	go func() { _, status := b.DebugSnapshot(); result <- status }()
	select {
	case status := <-result:
		if !strings.Contains(status, "lock=busy") {
			t.Error(status)
		}
	case <-time.After(time.Second):
		t.Error("diagnostic snapshot blocked on the protocol mutex")
	}
	b.mu.Unlock()
}

func TestDebugDiagnosticsHeartbeatAndRecoveryRedaction(t *testing.T) {
	config := testConfig("server")
	config.General.LogLevel = "debug"
	b, p, _, _ := heartbeatReplyTestPeer(t, config)
	var lines []string
	b.SetDebugLogger(func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) })
	b.acceptBurst(p, bucketBytes(7), time.Second)
	b.acceptBurst(p, bucketBytes(7), 2*time.Second)
	_, snapshot := b.DebugSnapshot()
	b.recoverPeer(p, 3*time.Second, "network_change")
	output := strings.Join(lines, "\n") + snapshot
	for _, want := range []string{"event=heartbeat_rx", "id=7", "reason=network_change", "tx_generation=0", "loop_ticks="} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %s in %s", want, output)
		}
	}
	if strings.Count(output, "event=heartbeat_rx") != 1 {
		t.Fatal("duplicate heartbeat flooded trace")
	}
	for _, forbidden := range []string{fmt.Sprintf("%x", p.policy.Public), fmt.Sprintf("%x", p.policy.PSK)} {
		if strings.Contains(output, forbidden) {
			t.Fatal("credential bytes in diagnostics")
		}
	}
}
