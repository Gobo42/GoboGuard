package outer

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn/bindtest"
)

func TestHeartbeatDedupClockFreshnessAndRecovery(t *testing.T) {
	c, s := sessionPair(t)
	cb, _ := NewBind(bindtest.NewChannelBinds()[0], c.config)
	sb, _ := NewBind(bindtest.NewChannelBinds()[1], s.config)
	p := &runtimePeer{session: s, queue: newPacketQueue(s.config, sb.budget), outstanding: make(map[uint64]time.Duration)}
	sb.acceptBurst(p, bucketBytes(1), time.Second)
	first := p.replies[0].at
	sb.acceptBurst(p, bucketBytes(1), 3*time.Second)
	if len(p.replies) != 1 || p.replies[0].at != first || p.lastLive != time.Second {
		t.Fatal("duplicate rescheduled reply or liveness")
	}
	client := &runtimePeer{session: c, queue: newPacketQueue(c.config, cb.budget), outstanding: map[uint64]time.Duration{1: time.Second, 2: 2 * time.Second}}
	cb.acceptReply(client, join(bucketBytes(2), bucketBytes(1800000030)), 1800000000, 3*time.Second)
	if client.fudge != 30 || client.lastClockID != 2 {
		t.Fatal("clock sample not used")
	}
	cb.acceptReply(client, join(bucketBytes(1), bucketBytes(1800001000)), 1800000000, 4*time.Second)
	if client.fudge != 30 {
		t.Fatal("older response replaced correction")
	}
	client.outstanding[3] = time.Second
	cb.acceptReply(client, join(bucketBytes(3), bucketBytes(1800001000)), 1800000000, 40*time.Second)
	if client.fudge != 30 {
		t.Fatal("stale response replaced correction")
	}
	cb.recoverPeer(client, 41*time.Second, "test")
	if client.fudge != 30 || client.session != nil || len(client.outstanding) != 0 {
		t.Fatal("recovery clock/state")
	}
}

func TestRekeyLossRetriesAndStagingDeadline(t *testing.T) {
	c, s := sessionPair(t)
	update, err := c.rekeyTick(121*time.Second, bytes.NewReader(bytes.Repeat([]byte{3}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := ParseControl(update[0])
	ack, err := s.control(u, 0, 121*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for n := int64(1); n < 5; n++ {
		at := time.Duration(121+n) * time.Second
		if _, err := s.control(u, 0, at); err != nil {
			t.Fatal(err)
		}
		r, err := c.rekeyTick(at, bytes.NewReader(nil))
		if err != nil || len(r) != 1 || !bytes.Equal(r[0], update[0]) {
			t.Fatal("retry changed key/record", err)
		}
	}
	if s.staged.born != 121*time.Second {
		t.Fatal("duplicate restarted staging")
	}
	if r, err := c.rekeyTick(126*time.Second, bytes.NewReader(nil)); err != nil || len(r) != 0 {
		t.Fatal("retry cap exceeded")
	}
	if _, err := c.rekeyTick(131*time.Second, bytes.NewReader(nil)); err != ErrExpired {
		t.Fatal("lost update did not expire", err)
	}
	if _, err := s.control(u, 0, 131*time.Second); err != ErrExpired {
		t.Fatal("staging did not expire", err)
	}
	_ = ack
}

func TestFragmentConflictSpendsMessageAndReleasesBudget(t *testing.T) {
	c, s := sessionPair(t)
	wires, err := c.Packets(make([]byte, 1500), 0, bytes.NewReader(make([]byte, 48)))
	if err != nil {
		t.Fatal(err)
	}
	b := NewBudget(s.config.General.MaxStateBytes)
	r := newReassembler(s.config, s.limits, b)
	f, err := s.open(wires[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Add(f.Payload, 0); err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(f.Payload)
	bad[20] ^= 1
	if _, err := r.Add(bad, time.Second); err == nil || b.Used() != 0 {
		t.Fatal("conflict did not release set", err)
	}
	if _, err := r.Add(f.Payload, 2*time.Second); err == nil {
		t.Fatal("revived conflicted set")
	}
}

func TestSourceResetPreservesFirstPendingFlight(t *testing.T) {
	v := vectors(t)
	key := func(k string) [32]byte { return [32]byte(vector(t, v, k)) }
	b, _ := NewBind(bindtest.NewChannelBinds()[0], testConfig("client"))
	ep, _ := b.ParseEndpoint("127.0.0.1:3")
	if err := b.Configure(key("client_public"), []PeerConfig{{Public: key("server_public"), PSK: key("psk"), Endpoint: ep}}, 1500); err != nil {
		t.Fatal(err)
	}
	p := b.peers[key("server_public")]
	exchange, _, err := StartClient(p.secrets, b.config, 1500, 1800000000, 0, 0, bytes.NewReader(make([]byte, 1024)))
	if err != nil {
		t.Fatal(err)
	}
	p.client = exchange
	b.clock = func() (int64, time.Duration, error) { return 1800000000, time.Second, nil }
	b.InvalidatePeer(p.policy.Public)
	if p.client != exchange {
		t.Fatal("initial source-clearing request restarted admission")
	}
}

func TestActivationRandomFailureHonorsRecoveryAttemptLimit(t *testing.T) {
	v := vectors(t)
	key := func(k string) [32]byte { return [32]byte(vector(t, v, k)) }
	b, _ := NewBind(bindtest.NewChannelBinds()[0], testConfig("client"))
	ep, _ := b.ParseEndpoint("127.0.0.1:3")
	if err := b.Configure(key("client_public"), []PeerConfig{{Public: key("server_public"), PSK: key("psk"), Endpoint: ep}}, 1500); err != nil {
		t.Fatal(err)
	}
	p := b.peers[key("server_public")]
	p.attempts = b.config.Recovery.MaxAttempts
	b.rng = bytes.NewReader(nil)
	s, _ := sessionPair(t)
	if err := b.activate(p, s, ep, time.Second); err == nil {
		t.Fatal("random failure ignored")
	}
	if p.demand || p.blockedUntil <= time.Second {
		t.Fatal("random activation failure bypassed recovery attempt limit")
	}
}

func TestAuthenticatedCapabilityFailureHasOneLocalDiagnostic(t *testing.T) {
	v := vectors(t)
	key := func(k string) [32]byte { return [32]byte(vector(t, v, k)) }
	b, _ := NewBind(bindtest.NewChannelBinds()[0], testConfig("client"))
	ep, _ := b.ParseEndpoint("127.0.0.1:3")
	if err := b.Configure(key("client_public"), []PeerConfig{{Public: key("server_public"), PSK: key("psk"), Endpoint: ep}}, 1500); err != nil {
		t.Fatal(err)
	}
	p := b.peers[key("server_public")]
	e, a, err := StartClient(p.secrets, b.config, 1500, 1800000000, 0, 0, bytes.NewReader(make([]byte, 1024)))
	if err != nil {
		t.Fatal(err)
	}
	p.client = e
	p.candidate = ep
	nonce := [24]byte{1}
	confirmation := p.secrets.Confirm(a, nonce, 60000000)
	caps := b.config.Capabilities()
	caps.Liveness = 1
	wire, err := Seal(confirmation.server, nonce, Frame{Kind: ServerHello, Payload: join(confirmation.hash[:16], caps.marshal())}, p.secrets.ConfirmationAAD(confirmation, ServerHello))
	if err != nil {
		t.Fatal(err)
	}
	var messages []string
	b.SetDiagnosticLogger(func(format string, args ...any) { messages = append(messages, fmt.Sprintf(format, args...)) })
	b.receive(wire, ep, 1800000000, time.Second)
	b.receive(wire, ep, 1800000000, 2*time.Second)
	if len(messages) != 1 || !strings.Contains(messages[0], "capabilities") {
		t.Fatal("missing or repeated capability diagnostic", messages)
	}
}

func TestEndpointAndMTUChangesRetainLearnedClockCorrection(t *testing.T) {
	v := vectors(t)
	key := func(k string) [32]byte { return [32]byte(vector(t, v, k)) }
	b, _ := NewBind(bindtest.NewChannelBinds()[0], testConfig("client"))
	ep, _ := b.ParseEndpoint("127.0.0.1:3")
	policy := PeerConfig{Public: key("server_public"), PSK: key("psk"), Endpoint: ep}
	if err := b.Configure(key("client_public"), []PeerConfig{policy}, 1500); err != nil {
		t.Fatal(err)
	}
	b.peers[policy.Public].fudge = 30
	policy.Endpoint, _ = b.ParseEndpoint("127.0.0.1:4")
	if err := b.Configure(key("client_public"), []PeerConfig{policy}, 1420); err != nil {
		t.Fatal(err)
	}
	if b.peers[policy.Public].fudge != 30 {
		t.Fatal("endpoint/MTU recovery reset the learned server correction")
	}
	if err := b.Configure(key("client_public"), nil, 1420); err != nil {
		t.Fatal(err)
	}
	if err := b.Configure(key("client_public"), []PeerConfig{policy}, 1420); err != nil {
		t.Fatal(err)
	}
	if b.peers[policy.Public].fudge != 0 {
		t.Fatal("peer removal failed to reset correction")
	}
}
