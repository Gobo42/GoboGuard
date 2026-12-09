package outer

import (
	"bytes"
	"testing"
	"time"
)

func testConfig(role string) Config { c := DefaultConfig(); c.General.Role = role; return c }

func TestFourFlightHandshakeAndRetries(t *testing.T) {
	v := vectors(t)
	b := func(k string) []byte { return vector(t, v, k) }
	cfg := testConfig("client")
	cfg.Establishment.PaddingMinBytes, cfg.Establishment.PaddingMaxBytes = 20, 20
	s, err := NewSecrets([32]byte(b("client_public")), [32]byte(b("server_public")), [32]byte(b("psk")), cfg.Profile())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Duration(100) * time.Second
	client, a, err := StartClient(s, cfg, 1500, 1800000000, 0, start, bytes.NewReader(join(b("client_nonce"), b("admission_padding"))))
	if err != nil || !bytes.Equal(a, b("admission")) {
		t.Fatal(err)
	}
	server, hello, err := AcceptClient(s, testConfig("server"), 1500, a, 1800000000, start, bytes.NewReader(b("server_nonce")))
	if err != nil || !bytes.Equal(hello, b("server_hello")) {
		t.Fatalf("hello %x %v", hello, err)
	}
	retry, err := server.Retry(start + 2*time.Second)
	if err != nil || !bytes.Equal(retry, hello) {
		t.Fatal("retry", err)
	}
	finish, err := client.ReceiveHello(hello, start+3*time.Second, bytes.NewReader(join(b("client_finish")[:24], b("client_finish_plaintext")[84:])))
	if err != nil || !bytes.Equal(finish, b("client_finish")) {
		t.Fatalf("finish %x %v", finish, err)
	}
	session, ready, err := server.ReceiveFinish(finish, start+4*time.Second, bytes.NewReader(join([]byte{16}, b("server_ready")[:24], b("server_ready_plaintext")[32:])))
	if err != nil || !bytes.Equal(ready, b("server_ready")) {
		t.Fatalf("ready %x %v", ready, err)
	}
	if session == nil {
		t.Fatal("server session missing")
	}
	cs, err := client.ReceiveReady(ready, start+5*time.Second)
	if err != nil || cs == nil {
		t.Fatal("client session missing", err)
	}
	if cs.tx.key != session.rx.key || cs.rx.key != session.tx.key {
		t.Fatal("different traffic keys")
	}
	if _, err := client.ReceiveReady(ready, start+6*time.Second); err == nil {
		t.Fatal("reused ready")
	}
	if _, err := server.Retry(start + 11*time.Second); err == nil {
		t.Fatal("deadline restarted")
	}
}

func TestHandshakeFailsClosed(t *testing.T) {
	v := vectors(t)
	b := func(k string) []byte { return vector(t, v, k) }
	cfg := testConfig("client")
	s, _ := NewSecrets([32]byte(b("client_public")), [32]byte(b("server_public")), [32]byte(b("psk")), cfg.Profile())
	if _, _, err := StartClient(s, cfg, 1500, 1800000000, 0, 0, bytes.NewReader(nil)); err == nil {
		t.Fatal("random failure")
	}
	if _, _, err := StartClient(s, cfg, 1500, 1, -2, 0, bytes.NewReader(b("client_nonce"))); err == nil {
		t.Fatal("negative epoch")
	}
	client, _, err := StartClient(s, cfg, 1500, 1800000000, 0, 0, bytes.NewReader(make([]byte, 1024)))
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(b("server_hello"))
	bad[40] ^= 1
	if _, err := client.ReceiveHello(bad, time.Second, bytes.NewReader(b("client_nonce"))); err == nil {
		t.Fatal("forged hello")
	}
	if _, err := client.ReceiveHello(b("server_hello"), 11*time.Second, bytes.NewReader(b("client_nonce"))); err == nil {
		t.Fatal("expired hello")
	}
	if err := cfg.CheckMTU(3000); err == nil {
		t.Fatal("oversized MTU")
	}
	peer := cfg.Capabilities()
	peer.Liveness = 1
	if _, err := negotiate(cfg, 1500, peer); err == nil {
		t.Fatal("invalid peer liveness")
	}
}
