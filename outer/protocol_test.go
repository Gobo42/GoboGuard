package outer

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func vectors(t testing.TB) map[string]json.RawMessage {
	t.Helper()
	b, err := os.ReadFile("testdata/establishment.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]json.RawMessage
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func vector(t testing.TB, v map[string]json.RawMessage, k string) []byte {
	t.Helper()
	var s string
	if err := json.Unmarshal(v[k], &s); err != nil {
		t.Fatal(k, err)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEstablishmentVectors(t *testing.T) {
	v := vectors(t)
	b := func(k string) []byte { return vector(t, v, k) }
	eq := func(k string, got []byte) {
		t.Helper()
		if !bytes.Equal(got, b(k)) {
			t.Fatalf("%s: %x", k, got)
		}
	}
	pc, ps, psk := [32]byte(b("client_public")), [32]byte(b("server_public")), [32]byte(b("psk"))
	id := PeerIdentifier(pc)
	eq("identifier", id[:])
	s, err := NewSecrets(pc, ps, psk, Profile{30, 10, 10, 180, 4294901760, 10, 4096})
	if err != nil {
		t.Fatal(err)
	}
	eq("context", s.context)
	eq("admission_key", s.admission[:])
	eq("admission_id_key", s.idKey[:])
	rid := s.rotatingIdentifier(60000000)
	eq("rotating_identifier", rid[:])
	eq("session_base_key", s.base[:])
	a := s.Admission([24]byte(b("client_nonce")), 60000000, b("admission_padding"))
	eq("admission", a)
	for _, epoch := range []int64{1799999970, 1800000000, 1800000030} {
		bucket, err := s.CheckAdmission(a, epoch, 30, 30)
		if err != nil || bucket != 60000000 {
			t.Fatalf("epoch %d: %d %v", epoch, bucket, err)
		}
	}
	if _, err := s.CheckAdmission(a, 1800000060, 30, 30); err == nil {
		t.Fatal("accepted expired admission")
	}
	bad := bytes.Clone(a)
	bad[40] ^= 1
	if _, err := s.CheckAdmission(bad, 1800000000, 30, 30); err == nil {
		t.Fatal("accepted forged admission")
	}
	c := s.Confirm(a, [24]byte(b("server_nonce")), 60000000)
	eq("handshake_hash", c.hash[:])
	eq("server_confirmation_key", c.server[:])
	eq("client_confirmation_key", c.client[:])
	for _, x := range []struct {
		name string
		key  [32]byte
		kind Kind
	}{{"server_hello", c.server, ServerHello}, {"client_finish", c.client, ClientFinish}} {
		plain := b(x.name + "_plaintext")
		frame, err := decodeFrame(plain)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := Seal(x.key, [24]byte(b(x.name)[:24]), frame, b(x.name+"_aad"))
		if err != nil {
			t.Fatal(err)
		}
		eq(x.name, wire)
		opened, err := Open(x.key, wire, b(x.name+"_aad"))
		if err != nil || opened.Kind != x.kind {
			t.Fatal(opened, err)
		}
		wire[len(wire)-1] ^= 1
		if _, err := Open(x.key, wire, b(x.name+"_aad")); err == nil {
			t.Fatal("accepted changed tag")
		}
	}
	keys := s.Traffic(c, b("server_hello"), b("client_finish"))
	eq("transcript_hash", keys.hash[:])
	eq("client_to_server_key", keys.client[:])
	eq("server_to_client_key", keys.server[:])
	readyFrame, err := decodeFrame(b("server_ready_plaintext"))
	if err != nil {
		t.Fatal(err)
	}
	ready, err := Seal(keys.server, [24]byte(b("server_ready")[:24]), readyFrame, keys.AAD(1))
	if err != nil {
		t.Fatal(err)
	}
	eq("server_ready", ready)
	if _, err := Open(keys.server, ready, keys.AAD(0)); err == nil {
		t.Fatal("accepted opposite direction")
	}
}

func TestStrictFrames(t *testing.T) {
	good := Frame{Kind: HeartbeatBurst, Counter: 1, Payload: make([]byte, 8), Padding: 10}
	p, err := encodeFrame(good)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{0, 1, 2, 3, 12, 14, len(p) - 1} {
		bad := bytes.Clone(p)
		bad[index] ^= 128
		if _, err := decodeFrame(bad); err == nil {
			t.Fatalf("accepted corrupt byte %d", index)
		}
	}
	for n := 0; n < len(p); n++ {
		if _, err := decodeFrame(p[:n]); err == nil {
			t.Fatalf("accepted truncation %d", n)
		}
	}
	if _, err := encodeFrame(Frame{Kind: Data, Payload: []byte{1}}); err == nil {
		t.Fatal("accepted counter zero")
	}
	if _, err := encodeFrame(Frame{Kind: ServerHello, Counter: 1, Payload: make([]byte, 36)}); err == nil {
		t.Fatal("accepted hello counter")
	}
	if _, err := encodeFrame(Frame{Kind: Data, Counter: 1, Payload: make([]byte, 65536)}); err == nil {
		t.Fatal("accepted payload overflow")
	}
	if _, err := Seal([32]byte{}, [24]byte{}, Frame{Kind: Data, Counter: 1, Payload: make([]byte, 65535)}, nil); err == nil {
		t.Fatal("sealed an invalid UDP length")
	}
}

func TestSecretsRejectInvalidCredentials(t *testing.T) {
	var pc, ps, psk [32]byte
	pc[0] = 1
	ps[0] = 2
	if _, err := NewSecrets(pc, ps, psk, Profile{}); err == nil {
		t.Fatal("zero PSK")
	}
	psk[0] = 3
	if _, err := NewSecrets(pc, pc, psk, Profile{}); err == nil {
		t.Fatal("same identity")
	}
}

func TestAdmissionBindsPSKAndProfile(t *testing.T) {
	v := vectors(t)
	key := func(k string) [32]byte { return [32]byte(vector(t, v, k)) }
	profile := Profile{30, 10, 10, 180, 4294901760, 10, 4096}
	psk := key("psk")
	psk[0] ^= 1
	wrongPSK, _ := NewSecrets(key("client_public"), key("server_public"), psk, profile)
	profile[1]++
	wrongProfile, _ := NewSecrets(key("client_public"), key("server_public"), key("psk"), profile)
	for _, s := range []Secrets{wrongPSK, wrongProfile} {
		if _, err := s.CheckAdmission(vector(t, v, "admission"), 1800000000, 30, 30); err == nil {
			t.Fatal("mismatched credentials/profile authenticated")
		}
	}
}

func FuzzOpen(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 72))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = Open([32]byte{}, b, nil) })
}

func FuzzFrame(f *testing.F) {
	for _, frame := range []Frame{
		{Kind: Data, Counter: 1, Payload: []byte{1}},
		{Kind: HeartbeatBurst, Counter: 1, Payload: make([]byte, 8), Padding: 8},
		{Kind: ServerHello, Payload: make([]byte, 36)},
		{Kind: ClientFinish, Payload: make([]byte, 68)},
		{Kind: ServerReady, Counter: 1, Payload: make([]byte, 16)},
		{Kind: HeartbeatReply, Counter: 1, Payload: make([]byte, 16)},
		{Kind: Fragment, Counter: 1, Payload: make([]byte, 21)},
	} {
		p, err := encodeFrame(frame)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p []byte) {
		frame, err := decodeFrame(p)
		if err != nil {
			return
		}
		out, err := encodeFrame(frame)
		if err != nil || !bytes.Equal(out, p) {
			t.Fatal("frame codec is not canonical", err)
		}
	})
}
