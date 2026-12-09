//go:build goboguard_diagnostics

package outer

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.zx2c4.com/wireguard/internal/diagnostics"
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimeCaptureKeysDecryptActualOuterPacket(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "credentials")
	r, err := diagnostics.Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	client, server := sessionPair(t)
	client.recorder = r
	client.captureKeys("outer.keys")
	wire, err := client.seal(Data, []byte("wireguard ciphertext to corroborate"), 0, 0, bytes.NewReader(make([]byte, 24)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = server.open(wire, 0); err != nil {
		t.Fatal(err)
	}
	r.Close()
	data, err := os.ReadFile(r.Stats().Path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var e struct {
			Event  string
			Fields map[string]json.RawMessage
		}
		if err = json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		if e.Event == "outer.keys" {
			fields = e.Fields
		}
	}
	get := func(name string) []byte {
		var text string
		if err := json.Unmarshal(fields[name], &text); err != nil {
			t.Fatal(name, err)
		}
		data, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	key := get("tx_key_hex")
	aad := get("tx_aad_hex")
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, wire[:24], wire[24:], aad)
	if err != nil || !bytes.Equal(plain[16:], []byte("wireguard ciphertext to corroborate")) {
		t.Fatal("export cannot decrypt traffic", err)
	}
}
