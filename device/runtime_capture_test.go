//go:build goboguard_diagnostics

package device

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/internal/diagnostics"
	"golang.zx2c4.com/wireguard/outer"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimeCaptureInnerKeysDecryptTunnelTraffic(t *testing.T) {
	binds := bindtest.NewChannelBinds()
	var pair testPair
	var pub [2]NoisePublicKey
	var recorders [2]*diagnostics.Recorder
	for i := range pair {
		cfg := outer.DefaultConfig()
		cfg.General.Role = "client"
		cfg.Admission.InitialFudgeSeconds = 30 // Avoid the server's startup bucket in this traffic test.
		if i == 1 {
			cfg.General.Role = "server"
		}
		b, err := outer.NewBind(binds[i], cfg)
		if err != nil {
			t.Fatal(err)
		}
		recorders[i], err = diagnostics.Open(filepath.Join(t.TempDir(), "credentials"), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer recorders[i].Close()
		b.SetRuntimeRecorder(recorders[i])
		pair[i].tun = tuntest.NewChannelTUN()
		pair[i].dev = NewDevice(pair[i].tun.TUN(), b, NewLogger(LogLevelError, ""))
		defer pair[i].dev.Close()
		var sk NoisePrivateKey
		sk[10] = byte(i + 1)
		pub[i] = sk.publicKey()
		assertNil(t, pair[i].dev.IpcSet(fmt.Sprintf("private_key=%x\n", sk)))
	}
	for i := range pair {
		endpoint := ""
		if i == 0 {
			endpoint = "endpoint=127.0.0.1:3\n"
		}
		assertNil(t, pair[i].dev.IpcSet(fmt.Sprintf("public_key=%x\npreshared_key=%064x\nallowed_ip=1.0.0.%d/32\n%s", pub[1-i], 1, 2-i, endpoint)))
		assertNil(t, pair[i].dev.Up())
	}
	pair[0].ip = netip.MustParseAddr("1.0.0.1")
	pair[1].ip = netip.MustParseAddr("1.0.0.2")
	pair.Send(t, Ping, nil)
	pair.Send(t, Pong, nil)
	for i := range pair {
		if pair[i].dev.LookupPeer(pub[1-i]).txBytes.Load() == 0 {
			t.Error("accepted inner sends not counted")
		}
		pair[i].dev.Close()
		recorders[i].Close()
	}
	data, err := os.ReadFile(recorders[0].Stats().Path)
	if err != nil {
		t.Fatal(err)
	}
	type event struct {
		Event     string
		Fields    map[string]json.RawMessage
		PacketHex string `json:"packet_hex"`
	}
	var events []event
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var e event
		assertNil(t, json.Unmarshal(line, &e))
		events = append(events, e)
	}
	stages := make(map[string]int)
	var keys []event
	var plaintext, transport [][]byte
	for _, e := range events {
		stages[e.Event]++
		switch e.Event {
		case "inner.keys":
			keys = append(keys, e)
		case "tun.rx":
			packet, err := hex.DecodeString(e.PacketHex)
			assertNil(t, err)
			plaintext = append(plaintext, packet)
		case "inner.tx":
			packet, err := hex.DecodeString(e.PacketHex)
			assertNil(t, err)
			if len(packet) > 32 && binary.LittleEndian.Uint32(packet) == MessageTransportType {
				transport = append(transport, packet)
			}
		}
	}
	for _, name := range []string{"outer.derived", "outer.confirmation", "outer.keys", "outer.frame.tx", "outer.frame.rx", "udp.rx", "udp.tx", "inner.rx", "inner.tx", "inner.keys", "tun.rx", "tun.tx"} {
		if stages[name] == 0 {
			t.Errorf("missing stage %s", name)
		}
	}
	matched := 0
	for _, wire := range transport {
		for _, e := range keys {
			var receiver uint32
			assertNil(t, json.Unmarshal(e.Fields["remote_index"], &receiver))
			if receiver != binary.LittleEndian.Uint32(wire[4:]) {
				continue
			}
			var keyHex string
			assertNil(t, json.Unmarshal(e.Fields["tx_key_hex"], &keyHex))
			key, err := hex.DecodeString(keyHex)
			assertNil(t, err)
			aead, err := chacha20poly1305.New(key)
			assertNil(t, err)
			nonce := make([]byte, 12)
			copy(nonce[4:], wire[8:16])
			plain, err := aead.Open(nil, nonce, wire[16:], nil)
			assertNil(t, err)
			for _, packet := range plaintext {
				if bytes.HasPrefix(plain, packet) {
					matched++
					break
				}
			}
		}
	}
	if matched == 0 {
		t.Fatal("exported inner keys could not corroborate TUN traffic")
	}
	if recorders[0].Stats().Dropped != 0 {
		t.Fatal(recorders[0].Stats())
	}
}
