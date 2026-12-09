package device

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/internal/keyexchange"
	"golang.zx2c4.com/wireguard/outer"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func TestGoboguardPairedTunnelAndRekey(t *testing.T) {
	for _, cap := range []int64{512, 1000, 1232} {
		t.Run(fmt.Sprint(cap), func(t *testing.T) { testGoboguardPairedTunnelAndRekey(t, cap) })
	}
}

type handshakeFaultBind struct {
	conn.Bind
	mutex                    sync.Mutex
	held                     []byte
	reordered, drop, dropped bool
}

func (b *handshakeFaultBind) Send(packets [][]byte, endpoint conn.Endpoint) error {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	for _, packet := range packets {
		if b.drop && len(packet) > 400 {
			b.drop = false
			b.dropped = true
			continue
		}
		if b.held != nil {
			if err := b.Bind.Send([][]byte{packet, b.held, packet}, endpoint); err != nil {
				return err
			}
			b.held = nil
			b.reordered = true
			continue
		}
		if !b.reordered && len(packet) > 400 {
			b.held = append([]byte{}, packet...)
			continue
		}
		if err := b.Bind.Send([][]byte{packet}, endpoint); err != nil {
			return err
		}
	}
	return nil
}

func testGoboguardPairedTunnelAndRekey(t *testing.T, cap int64) {
	binds := bindtest.NewChannelBinds()
	var faults [2]*handshakeFaultBind
	if keyexchange.Hybrid {
		for i := range binds {
			faults[i] = &handshakeFaultBind{Bind: binds[i]}
			binds[i] = faults[i]
		}
	}
	var pair testPair
	var pub [2]NoisePublicKey
	var wrapped [2]*outer.Bind
	for i := range pair {
		cfg := outer.DefaultConfig()
		// Exercise eligible future admission without waiting a startup bucket.
		cfg.Admission.InitialFudgeSeconds = 30
		cfg.Fragmentation.MaxDatagramBytes = cap
		cfg.General.Role = "client"
		if i == 1 {
			cfg.General.Role = "server"
		}
		cfg.Rekey.AfterSeconds = 2
		cfg.Rekey.MaxKeyAgeSeconds = 30
		cfg.Rekey.TimeoutSeconds = 10
		cfg.Rekey.OverlapSeconds = 1
		cfg.Heartbeat.IntervalMinSeconds = 1
		cfg.Heartbeat.IntervalMaxSeconds = 1
		cfg.Heartbeat.ResponseDelayMaxSeconds = 0
		var err error
		wrapped[i], err = outer.NewBind(binds[i], cfg)
		if err != nil {
			t.Fatal(err)
		}
		pair[i].tun = tuntest.NewChannelTUN()
		pair[i].dev = NewDevice(pair[i].tun.TUN(), wrapped[i], NewLogger(LogLevelError, fmt.Sprintf("outer%d: ", i)))
		t.Cleanup(pair[i].dev.Close)
	}
	psk := hex.EncodeToString(make([]byte, 31)) + "01"
	for i := range pair {
		var sk NoisePrivateKey
		sk[10] = byte(i + 1)
		pub[i] = sk.publicKey()
		if err := pair[i].dev.IpcSet("private_key=" + hex.EncodeToString(sk[:]) + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	for i := range pair {
		end := ""
		if i == 0 {
			end = "endpoint=127.0.0.1:3\n"
		}
		cfg := fmt.Sprintf("public_key=%x\npreshared_key=%s\nallowed_ip=1.0.0.%d/32\n%s", pub[1-i], psk, 2-i, end)
		if err := pair[i].dev.IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := pair[i].dev.Up(); err != nil {
			t.Fatal(err)
		}
	}
	pair[0].ip = netip.MustParseAddr("1.0.0.1")
	pair[1].ip = netip.MustParseAddr("1.0.0.2")
	pair.Send(t, Ping, nil)
	pair.Send(t, Pong, nil)
	for i := range pair {
		peer := pair[i].dev.LookupPeer(pub[1-i])
		// Forced retries bypass the send timer, but not the receiver flood limit.
		time.Sleep(HandshakeInitationRate + time.Millisecond)
		old := peer.keypairs.Current()
		if keyexchange.Hybrid {
			faults[i].mutex.Lock()
			faults[i].drop = true
			faults[i].mutex.Unlock()
		}
		peer.handshake.mutex.Lock()
		peer.handshake.lastSentHandshake = time.Time{}
		peer.handshake.mutex.Unlock()
		assertNil(t, peer.SendHandshakeInitiation(false))
		if keyexchange.Hybrid {
			faults[i].mutex.Lock()
			dropped := faults[i].dropped
			faults[i].mutex.Unlock()
			if !dropped {
				t.Fatal("loss injection did not drop a handshake fragment")
			}
			peer.handshake.mutex.Lock()
			peer.handshake.lastSentHandshake = time.Time{}
			peer.handshake.mutex.Unlock()
			assertNil(t, peer.SendHandshakeInitiation(true))
		}
		deadline := time.Now().Add(2 * time.Second)
		for peer.keypairs.Current() == old && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if peer.keypairs.Current() == old {
			t.Fatal("inner rekey did not complete", i)
		}
		pair.Send(t, Ping, nil)
		pair.Send(t, Pong, nil)
	}
	control := outer.Control{Op: outer.Update, Generation: 1, Key: [32]byte{7}}.Marshal()
	packet := make([]byte, 20+len(control))
	packet[0] = 0x45
	packet[8] = 64
	packet[9] = 253
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:16], pair[0].ip.AsSlice())
	copy(packet[16:20], pair[1].ip.AsSlice())
	copy(packet[20:], control)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i:]))
	}
	sum = (sum >> 16) + (sum & 65535)
	sum += sum >> 16
	binary.BigEndian.PutUint16(packet[10:], ^uint16(sum))
	pair[0].tun.Outbound <- packet
	select {
	case received := <-pair[1].tun.Inbound:
		if !bytes.Equal(received, packet) {
			t.Fatal("application payload resembling a control changed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("application payload was intercepted as internal control")
	}
	// Several rotations exercise both directional control paths through inner AEAD.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pair.Send(t, Ping, nil)
		time.Sleep(100 * time.Millisecond)
	}
	if !wrapped[0].Status([32]byte(pub[1])).Active || !wrapped[1].Status([32]byte(pub[0])).Active {
		t.Fatal("session lost during rekey")
	}
	for i := range wrapped {
		status := wrapped[i].Status([32]byte(pub[1-i]))
		if status.SendGeneration < 2 || status.ReceiveGeneration < 2 {
			t.Fatal("rotations did not complete", status)
		}
	}
}

func TestGoboguardRequiresPSK(t *testing.T) {
	b, err := outer.NewBind(bindtest.NewChannelBinds()[0], func() outer.Config { c := outer.DefaultConfig(); c.General.Role = "server"; return c }())
	if err != nil {
		t.Fatal(err)
	}
	tun := tuntest.NewChannelTUN()
	d := NewDevice(tun.TUN(), b, NewLogger(LogLevelError, ""))
	defer d.Close()
	var a, z NoisePrivateKey
	a[10] = 1
	z[10] = 2
	p := z.publicKey()
	err = d.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\n", a, p))
	if err == nil {
		t.Fatal("peer without PSK accepted")
	}
}
