package outer

import (
	"bytes"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

func TestBindEncapsulatesQueuedTrafficOverUDP(t *testing.T) {
	v := vectors(t)
	key := func(n string) [32]byte { return [32]byte(vector(t, v, n)) }
	c, err := NewBind(conn.NewStdNetBind(), testConfig("client"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewBind(conn.NewStdNetBind(), testConfig("server"))
	if err != nil {
		t.Fatal(err)
	}
	// Use an eligible future bucket to avoid sleeping through startup protection.
	c.config.Admission.InitialFudgeSeconds = 30
	cf, _, err := c.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sf, port, err := s.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ep, err := c.ParseEndpoint(net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Configure(key("server_public"), []PeerConfig{{Public: key("client_public"), PSK: key("psk")}}, 1500); err != nil {
		t.Fatal(err)
	}
	if err := c.Configure(key("client_public"), []PeerConfig{{Public: key("server_public"), PSK: key("psk"), Endpoint: ep}}, 1500); err != nil {
		t.Fatal(err)
	}
	result := make(chan []byte, 4)
	drive := func(f conn.ReceiveFunc, server bool) {
		packets := make([][]byte, 128)
		for i := range packets {
			packets[i] = make([]byte, 65535)
		}
		sizes := make([]int, 128)
		eps := make([]conn.Endpoint, 128)
		for {
			n, err := f(packets, sizes, eps)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				if sizes[i] > 0 && server {
					result <- bytes.Clone(packets[i][:sizes[i]])
				}
			}
		}
	}
	for _, f := range cf {
		go drive(f, false)
	}
	for _, f := range sf {
		go drive(f, true)
	}
	payload := bytes.Repeat([]byte{0x73}, 1500)
	if err := c.SendPeer([][]byte{payload}, ep, key("server_public"), false); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-result:
		if !bytes.Equal(got, payload) {
			t.Fatal("wrong plaintext")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("establishment/fragmentation timed out")
	}
	if !c.Status(key("server_public")).Active || !s.Status(key("client_public")).Active {
		t.Fatal("session inactive")
	}
	if err := c.Send([][]byte{[]byte("unassociated")}, nil); err == nil {
		t.Fatal("raw send permitted")
	}
}

func TestBindRejectsPeerPolicyViolations(t *testing.T) {
	v := vectors(t)
	key := func(n string) [32]byte { return [32]byte(vector(t, v, n)) }
	b, err := NewBind(conn.NewStdNetBind(), testConfig("server"))
	if err != nil {
		t.Fatal(err)
	}
	p := PeerConfig{Public: key("client_public"), PSK: key("psk")}
	if err := b.Configure(key("server_public"), []PeerConfig{p, p}, 1500); err == nil {
		t.Fatal("duplicate pair")
	}
	p.PSK = [32]byte{}
	if err := b.Configure(key("server_public"), []PeerConfig{p}, 1500); err == nil {
		t.Fatal("missing PSK")
	}
	if b.StateUsed() != 0 {
		t.Fatal("invalid policy allocated state")
	}
}
