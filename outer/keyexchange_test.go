package outer

import (
	"golang.zx2c4.com/wireguard/internal/keyexchange"
	"testing"
)

func TestSelectedHandshakeFitsReassembly(t *testing.T) {
	c := DefaultConfig()
	c.General.Role = "client"
	c.Fragmentation.MaxReassembledPacketBytes = 1347
	if err := c.Validate(); (err != nil) != keyexchange.Hybrid {
		t.Fatalf("unexpected selected handshake validation: %v", err)
	}
	remote := c.Capabilities()
	if _, err := negotiate(c, 68, remote); (err != nil) != keyexchange.Hybrid {
		t.Fatalf("unexpected negotiated bound: %v", err)
	}
	c.Fragmentation.MaxReassembledPacketBytes = 1348
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Fragmentation.MaxDatagramBytes = 512
	remote = c.Capabilities()
	remote.Fragments = 1
	if _, err := negotiate(c, 68, remote); (err != nil) != keyexchange.Hybrid {
		t.Fatalf("negotiated fragments cannot carry handshake: %v", err)
	}
}
