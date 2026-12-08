package outer

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestWireguardPreflight(t *testing.T) {
	v := vectors(t)
	encode := func(name string) string { return base64.StdEncoding.EncodeToString(vector(t, v, name)) }
	text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.1/24\nMTU = 1500\nPostUp = echo %%i\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.0.0.2/32\nEndpoint = example.test:51820\n", encode("client_public"), encode("server_public"), encode("psk"))
	if err := CheckWireguard(strings.NewReader(text), testConfig("client")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.ReplaceAll(text, "PresharedKey = "+encode("psk"), "PresharedKey = "+base64.StdEncoding.EncodeToString(make([]byte, 32))),
		strings.ReplaceAll(text, "MTU = 1500", "MTU = 9000"),
		strings.ReplaceAll(text, "AllowedIPs = 10.0.0.2/32", "AllowedIPs = typo"),
		strings.ReplaceAll(text, "PostUp = echo %i", "Unknown = value"),
		strings.ReplaceAll(text, "Endpoint = example.test:51820", "Endpoint = missing-port"),
		strings.ReplaceAll(text, "[Peer]", "[Peer]\nPrivateKey = "+encode("client_public")),
		text + "\n[Peer]\nPublicKey = " + encode("server_public") + "\nPresharedKey = " + encode("psk"),
	} {
		if err := CheckWireguard(strings.NewReader(bad), testConfig("client")); err == nil {
			t.Fatal("accepted invalid interface file")
		}
	}
}
