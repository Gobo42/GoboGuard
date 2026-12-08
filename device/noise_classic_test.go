//go:build !goboguard_mlkem

package device

import "testing"

func TestClassicWirePreserved(t *testing.T) {
	if NoiseConstruction != "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s" || WGIdentifier != "WireGuard v1 zx2c4 Jason@zx2c4.com" || MessageInitiationType != 1 || MessageResponseType != 2 || MessageInitiationSize != 148 || MessageResponseSize != 92 {
		t.Fatal("classic protocol changed")
	}
	var init MessageInitiation
	var response MessageResponse
	if init.unmarshal(make([]byte, 1348)) == nil || response.unmarshal(make([]byte, 1196)) == nil {
		t.Fatal("hybrid sizes accepted")
	}
	d := randDevice(t)
	defer d.Close()
	if d.ConsumeMessageInitiation(&MessageInitiation{Type: 5}) != nil || d.ConsumeMessageResponse(&MessageResponse{Type: 6}) != nil {
		t.Fatal("hybrid type accepted")
	}
}
