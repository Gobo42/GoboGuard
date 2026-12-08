//go:build !goboguard_mlkem

package keyexchange

import "errors"

const (
	Hybrid              = false
	Name                = "classic"
	Construction        = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	Identifier          = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	InitiationType      = 1
	ResponseType        = 2
	PublicKeySize       = 0
	CiphertextSize      = 0
	PublicFieldSize     = 0
	CiphertextFieldSize = 0
)

type Key struct{}

func Check() error                    { return nil }
func (*Key) Close()                   {}
func Generate() (*Key, []byte, error) { return nil, nil, errors.New("ML-KEM is not compiled in") }
func Encapsulate([]byte) ([]byte, [32]byte, error) {
	return nil, [32]byte{}, errors.New("ML-KEM is not compiled in")
}
func (*Key) Decapsulate([]byte) ([32]byte, error) {
	return [32]byte{}, errors.New("ML-KEM is not compiled in")
}
