//go:build goboguard_mlkem

package keyexchange

import (
	"crypto/mlkem"
	"errors"
	"sync"
)

const (
	Hybrid              = true
	Name                = "x25519-mlkem768"
	Construction        = "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s"
	Identifier          = "Goboguard v2"
	InitiationType      = 5
	ResponseType        = 6
	PublicKeySize       = mlkem.EncapsulationKeySize768
	CiphertextSize      = mlkem.CiphertextSize768
	PublicFieldSize     = PublicKeySize + 16
	CiphertextFieldSize = CiphertextSize + 16
)

func Check() error { return nil }

type Key struct {
	mutex sync.RWMutex
	key   *mlkem.DecapsulationKey768
}

func Generate() (*Key, []byte, error) {
	key, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return &Key{key: key}, key.EncapsulationKey().Bytes(), nil
}

func Encapsulate(public []byte) ([]byte, [32]byte, error) {
	var secret [32]byte
	key, err := mlkem.NewEncapsulationKey768(public)
	if err != nil {
		return nil, secret, err
	}
	shared, ciphertext := key.Encapsulate()
	copy(secret[:], shared)
	clear(shared)
	return ciphertext, secret, nil
}

func (key *Key) Decapsulate(ciphertext []byte) ([32]byte, error) {
	var secret [32]byte
	if key == nil || len(ciphertext) != CiphertextSize {
		return secret, errors.New("invalid ML-KEM key or ciphertext length")
	}
	key.mutex.RLock()
	defer key.mutex.RUnlock()
	if key.key == nil {
		return secret, errors.New("ML-KEM private key is closed")
	}
	shared, err := key.key.Decapsulate(ciphertext)
	if err != nil {
		return secret, err
	}
	copy(secret[:], shared)
	clear(shared)
	return secret, nil
}

func (key *Key) Close() {
	if key == nil {
		return
	}
	key.mutex.Lock()
	defer key.mutex.Unlock()
	// crypto/mlkem exposes no erasure API; Go manages the released key's storage.
	key.key = nil
}
