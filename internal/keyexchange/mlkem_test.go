//go:build goboguard_mlkem

package keyexchange

import (
	"bytes"
	"crypto/mlkem"
	"sync"
	"testing"
)

func TestMLKEMRoundTripAndClose(t *testing.T) {
	if err := Check(); err != nil {
		t.Fatal(err)
	}
	for range 16 {
		key, public, err := Generate()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Close)
		goPublic, err := mlkem.NewEncapsulationKey768(public)
		if err != nil {
			t.Fatal(err)
		}
		want, ciphertext := goPublic.Encapsulate()
		got, err := key.Decapsulate(ciphertext)
		if err != nil || !bytes.Equal(got[:], want) {
			t.Fatal("decapsulation wrapper disagrees with the standard API", err)
		}
		ciphertext[0] ^= 1
		rejected, err := key.Decapsulate(ciphertext)
		if err != nil || rejected == got {
			t.Fatal("implicit rejection failed", err)
		}
		key.Close()
		key.Close()
		if _, err := key.Decapsulate(ciphertext); err == nil {
			t.Fatal("closed key accepted")
		}
	}
	goKey, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{7}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, secret, err := Encapsulate(goKey.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	want, err := goKey.Decapsulate(ciphertext)
	if err != nil || !bytes.Equal(secret[:], want) {
		t.Fatal("encapsulation wrapper disagrees with the standard API", err)
	}
}

func TestMLKEMRejectsInvalidInputs(t *testing.T) {
	key, public, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	for _, input := range [][]byte{nil, public[:len(public)-1], append(append([]byte{}, public...), 0), bytes.Repeat([]byte{255}, PublicKeySize)} {
		if _, secret, err := Encapsulate(input); err == nil || secret != [32]byte{} {
			t.Fatal("invalid public key accepted")
		}
	}
	for _, input := range [][]byte{nil, make([]byte, CiphertextSize-1), make([]byte, CiphertextSize+1)} {
		if secret, err := key.Decapsulate(input); err == nil || secret != [32]byte{} {
			t.Fatal("invalid ciphertext length accepted")
		}
	}
	var absent *Key
	if secret, err := absent.Decapsulate(make([]byte, CiphertextSize)); err == nil || secret != [32]byte{} {
		t.Fatal("nil key accepted")
	}
	absent.Close()
}

func TestMLKEMConcurrentClose(t *testing.T) {
	key, public, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, _, err := Encapsulate(public)
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 16 {
				_, _ = key.Decapsulate(ciphertext)
			}
			key.Close()
		}()
	}
	workers.Wait()
}
