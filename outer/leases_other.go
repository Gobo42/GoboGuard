//go:build !linux

package outer

import "errors"

type leases struct{}

func (*leases) Close() error { return nil }

func (*leases) Replace([]string) error                   { return errors.New("leases require Linux or Android") }
func (b *Bind) EnableLeases(string) error                { return errors.New("leases require Linux or Android") }
func leaseNames([32]byte, []PeerConfig, string) []string { return nil }
