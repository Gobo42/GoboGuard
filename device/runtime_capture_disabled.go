//go:build !goboguard_diagnostics

package device

func (*Device) capture(string, []byte, *Peer)             {}
func (*Device) captureTUNWrite([][]byte, int, int, error) {}
func (*Peer) captureKeys([32]byte, [32]byte, bool)        {}
