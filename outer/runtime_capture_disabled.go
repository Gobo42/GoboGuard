//go:build !goboguard_diagnostics

package outer

import (
	"golang.zx2c4.com/wireguard/conn"
	"time"
)

func (*Bind) capture(string, []byte, conn.Endpoint, error)     {}
func (*Bind) captureSecrets(*runtimePeer)                      {}
func (*Bind) captureExchange(*exchange, uint64)                {}
func (*Bind) captureQueue(*runtimePeer, []byte, bool)          {}
func (*Bind) captureReset(*runtimePeer, time.Duration, string) {}
func (*Session) captureKeys(string)                            {}
func (*Session) captureFrame(string, Frame)                    {}

func (*Bind) captureAcceptedExchange(*runtimePeer, *ServerExchange, []byte, int64) {}
