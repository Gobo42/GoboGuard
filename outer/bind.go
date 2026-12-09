// SPDX-License-Identifier: MIT

package outer

import (
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/internal/diagnostics"
)

type PeerConfig struct {
	Public, PSK [32]byte
	Endpoint    conn.Endpoint
}

// PacketEndpoint binds inner delivery to the authenticated outer peer/session.
type PacketEndpoint struct {
	conn.Endpoint
	Public     [32]byte
	SessionID  [16]byte
	Generation uint32
}

type PeerStatus struct {
	Active                            bool
	Queued                            int
	FudgeSeconds                      int64
	SendGeneration, ReceiveGeneration uint32
}

type Bind struct {
	mu                sync.Mutex
	raw               conn.Bind
	config            Config
	budget            *Budget
	peers             map[[32]byte]*runtimePeer
	identifiers       map[[16]byte][]admissionCandidate
	identifierBuckets map[uint64]bool
	identifierEpoch   int64
	startupBucket     uint64
	endpoints         map[string]*runtimePeer
	local             [32]byte
	mtu               int
	open              bool
	ready             bool
	stop, done        chan struct{}
	rng               io.Reader
	clock             func() (int64, time.Duration, error)
	global            tokenBucket
	responses         int64
	controlSender     func([32]byte, []byte) error
	diagnostic        func(string, ...any)
	recorder          *diagnostics.Recorder
	debug             *debugCounters
	debugTicks        atomic.Uint64
	leases            *leases
	leaseNames        []string
}

func NewBind(raw conn.Bind, c Config) (*Bind, error) {
	if raw == nil {
		return nil, errors.New("missing UDP bind")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	epoch, _, err := protocolTime()
	if err != nil {
		return nil, err
	}
	return &Bind{raw: raw, config: c, budget: NewBudget(c.General.MaxStateBytes), peers: make(map[[32]byte]*runtimePeer), identifiers: make(map[[16]byte][]admissionCandidate), identifierBuckets: make(map[uint64]bool), identifierEpoch: -1, startupBucket: uint64(epoch / c.Admission.TimeBucketSeconds), endpoints: make(map[string]*runtimePeer), rng: rand.Reader, clock: protocolTime, mtu: 1500}, nil
}

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if b.leases != nil {
		if err := b.leases.Replace(b.leaseNames); err != nil {
			return nil, 0, err
		}
	}
	fns, actual, err := b.raw.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.open = true
	b.stop = make(chan struct{})
	b.done = make(chan struct{})
	for i, fn := range fns {
		receive := fn
		fns[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := receive(packets, sizes, eps)
			if err != nil {
				if b.debug != nil {
					b.debug.receiveErrors.Add(1)
					b.trace("event=udp_receive_error error=%v", err)
				}
				return n, err
			}
			if n < 0 || n > min(len(packets), len(sizes), len(eps)) {
				return 0, nil
			}
			for j := 0; j < n; j++ {
				if sizes[j] <= 0 || sizes[j] > len(packets[j]) || eps[j] == nil {
					sizes[j] = 0
					continue
				}
				b.mu.Lock()
				if !b.open {
					b.mu.Unlock()
					return 0, net.ErrClosed
				}
				b.capture("udp.rx", packets[j][:sizes[j]], eps[j], nil)
				epoch, now, clockErr := b.clock()
				var inner []byte
				var ep *PacketEndpoint
				if clockErr == nil && b.ready {
					inner, ep = b.receive(packets[j][:sizes[j]], eps[j], epoch, now)
				}
				b.mu.Unlock()
				if inner != nil {
					b.capture("inner.rx", inner, ep, nil)
				}
				sizes[j] = copy(packets[j], inner)
				if len(inner) > len(packets[j]) {
					sizes[j] = 0
				}
				if ep != nil {
					eps[j] = ep
				}
			}
			return n, nil
		}
	}
	go b.run(b.stop, b.done)
	return fns, actual, nil
}

func (b *Bind) Close() error {
	b.mu.Lock()
	if !b.open {
		if b.leases != nil {
			b.leases.Replace(nil)
		}
		b.mu.Unlock()
		return nil
	}
	b.open = false
	if b.leases != nil {
		b.leases.Replace(nil)
	}
	close(b.stop)
	done := b.done
	for _, p := range b.peers {
		b.recoverPeer(p, 0, "Close")
		p.queue.Clear()
	}
	b.mu.Unlock()
	err := b.raw.Close()
	<-done
	return err
}

func (b *Bind) BatchSize() int                                { return b.raw.BatchSize() }
func (b *Bind) SetMark(mark uint32) error                     { return b.raw.SetMark(mark) }
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.raw.ParseEndpoint(s) }
func (b *Bind) PeekLookAtSocketFd4() (int, error) {
	if r, ok := b.raw.(conn.PeekLookAtSocketFd); ok {
		return r.PeekLookAtSocketFd4()
	}
	return -1, errors.New("UDP descriptor unavailable")
}
func (b *Bind) PeekLookAtSocketFd6() (int, error) {
	if r, ok := b.raw.(conn.PeekLookAtSocketFd); ok {
		return r.PeekLookAtSocketFd6()
	}
	return -1, errors.New("UDP descriptor unavailable")
}

func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if ep == nil {
		return ErrPacket
	}
	if tagged, ok := ep.(*PacketEndpoint); ok {
		return b.SendPeer(bufs, ep, tagged.Public, false)
	}
	b.mu.Lock()
	p := b.endpoints[ep.DstToString()]
	b.mu.Unlock()
	if p == nil {
		return ErrPacket
	}
	return b.SendPeer(bufs, ep, p.policy.Public, false)
}

func (b *Bind) SendPeer(bufs [][]byte, ep conn.Endpoint, public [32]byte, control bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open {
		return net.ErrClosed
	}
	if !b.ready {
		return errors.New("outer configuration is incomplete")
	}
	p := b.peers[public]
	if p == nil {
		return errors.New("outer peer is not configured")
	}
	epoch, now, err := b.clock()
	if err != nil {
		return err
	}
	b.checkExpiry(p, now)
	for _, q := range b.peers {
		q.queue.Expire(now)
	}
	for _, inner := range bufs {
		b.capture("inner.tx", inner, ep, nil)
		if p.session == nil {
			if control {
				return ErrExpired
			}
			queued := p.queue.Push(inner, now)
			b.captureQueue(p, inner, queued)
			p.demand = true
			b.start(p, epoch, now)
			continue
		}
		if err := b.sendInner(p, inner, control, now); err != nil {
			return err
		}
	}
	return nil
}

func (b *Bind) Status(public [32]byte) PeerStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.peers[public]
	if p == nil {
		return PeerStatus{}
	}
	status := PeerStatus{Active: p.session != nil, Queued: len(p.queue.packets), FudgeSeconds: p.fudge}
	if p.session != nil {
		status.SendGeneration = p.session.tx.number
		status.ReceiveGeneration = p.session.rx.number
	}
	return status
}
func (b *Bind) StateUsed() int64 { b.mu.Lock(); defer b.mu.Unlock(); return b.budget.Used() }

func (b *Bind) SetControlSender(sender func([32]byte, []byte) error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.controlSender = sender
}

func (b *Bind) Pause() { b.mu.Lock(); b.ready = false; b.mu.Unlock() }

func (b *Bind) SendControl(public [32]byte, sid [16]byte, inner []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.peers[public]
	if !b.open || !b.ready || p == nil || p.session == nil || p.session.id != sid {
		return ErrExpired
	}
	_, now, err := b.clock()
	if err != nil {
		return err
	}
	b.checkExpiry(p, now)
	if p.session == nil {
		return ErrExpired
	}
	return b.sendInner(p, inner, true, now)
}

// InvalidateNetwork discards association state while retaining bounded ordinary
// queued packets and the separately learned server clock correction.
func (b *Bind) InvalidateNetwork() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.trace("event=network_invalidated")
	_, now, err := b.clock()
	if err != nil {
		b.ready = false
		return
	}
	for _, p := range b.peers {
		if p.session != nil {
			b.recoverPeer(p, now, "InvalidateNetwork")
		} else if p.policy.Endpoint != nil {
			p.policy.Endpoint.ClearSrc()
		}
	}
}

func (b *Bind) InvalidatePeer(public [32]byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.trace("event=peer_source_invalidated")
	_, now, err := b.clock()
	if err != nil {
		b.ready = false
		return
	}
	if p := b.peers[public]; p != nil {
		if p.session != nil {
			b.recoverPeer(p, now, "InvalidatePeer")
		} else if p.policy.Endpoint != nil {
			p.policy.Endpoint.ClearSrc()
		}
	}
}

// Destroy releases credentials and lease descriptors when the device is closed.
// Close alone preserves configuration for the normal down/up lifecycle.
func (b *Bind) Destroy() {
	b.Close()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.leases != nil {
		b.leases.Close()
		b.leases = nil
	}
	for _, p := range b.peers {
		clear(p.policy.PSK[:])
		clear(p.secrets.admission[:])
		clear(p.secrets.base[:])
		clear(p.secrets.idKey[:])
		clear(p.admissions)
	}
	b.peers = nil
	b.identifiers = nil
	b.identifierBuckets = nil
	b.endpoints = nil
	b.leaseNames = nil
	b.ready = false
	b.budget = NewBudget(b.config.General.MaxStateBytes)
}

func (b *Bind) SetDiagnosticLogger(logger func(string, ...any)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.diagnostic = logger
}
