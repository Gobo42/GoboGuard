// SPDX-License-Identifier: MIT

package outer

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

type tokenBucket struct {
	tokens      float64
	at          time.Duration
	initialized bool
}

func (r *tokenBucket) allow(now time.Duration, rate, burst int64) bool {
	if !r.initialized {
		r.tokens = float64(burst)
		r.at = now
		r.initialized = true
	}
	if now > r.at {
		r.tokens = min(float64(burst), r.tokens+(now-r.at).Seconds()*float64(rate))
		r.at = now
	}
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
}

type delayedReply struct {
	id uint64
	at time.Duration
}
type runtimePeer struct {
	policy                                             PeerConfig
	secrets                                            Secrets
	session                                            *Session
	client                                             *ClientExchange
	server                                             *ServerExchange
	candidate, endpoint                                conn.Endpoint
	fragments                                          *reassembler
	queue                                              *packetQueue
	fudge                                              int64
	demand                                             bool
	attempts                                           int64
	nextAttempt, blockedUntil, lastLive, nextHeartbeat time.Duration
	burstID, highestBurst, lastClockID                 uint64
	outstanding                                        map[uint64]time.Duration
	replies                                            []delayedReply
	rate                                               tokenBucket
	lastDiagnostic                                     string
}

func endpointString(e conn.Endpoint) string {
	if e == nil {
		return ""
	}
	return e.DstToString()
}

func (b *Bind) report(p *runtimePeer, err error) {
	message := err.Error()
	if message == p.lastDiagnostic {
		return
	}
	p.lastDiagnostic = message
	if b.diagnostic != nil {
		b.diagnostic("Outer session: %s", message)
	}
}

func (b *Bind) Configure(local [32]byte, policies []PeerConfig, mtu int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.config.CheckMTU(mtu); err != nil {
		return err
	}
	if int64(len(policies)) > b.config.General.MaxPeers {
		return errors.New("too many outer peers")
	}
	seenPeers := make(map[[32]byte]bool)
	seenPSKs := make(map[[32]byte]bool)
	seenIDs := make(map[[16]byte]bool)
	seenEndpoints := make(map[string]bool)
	for _, p := range policies {
		client, server := p.Public, local
		if b.config.General.Role == "client" {
			client, server = local, p.Public
		}
		if _, err := NewSecrets(client, server, p.PSK, b.config.Profile()); err != nil {
			return err
		}
		id := PeerIdentifier(client)
		ep := endpointString(p.Endpoint)
		if seenPeers[p.Public] || seenPSKs[p.PSK] || (b.config.General.Role == "server" && seenIDs[id]) || (b.config.General.Role == "client" && (ep == "" || seenEndpoints[ep])) {
			return errors.New("duplicate or incomplete outer peer policy")
		}
		seenPeers[p.Public] = true
		seenPSKs[p.PSK] = true
		seenIDs[id] = true
		seenEndpoints[ep] = true
	}
	same := b.local == local && b.mtu == mtu && len(policies) == len(b.peers)
	for _, p := range policies {
		old := b.peers[p.Public]
		if old == nil || old.policy.PSK != p.PSK || endpointString(old.policy.Endpoint) != endpointString(p.Endpoint) {
			same = false
		}
	}
	if same {
		b.ready = true
		return nil
	}
	// Charge worst-case fixed per-peer maps, queues, pending flights, heartbeat
	// records and four replay bitmaps before creating any retained peer state.
	perPeer := int64(16384) + 4*b.config.Replay.WindowPackets/8 + 2*b.config.Fragmentation.MaxPendingPerPeer*128 + b.config.Recovery.QueueMaxPackets*32 + b.config.Heartbeat.MaxOutstandingBursts*64 + b.config.Heartbeat.MaxPendingResponsesPerPeer*64
	charge := int64(len(policies)) * perPeer
	if charge > b.config.General.MaxStateBytes-262144 {
		return ErrBudget
	}
	names := leaseNames(local, policies, b.config.General.Role)
	if b.leases != nil {
		if err := b.leases.Replace(names); err != nil {
			return err
		}
	}
	b.leaseNames = names
	corrections := make(map[[32]byte]int64)
	if b.local == local {
		for _, policy := range policies {
			if old := b.peers[policy.Public]; old != nil && old.policy.PSK == policy.PSK {
				corrections[policy.Public] = old.fudge
			}
		}
	}
	for _, p := range b.peers {
		b.recoverPeer(p, 0, "Configure")
		p.queue.Clear()
		clear(p.policy.PSK[:])
		clear(p.secrets.admission[:])
		clear(p.secrets.base[:])
	}
	b.budget = NewBudget(b.config.General.MaxStateBytes)
	if len(policies) > 0 && !b.budget.reserve(charge+262144) {
		return ErrBudget
	}
	b.peers = make(map[[32]byte]*runtimePeer)
	b.identifiers = make(map[[16]byte]*runtimePeer)
	b.endpoints = make(map[string]*runtimePeer)
	b.responses = 0
	b.local = local
	b.mtu = mtu
	for _, policy := range policies {
		client, server := policy.Public, local
		if b.config.General.Role == "client" {
			client, server = local, policy.Public
		}
		secrets, _ := NewSecrets(client, server, policy.PSK, b.config.Profile())
		p := &runtimePeer{policy: policy, secrets: secrets, queue: newPacketQueue(b.config, b.budget), fudge: b.config.Admission.InitialFudgeSeconds, demand: true}
		if correction, ok := corrections[policy.Public]; ok {
			p.fudge = correction
		}
		b.peers[policy.Public] = p
		if b.config.General.Role == "server" {
			b.identifiers[secrets.id] = p
		} else {
			b.endpoints[endpointString(policy.Endpoint)] = p
		}
	}
	b.ready = true
	return nil
}

func (b *Bind) random(lo, hi int64) (int64, error) {
	if hi < lo {
		return 0, ErrPacket
	}
	n, err := rand.Int(b.rng, big.NewInt(hi-lo+1))
	if err != nil {
		return 0, errors.Join(ErrRandom, err)
	}
	return n.Int64() + lo, nil
}

func (b *Bind) interval(lo, hi int64) (time.Duration, error) {
	n, err := b.random(lo*1000, hi*1000)
	return time.Duration(n) * time.Millisecond, err
}

func (b *Bind) emitFlight(wire []byte, ep conn.Endpoint, e *exchange) error {
	_, now, err := b.clock()
	if err != nil {
		return err
	}
	if !e.live(now) {
		return ErrExpired
	}
	return b.emit(wire, ep)
}

func (b *Bind) emitSession(wire []byte, p *runtimePeer) error {
	_, now, err := b.clock()
	if err != nil {
		return err
	}
	b.checkExpiry(p, now)
	if p.session == nil {
		return ErrExpired
	}
	return b.emit(wire, p.endpoint)
}

func (b *Bind) emitReady(wire []byte, p *runtimePeer, e *ServerExchange) error {
	_, now, err := b.clock()
	if err != nil {
		return err
	}
	if now < e.committed || now-e.committed >= seconds(b.config.Establishment.TimeoutSeconds) {
		return ErrExpired
	}
	return b.emitSession(wire, p)
}

func (b *Bind) emit(wire []byte, ep conn.Endpoint) error {
	if ep == nil {
		return ErrPacket
	}
	err := b.raw.Send([][]byte{wire}, ep)
	if b.debug != nil {
		if err != nil {
			b.debug.sendErrors++
			b.trace("event=udp_send_error size=%d error=%v", len(wire), err)
		} else {
			b.debug.tx++
		}
	}
	return err
}

func (b *Bind) pendingCount() int64 {
	n := int64(0)
	for _, p := range b.peers {
		if p.client != nil || (p.server != nil && p.server.state == 0) {
			n++
		}
	}
	return n
}

func (b *Bind) start(p *runtimePeer, epoch int64, now time.Duration) {
	if b.config.General.Role != "client" || p.session != nil || p.client != nil || !p.demand || now < p.nextAttempt || now < p.blockedUntil || b.pendingCount() >= b.config.Admission.MaxPendingSessions {
		return
	}
	p.attempts++
	e, a, err := StartClient(p.secrets, b.config, b.mtu, epoch, p.fudge, now, b.rng)
	if err != nil {
		b.report(p, err)
		b.attemptFailed(p, now)
		return
	}
	p.client = e
	p.candidate = p.policy.Endpoint
	b.trace("event=establishment_start attempt=%d epoch=%d fudge_s=%d boot_ms=%d", p.attempts, epoch, p.fudge, now.Milliseconds())
	b.emitFlight(a, p.candidate, &e.exchange)
}

func (b *Bind) dropPending(p *runtimePeer) {
	if p.server != nil {
		p.server.clearSecrets()
	}
	if endpointString(p.candidate) != endpointString(p.endpoint) {
		delete(b.endpoints, endpointString(p.candidate))
	}
	p.server = nil
	p.candidate = nil
}

func (b *Bind) attemptFailed(p *runtimePeer, now time.Duration) {
	b.trace("event=establishment_failed attempt=%d boot_ms=%d", p.attempts, now.Milliseconds())
	if p.client != nil {
		p.client.clearSecrets()
	}
	p.client = nil
	p.candidate = nil
	if p.attempts >= b.config.Recovery.MaxAttempts {
		p.queue.Clear()
		p.demand = false
		p.attempts = 0
		p.blockedUntil = now + seconds(b.config.Recovery.RetryMaxSeconds)
		return
	}
	delay := b.config.Recovery.RetryInitialSeconds
	for i := int64(1); i < p.attempts && delay < b.config.Recovery.RetryMaxSeconds; i++ {
		delay = min(delay*2, b.config.Recovery.RetryMaxSeconds)
	}
	p.nextAttempt = now + seconds(delay)
}

func (b *Bind) recoverPeer(p *runtimePeer, now time.Duration, reason string) {
	b.trace("event=recover reason=%s active=%t queued=%d live_age_ms=%d", reason, p.session != nil, len(p.queue.packets), (now - p.lastLive).Milliseconds())
	if p.policy.Endpoint != nil {
		p.policy.Endpoint.ClearSrc()
	}
	if p.fragments != nil {
		p.fragments.Clear()
		p.fragments = nil
	}
	if p.session != nil {
		p.session.clear()
		p.session = nil
	}
	for ep, owner := range b.endpoints {
		if owner == p {
			delete(b.endpoints, ep)
		}
	}
	if b.config.General.Role == "client" {
		b.endpoints[endpointString(p.policy.Endpoint)] = p
	}
	if p.client != nil {
		p.client.clearSecrets()
	}
	if p.server != nil {
		p.server.clearSecrets()
	}
	p.client = nil
	p.server = nil
	p.candidate = nil
	p.endpoint = nil
	p.demand = true
	p.attempts = 0
	p.nextAttempt = now
	b.responses -= int64(len(p.replies))
	p.replies = nil
	p.outstanding = nil
	p.burstID = 0
	p.highestBurst = 0
	p.lastClockID = 0
}

func (b *Bind) checkExpiry(p *runtimePeer, now time.Duration) {
	if p.session == nil {
		return
	}
	s := p.session
	if now < p.lastLive || now-p.lastLive >= seconds(b.config.Heartbeat.LivenessTimeoutSeconds) || now < s.tx.born || now-s.tx.born >= seconds(b.config.Rekey.MaxKeyAgeSeconds) || now < s.rx.born || now-s.rx.born >= seconds(b.config.Rekey.MaxKeyAgeSeconds) || int64(s.tx.counter) >= b.config.Rekey.MaxPacketsPerKey {
		b.recoverPeer(p, now, "liveness_or_key_limit")
		return
	}
	if (s.update != nil && (now < s.update.started || now-s.update.started >= seconds(b.config.Rekey.TimeoutSeconds))) || (s.staged != nil && (now < s.staged.born || now-s.staged.born >= seconds(b.config.Rekey.TimeoutSeconds))) {
		b.recoverPeer(p, now, "rekey_timeout")
	}
}

func (b *Bind) activate(p *runtimePeer, s *Session, ep conn.Endpoint, now time.Duration) error {
	if owner := b.endpoints[endpointString(ep)]; owner != nil && owner != p {
		return ErrPacket
	}
	if p.fragments != nil {
		p.fragments.Clear()
	}
	if p.session != nil {
		p.session.clear()
	}
	for old, owner := range b.endpoints {
		if owner == p {
			delete(b.endpoints, old)
		}
	}
	p.session = s
	b.trace("event=session_active boot_ms=%d", now.Milliseconds())
	s.clock = b.clock
	p.endpoint = ep
	p.fragments = newReassembler(b.config, s.limits, b.budget)
	s.rx.fragments = p.fragments
	p.lastLive = now
	p.demand = false
	b.responses -= int64(len(p.replies))
	p.replies = nil
	p.outstanding = make(map[uint64]time.Duration)
	p.burstID = 0
	p.highestBurst = 0
	p.lastClockID = 0
	b.endpoints[endpointString(ep)] = p
	if b.config.General.Role == "client" {
		d, err := b.interval(b.config.Heartbeat.IntervalMinSeconds, b.config.Heartbeat.IntervalMaxSeconds)
		if err != nil {
			attempts := p.attempts
			b.recoverPeer(p, now, "activate")
			p.attempts = attempts
			b.attemptFailed(p, now)
			return err
		}
		p.nextHeartbeat = now + d
	}
	p.attempts = 0
	p.lastDiagnostic = ""
	return nil
}

func (b *Bind) releaseQueue(p *runtimePeer, now time.Duration) {
	if p.session == nil || p.session.update != nil {
		return
	}
	for _, inner := range p.queue.Drain(now) {
		if p.session == nil {
			break
		}
		if err := b.sendInner(p, inner, false, now); err != nil {
			break
		}
	}
}

func (b *Bind) sendInner(p *runtimePeer, inner []byte, control bool, now time.Duration) error {
	if p.session.update != nil && !control {
		kind := uint32(0)
		if len(inner) >= 4 {
			kind = binary.LittleEndian.Uint32(inner)
		}
		if kind < 1 || kind > 3 {
			p.queue.Push(inner, now)
			return nil
		}
	}
	wires, err := p.session.Packets(inner, now, b.rng)
	if err != nil {
		b.recoverPeer(p, now, "sendInner")
		return err
	}
	for _, wire := range wires {
		if err := b.emitSession(wire, p); err != nil {
			return err
		}
	}
	return nil
}

func (b *Bind) receive(wire []byte, ep conn.Endpoint, epoch int64, now time.Duration) ([]byte, *PacketEndpoint) {
	accepted := false
	if b.debug != nil {
		b.debug.rx++
		defer func() {
			if !accepted {
				b.debug.rejected++
			}
		}()
	}
	if ep == nil || len(wire) > int(b.config.Fragmentation.MaxDatagramBytes) {
		return nil, nil
	}
	address := ep.DstToString()
	p := b.endpoints[address]
	if p != nil {
		b.checkExpiry(p, now)
		if p.session != nil && endpointString(p.endpoint) == address {
			if f, err := p.session.open(wire, now); err == nil {
				accepted = true
				var inner []byte
				switch f.Kind {
				case Data:
					if b.debug != nil {
						b.debug.data++
					}
					inner = f.Payload
					if p.session.permitData(f.Generation) {
						p.lastLive = now
					}
				case Fragment:
					if r := p.session.fragmentsFor(f.Generation); r != nil {
						if data, err := r.Add(f.Payload, now); err == nil {
							inner = data
							p.lastLive = now
						} else if b.debug != nil {
							b.debug.fragmentRejected++
						}
					}
				case HeartbeatBurst:
					if b.debug != nil {
						b.debug.heartbeat++
					}
					b.acceptBurst(p, f.Payload, now)
				case HeartbeatReply:
					if b.debug != nil {
						b.debug.reply++
					}
					b.acceptReply(p, f.Payload, epoch, now)
				}
				if inner != nil {
					return inner, &PacketEndpoint{ep, p.policy.Public, p.session.id, f.Generation}
				}
				return nil, nil
			}
		}
		if p.client != nil && endpointString(p.candidate) == address {
			if len(wire) == 92 {
				finish, err := p.client.ReceiveHello(wire, now, b.rng)
				if errors.Is(err, ErrCapabilities) {
					b.report(p, err)
				}
				if errors.Is(err, ErrRandom) {
					b.attemptFailed(p, now)
					return nil, nil
				}
				if err == nil && finish != nil {
					accepted = true
					b.trace("event=server_hello_received")
					b.emitFlight(finish, ep, &p.client.exchange)
				}
			} else if len(wire) == 72 {
				if s, err := p.client.ReceiveReady(wire, now); err == nil {
					accepted = true
					b.trace("event=server_ready_received")
					_, fresh, clockErr := b.clock()
					if clockErr != nil || !p.client.live(fresh) {
						s.clear()
						b.attemptFailed(p, fresh)
						return nil, nil
					}
					if b.activate(p, s, ep, fresh) == nil {
						p.client = nil
						p.candidate = nil
						b.releaseQueue(p, now)
					}
				}
			}
			return nil, nil
		}
		if p.server != nil && endpointString(p.candidate) == address && len(wire) == 124 {
			if s, ready, err := p.server.ReceiveFinish(wire, now, b.rng); err == nil {
				accepted = true
				if s == nil {
					b.emitReady(ready, p, p.server)
				} else {
					_, fresh, clockErr := b.clock()
					if clockErr != nil || !p.server.live(fresh) {
						s.clear()
						b.dropPending(p)
						return nil, nil
					}
					if b.activate(p, s, ep, fresh) != nil {
						return nil, nil
					}
					b.emitReady(ready, p, p.server)
					b.releaseQueue(p, now)
				}
			} else if errors.Is(err, ErrCapabilities) {
				b.report(p, err)
			} else if errors.Is(err, ErrRandom) {
				if endpointString(p.candidate) != endpointString(p.endpoint) {
					delete(b.endpoints, endpointString(p.candidate))
				}
				p.server = nil
				p.candidate = nil
			}
			return nil, nil
		}
	}
	if b.config.General.Role != "server" || len(wire) != AdmissionSize {
		return nil, nil
	}
	if !b.global.allow(now, b.config.Admission.GlobalRatePerSecond, b.config.Admission.GlobalRateBurst) {
		return nil, nil
	}
	admitted := b.identifiers[[16]byte(wire[24:40])]
	if admitted == nil || (p != nil && p != admitted) || !admitted.rate.allow(now, b.config.Admission.PerPeerRatePerSecond, b.config.Admission.PerPeerRateBurst) {
		return nil, nil
	}
	p = admitted
	b.checkExpiry(p, now)
	if p.server != nil && !p.server.live(now) && p.server.state == 0 {
		if endpointString(p.candidate) != endpointString(p.endpoint) {
			delete(b.endpoints, endpointString(p.candidate))
		}
		p.server = nil
		p.candidate = nil
	}
	if p.server != nil && p.server.state == 0 {
		if endpointString(p.candidate) == address && bytes.Equal(wire, p.server.admission) {
			if hello, err := p.server.Retry(now); err == nil && hello != nil {
				b.emitFlight(hello, ep, &p.server.exchange)
			}
		}
		return nil, nil
	}
	if b.pendingCount() >= b.config.Admission.MaxPendingSessions {
		return nil, nil
	}
	e, hello, err := AcceptClient(p.secrets, b.config, b.mtu, wire, epoch, now, b.rng)
	if err == nil {
		accepted = true
		p.server = e
		p.candidate = ep
		b.endpoints[address] = p
		b.emitFlight(hello, ep, &p.server.exchange)
	}
	return nil, nil
}

func (b *Bind) acceptBurst(p *runtimePeer, payload []byte, now time.Duration) {
	id := binary.BigEndian.Uint64(payload)
	if id == 0 || id <= p.highestBurst {
		return
	}
	p.highestBurst = id
	b.trace("event=heartbeat_rx id=%d", id)
	p.lastLive = now
	if int64(len(p.replies)) >= b.config.Heartbeat.MaxPendingResponsesPerPeer || b.responses >= b.config.Heartbeat.MaxPendingResponsesGlobal {
		return
	}
	delay, err := b.interval(b.config.Heartbeat.ResponseDelayMinSeconds, b.config.Heartbeat.ResponseDelayMaxSeconds)
	if err != nil {
		b.recoverPeer(p, now, "acceptBurst")
		return
	}
	p.replies = append(p.replies, delayedReply{id, now + delay})
	b.responses++
}

func (b *Bind) acceptReply(p *runtimePeer, payload []byte, epoch int64, now time.Duration) {
	id := binary.BigEndian.Uint64(payload)
	sent, ok := p.outstanding[id]
	if !ok || id <= p.lastClockID || now < sent || now-sent > seconds(b.config.Heartbeat.ClockSampleMaxAgeSeconds) {
		return
	}
	server := binary.BigEndian.Uint64(payload[8:])
	if server > math.MaxInt64 || epoch < 0 {
		return
	}
	p.fudge = int64(server) - epoch
	b.trace("event=heartbeat_reply_rx id=%d server_epoch=%d local_epoch=%d fudge_s=%d age_ms=%d", id, server, epoch, p.fudge, (now - sent).Milliseconds())
	p.lastClockID = id
	p.lastLive = now
	for old := range p.outstanding {
		if old <= id {
			delete(p.outstanding, old)
		}
	}
}

func (b *Bind) heartbeat(p *runtimePeer, now time.Duration) {
	if p.burstID == math.MaxUint64 {
		b.recoverPeer(p, now, "heartbeat")
		return
	}
	p.burstID++
	if int64(len(p.outstanding)) >= b.config.Heartbeat.MaxOutstandingBursts {
		oldest := uint64(math.MaxUint64)
		for id := range p.outstanding {
			oldest = min(oldest, id)
		}
		delete(p.outstanding, oldest)
	}
	p.outstanding[p.burstID] = now
	count, err := b.random(b.config.Heartbeat.BurstMinPackets, b.config.Heartbeat.BurstMaxPackets)
	if err != nil {
		b.recoverPeer(p, now, "heartbeat")
		return
	}
	b.trace("event=heartbeat_tx id=%d packets=%d boot_ms=%d", p.burstID, count, now.Milliseconds())
	payload := bucketBytes(p.burstID)
	for i := int64(0); i < count; i++ {
		padding, err := b.random(b.config.Heartbeat.PaddingMinBytes, int64(p.session.limits.Padding))
		if err != nil {
			b.recoverPeer(p, now, "heartbeat")
			return
		}
		wire, err := p.session.seal(HeartbeatBurst, payload, uint16(padding), now, b.rng)
		if err != nil {
			b.recoverPeer(p, now, "heartbeat")
			return
		}
		if err := b.emitSession(wire, p); err == ErrExpired {
			return
		}
	}
	delay, err := b.interval(b.config.Heartbeat.IntervalMinSeconds, b.config.Heartbeat.IntervalMaxSeconds)
	if err != nil {
		b.recoverPeer(p, now, "heartbeat")
		return
	}
	p.nextHeartbeat = now + delay
}

func (b *Bind) replyHeartbeat(p *runtimePeer, id uint64, now time.Duration) {
	count, err := b.random(b.config.Heartbeat.ResponseBurstMinPackets, b.config.Heartbeat.ResponseBurstMaxPackets)
	if err != nil {
		b.recoverPeer(p, now, "replyHeartbeat")
		return
	}
	for i := int64(0); i < count; i++ {
		epoch, sent, err := b.clock()
		if err != nil || epoch < 0 {
			b.recoverPeer(p, now, "replyHeartbeat")
			return
		}
		wire, err := p.session.seal(HeartbeatReply, join(bucketBytes(id), bucketBytes(uint64(epoch))), 0, sent, b.rng)
		if err != nil {
			b.recoverPeer(p, now, "replyHeartbeat")
			return
		}
		if err := b.emitSession(wire, p); err == ErrExpired {
			return
		}
	}
}

type controlAction struct {
	public [32]byte
	record []byte
}

func (b *Bind) tick(epoch int64, now time.Duration) []controlAction {
	var actions []controlAction
	for _, p := range b.peers {
		p.queue.Expire(now)
		b.checkExpiry(p, now)
		if p.client != nil {
			if !p.client.live(now) {
				b.attemptFailed(p, now)
			} else if wire, err := p.client.Retry(now); err == nil && wire != nil {
				b.emitFlight(wire, p.candidate, &p.client.exchange)
			}
		}
		if p.server != nil {
			if p.server.state == 0 && !p.server.live(now) {
				if endpointString(p.candidate) != endpointString(p.endpoint) {
					delete(b.endpoints, endpointString(p.candidate))
				}
				p.server = nil
				p.candidate = nil
			} else if p.server.state == 0 {
				if wire, err := p.server.Retry(now); err == nil && wire != nil {
					b.emitFlight(wire, p.candidate, &p.server.exchange)
				}
			} else if p.server.state == 1 && now-p.server.committed >= seconds(b.config.Establishment.TimeoutSeconds) {
				p.server = nil
				p.candidate = nil
			}
		}
		if p.session == nil {
			b.start(p, epoch, now)
			continue
		}
		p.fragments.Expire(now)
		if p.session.previous != nil && p.session.previous.fragments != nil {
			p.session.previous.fragments.Expire(now)
		}
		records, err := p.session.rekeyTick(now, b.rng)
		if err != nil {
			b.recoverPeer(p, now, "tick")
			continue
		}
		for _, record := range records {
			if c, parseErr := ParseControl(record); parseErr == nil {
				b.trace("event=rekey_tx op=%d direction=%d generation=%d", c.Op, c.Direction, c.Generation)
			}
			actions = append(actions, controlAction{p.policy.Public, record})
		}
		if p.session.update != nil {
			continue
		}
		if b.config.General.Role == "client" {
			for id, at := range p.outstanding {
				if now < at || now-at > seconds(b.config.Heartbeat.ClockSampleMaxAgeSeconds) {
					delete(p.outstanding, id)
				}
			}
			if now >= p.nextHeartbeat {
				b.heartbeat(p, now)
			}
		} else {
			for i := 0; i < len(p.replies) && p.session != nil; {
				if now < p.replies[i].at {
					i++
					continue
				}
				reply := p.replies[i]
				p.replies = append(p.replies[:i], p.replies[i+1:]...)
				b.responses--
				b.replyHeartbeat(p, reply.id, now)
			}
		}
	}
	return actions
}

func (b *Bind) run(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	b.trace("event=maintenance_start")
	defer b.trace("event=maintenance_stop")
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			b.mu.Lock()
			var actions []controlAction
			if b.open && b.ready {
				epoch, now, err := b.clock()
				if err == nil {
					actions = b.tick(epoch, now)
				} else if b.debugTicks.Load()%100 == 0 {
					b.trace("event=maintenance_clock_error error=%v", err)
				}
			}
			sender := b.controlSender
			b.mu.Unlock()
			if sender != nil {
				for _, action := range actions {
					if err := sender(action.public, action.record); err != nil {
						b.trace("event=rekey_send_error error=%v", err)
					}
				}
			}
			if b.debug != nil {
				b.debugTicks.Add(1)
			}
		}
	}
}
