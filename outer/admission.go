package outer

import (
	"bytes"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

type admissionCandidate struct {
	peer   *runtimePeer
	bucket uint64
}

func (b *Bind) bucketRange(epoch int64) (uint64, uint64) {
	current := uint64(epoch / b.config.Admission.TimeBucketSeconds)
	skew := uint64(b.config.Admission.ClockSkewSeconds / b.config.Admission.TimeBucketSeconds)
	lo := uint64(0)
	if current >= skew {
		lo = current - skew
	}
	return lo, current + skew
}

func (b *Bind) eligibleBucket(bucket uint64, epoch int64) bool {
	if epoch < 0 {
		return false
	}
	lo, hi := b.bucketRange(epoch)
	return bucket >= lo && bucket <= hi
}

func (b *Bind) pruneAdmissions(p *runtimePeer, epoch int64) {
	for nonce, bucket := range p.admissions {
		if !b.eligibleBucket(bucket, epoch) {
			delete(p.admissions, nonce)
		}
	}
}

func (b *Bind) addIdentifier(id [16]byte, candidate admissionCandidate) {
	if len(b.identifiers[id]) < 4 {
		b.identifiers[id] = append(b.identifiers[id], candidate)
	}
}

func (b *Bind) refreshIdentifiers(epoch int64) {
	if b.config.General.Role != "server" || epoch < 0 {
		return
	}
	current := epoch / b.config.Admission.TimeBucketSeconds
	if current == b.identifierEpoch {
		return
	}
	lo, hi := b.bucketRange(epoch)
	for id, candidates := range b.identifiers {
		kept := candidates[:0]
		for _, c := range candidates {
			if c.bucket >= lo && c.bucket <= hi {
				kept = append(kept, c)
			}
		}
		if len(kept) == 0 {
			delete(b.identifiers, id)
		} else {
			b.identifiers[id] = kept
		}
	}
	for bucket := range b.identifierBuckets {
		if bucket < lo || bucket > hi {
			delete(b.identifierBuckets, bucket)
		}
	}
	for bucket := lo; bucket <= hi; bucket++ {
		if b.identifierBuckets[bucket] {
			continue
		}
		for _, p := range b.peers {
			b.addIdentifier(p.secrets.rotatingIdentifier(bucket), admissionCandidate{p, bucket})
		}
		b.identifierBuckets[bucket] = true
	}
	for _, p := range b.peers {
		b.pruneAdmissions(p, epoch)
	}
	b.identifierEpoch = current
}

// Retain addresses independently for active, pending and committed exchanges.
func (b *Bind) syncEndpoints(p *runtimePeer) {
	for address, owner := range b.endpoints {
		if owner == p {
			delete(b.endpoints, address)
		}
	}
	for _, ep := range []conn.Endpoint{p.endpoint, p.candidate, p.pendingEndpoint, p.committedEndpoint} {
		if ep != nil {
			b.endpoints[endpointString(ep)] = p
		}
	}
	if b.config.General.Role == "client" && p.policy.Endpoint != nil {
		b.endpoints[endpointString(p.policy.Endpoint)] = p
	}
}

func (b *Bind) receiveAdmission(wire []byte, ep conn.Endpoint, owner *runtimePeer, epoch int64, now time.Duration) bool {
	if b.config.General.Role != "server" || epoch < 0 || len(wire) < AdmissionMinSize || len(wire) > AdmissionMaxSize {
		return false
	}
	b.refreshIdentifiers(epoch)
	for _, candidate := range b.identifiers[[16]byte(wire[24:40])] {
		p, bucket := candidate.peer, candidate.bucket
		if (owner != nil && owner != p) || !p.secrets.verifyAdmission(wire, bucket) {
			continue
		}
		if bucket <= b.startupBucket {
			return false
		}
		b.checkExpiry(p, now)
		if p.pending != nil && !p.pending.live(now) {
			b.dropPending(p)
		}
		if p.pending != nil && endpointString(p.pendingEndpoint) == endpointString(ep) && bytes.Equal(wire, p.pending.admission) {
			if hello, err := p.pending.Retry(now); err == nil && hello != nil {
				b.emitFlight(hello, ep, &p.pending.exchange)
			}
			return true
		}
		b.pruneAdmissions(p, epoch)
		nonce := [24]byte(wire[:24])
		if _, seen := p.admissions[nonce]; seen || int64(len(p.admissions)) >= b.config.Admission.ReplayCacheEntries {
			return false
		}
		if !p.rate.allow(now, b.config.Admission.PerPeerRatePerSecond, b.config.Admission.PerPeerRateBurst) || !b.global.allow(now, b.config.Admission.GlobalRatePerSecond, b.config.Admission.GlobalRateBurst) {
			return false
		}
		if p.pending == nil && b.pendingCount() >= b.config.Admission.MaxPendingSessions {
			return false
		}
		e, hello, err := acceptClient(p.secrets, b.config, b.mtu, wire, bucket, now, b.rng)
		if err != nil {
			return false
		}
		b.dropPending(p)
		p.pending, p.pendingEndpoint = e, ep
		p.admissions[nonce] = bucket
		b.syncEndpoints(p)
		b.captureAcceptedExchange(p, e, wire, epoch)
		b.emitFlight(hello, ep, &e.exchange)
		return true
	}
	return false
}
