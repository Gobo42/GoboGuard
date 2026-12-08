// SPDX-License-Identifier: MIT

package outer

import (
	"bytes"
	"time"
)

type queuedPacket struct {
	data []byte
	at   time.Duration
}
type packetQueue struct {
	config  Config
	budget  *Budget
	packets []queuedPacket
	bytes   int64
}

func newPacketQueue(c Config, b *Budget) *packetQueue { return &packetQueue{config: c, budget: b} }

func (q *packetQueue) pop() []byte {
	e := q.packets[0]
	n := int64(len(e.data))
	q.bytes -= n
	q.budget.queueBytes -= n
	q.budget.queuePackets--
	q.budget.release(n + 64)
	next := make([]queuedPacket, len(q.packets)-1)
	copy(next, q.packets[1:])
	q.packets = next
	return e.data
}

func (q *packetQueue) Expire(now time.Duration) {
	for len(q.packets) > 0 && (now < q.packets[0].at || now-q.packets[0].at >= seconds(q.config.Recovery.QueueMaxAgeSeconds)) {
		q.pop()
	}
}

func (q *packetQueue) Push(p []byte, now time.Duration) bool {
	q.Expire(now)
	n := int64(len(p))
	c := q.config.Recovery
	if n == 0 || n > c.QueueMaxBytes || n > q.config.Fragmentation.MaxReassembledPacketBytes {
		return false
	}
	if c.QueueDropPolicy == "drop-oldest" {
		for len(q.packets) > 0 && (int64(len(q.packets)) >= c.QueueMaxPackets || n > c.QueueMaxBytes-q.bytes || q.budget.queuePackets >= c.QueueMaxPacketsGlobal || n > c.QueueMaxBytesGlobal-q.budget.queueBytes || n+64 > q.budget.limit-q.budget.used) {
			q.pop()
		}
	}
	if int64(len(q.packets)) >= c.QueueMaxPackets || n > c.QueueMaxBytes-q.bytes || q.budget.queuePackets >= c.QueueMaxPacketsGlobal || n > c.QueueMaxBytesGlobal-q.budget.queueBytes || !q.budget.reserve(n+64) {
		return false
	}
	next := make([]queuedPacket, len(q.packets)+1)
	copy(next, q.packets)
	next[len(q.packets)] = queuedPacket{bytes.Clone(p), now}
	q.packets = next
	q.bytes += n
	q.budget.queueBytes += n
	q.budget.queuePackets++
	return true
}

func (q *packetQueue) Drain(now time.Duration) [][]byte {
	q.Expire(now)
	var out [][]byte
	for len(q.packets) > 0 {
		out = append(out, q.pop())
	}
	return out
}

func (q *packetQueue) Clear() {
	for len(q.packets) > 0 {
		q.pop()
	}
}
