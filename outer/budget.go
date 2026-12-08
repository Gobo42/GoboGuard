// SPDX-License-Identifier: MIT

package outer

// Budget accounts retained outer state. The runtime lock serializes callers.
type Budget struct {
	limit, used                                           int64
	fragmentBytes, fragmentSets, queueBytes, queuePackets int64
}

func NewBudget(limit int64) *Budget { return &Budget{limit: limit} }
func (b *Budget) Used() int64       { return b.used }
func (b *Budget) reserve(n int64) bool {
	if n < 0 || n > b.limit-b.used {
		return false
	}
	b.used += n
	return true
}
func (b *Budget) release(n int64) {
	if n < 0 || n > b.used {
		panic("outer accounting underflow")
	}
	b.used -= n
}
