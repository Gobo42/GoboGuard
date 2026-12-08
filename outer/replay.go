// SPDX-License-Identifier: MIT

package outer

import "errors"

// Replay is a bounded bitmap. Call it only after authentication and validation.
// Its owner serializes access; counters never wrap.
type Replay struct {
	bits       []uint64
	high, size uint64
}

func NewReplay(size uint32) (*Replay, error) {
	if size < 64 || size > 1048576 || size&(size-1) != 0 {
		return nil, errors.New("invalid replay window")
	}
	return &Replay{bits: make([]uint64, size/64), size: uint64(size)}, nil
}

func (r *Replay) Accept(counter uint64) bool {
	if counter == 0 || (counter <= r.high && r.high-counter >= r.size) {
		return false
	}
	if counter > r.high {
		if counter-r.high >= r.size {
			clear(r.bits)
		} else {
			for n := r.high + 1; ; n++ {
				i := n & (r.size - 1)
				r.bits[i/64] &= ^(uint64(1) << (i % 64))
				if n == counter {
					break
				}
			}
		}
		r.high = counter
	}
	i := counter & (r.size - 1)
	mask := uint64(1) << (i % 64)
	if r.bits[i/64]&mask != 0 {
		return false
	}
	r.bits[i/64] |= mask
	return true
}
