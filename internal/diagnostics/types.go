// SPDX-License-Identifier: MIT

// Package diagnostics contains the temporary, explicitly compiled packet/key recorder.
package diagnostics

type Stats struct {
	Path             string
	Written, Dropped uint64
	Bytes            int64
	Error            string
	Counts           map[string]uint64
}
