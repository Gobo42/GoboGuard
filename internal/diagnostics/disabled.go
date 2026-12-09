//go:build !goboguard_diagnostics

package diagnostics

import "errors"

const Enabled = false
const VersionSuffix = ""

type Recorder struct{}

func Open(string, int64) (*Recorder, error) {
	return nil, errors.New("runtime diagnostics not compiled")
}
func (*Recorder) Record(string, map[string]any, []byte) {}
func (*Recorder) Close()                                {}
func (*Recorder) Stats() Stats                          { return Stats{} }
