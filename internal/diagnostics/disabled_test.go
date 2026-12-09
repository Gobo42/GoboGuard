//go:build !goboguard_diagnostics

package diagnostics

import "testing"

func TestRecorderNotCompiledByDefault(t *testing.T) {
	if Enabled {
		t.Fatal("enabled")
	}
	r, err := Open("/must/not/be/created", 1024)
	if err == nil || r != nil {
		t.Fatal("normal binary can record")
	}
	var none *Recorder
	none.Record("secret", nil, []byte("secret"))
	none.Close()
}
