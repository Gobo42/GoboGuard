package outer

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestConfigExampleAndDefaults(t *testing.T) {
	f, err := os.Open("../config/goboguard.conf.example")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := ParseConfig(f)
	if err != nil {
		t.Fatal(err)
	}
	want := DefaultConfig()
	want.General.Role = "server"
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("example differs: %+v", got)
	}
	c, err := ParseConfig(strings.NewReader("; header\n[General]\nRole = client ; starts\n[Admission]\nInitialFudgeSeconds = -30 # offset\n"))
	if err != nil || c.Admission.InitialFudgeSeconds != -30 || c.General.Role != "client" {
		t.Fatal(c, err)
	}
	if got.Profile() != (Profile{30, 10, 10, 180, 4294901760, 10, 4096}) {
		t.Fatal(got.Profile())
	}
}

func TestConfigRejectsMalformedOrUnsafeValues(t *testing.T) {
	for _, s := range []string{
		"", "[General]\nRole=initiator", "[general]\nRole=client", "[General]\nRole=client\nRole=server",
		"[General]\nRole=client\n[General]", "[General]\nRole=client\nTyop=1", "Role=client",
		"[General]\nRole=client\nFormatVersion=2", "[General]\nRole=client\nMaxPeers=99999999999999999999999999",
		"[General]\nRole=client\n[Admission]\nTimeBucketSeconds=+30", "[General]\nRole=client\n[Admission]\nClockSkewSeconds=-1",
		"[General]\nRole=client\n[Replay]\nWindowPackets=65", "[General]\nRole=client\n[Admission]\nClockSkewSeconds=31",
		"[General]\nRole=client\n[Establishment]\nRetryIntervalSeconds=3", "[General]\nRole=client\n[Heartbeat]\nBurstMinPackets=6",
		"[General]\nRole=client\n[Rekey]\nMaxKeyAgeSeconds=130", "[General]\nRole=client\n[GeneralX]",
		"[General]\nRole=client\n[Fragmentation]\nMaxBytesPerPeer=4096", "[General]\nRole=client\n[Heartbeat]\nPaddingMinBytes=4096",
		"[General]\nRole=client\n[Recovery]\nQueueDropPolicy=evict-everyone", "[General]\nRole=client#comment",
		"[General]\nRole=client\n" + strings.Repeat("#", 4097), strings.Repeat("#\n", 32769), "[General]\nRole=client\n#\xff",
	} {
		if _, err := ParseConfig(strings.NewReader(s)); err == nil {
			t.Fatalf("accepted %.150q", s)
		}
	}
}

func TestPositiveSignedClockCorrection(t *testing.T) {
	c, err := ParseConfig(strings.NewReader("[General]\nRole=client\n[Admission]\nInitialFudgeSeconds=+30\n"))
	if err != nil || c.Admission.InitialFudgeSeconds != 30 {
		t.Fatal("signed positive correction", err)
	}
}

func TestServerHeartbeatReplyBurstConfiguration(t *testing.T) {
	for _, counts := range []struct {
		min, max string
		valid    bool
	}{
		{"1", "1", true}, {"3", "5", true}, {"64", "64", true},
		{"0", "5", false}, {"3", "65", false}, {"6", "5", false},
	} {
		text := "[General]\nRole=server\n[Heartbeat]\nResponseBurstMinPackets=" + counts.min + "\nResponseBurstMaxPackets=" + counts.max + "\n"
		_, err := ParseConfig(strings.NewReader(text))
		if (err == nil) != counts.valid {
			t.Fatalf("reply burst %s..%s: %v", counts.min, counts.max, err)
		}
	}
}

func TestConfigPermissions(t *testing.T) {
	for _, x := range []struct {
		mode       os.FileMode
		secret, ok bool
	}{
		{0640, false, true}, {0600, false, true}, {0644, false, false}, {0620, false, false}, {0650, false, false},
		{0600, true, true}, {0640, true, true}, {0700, true, false},
		{0644, true, false}, {0660, true, false}, {0650, true, false}, {0641, true, false},
	} {
		if got := ValidateConfigMode(x.mode, x.secret); (got == nil) != x.ok {
			t.Fatalf("%o secret=%v: %v", x.mode, x.secret, got)
		}
	}
}

func TestConfigFileBoundaries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tuning.conf")
	if err := os.WriteFile(path, []byte("[General]\nRole=client\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenConfig(path, true); err != nil {
		t.Fatal("group-readable credential profile rejected", err)
	} else {
		f.Close()
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatal("compatible legacy non-secret permissions", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("accepted other-user read")
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path + ".link"); err == nil {
		t.Fatal("accepted config symlink")
	}
}

func FuzzConfig(f *testing.F) {
	f.Add("[General]\nRole=client\n")
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParseConfig(strings.NewReader(s)) })
}
