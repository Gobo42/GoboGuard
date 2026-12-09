// SPDX-License-Identifier: MIT
package outer

import (
	"bytes"
	"errors"
	"fmt"
	"golang.zx2c4.com/wireguard/internal/keyexchange"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Config holds operational tuning. Credentials belong in wg0.conf.
type Config struct {
	General struct {
		FormatVersion int64  `default:"1" min:"1" max:"1"`
		Role          string `default:""`
		MaxPeers      int64  `default:"1024" min:"1" max:"65536"`
		MaxStateBytes int64  `default:"67108864" min:"1048576" max:"1073741824"`
		LogLevel      string `default:"info"`
	}
	Admission struct {
		TimeBucketSeconds    int64 `default:"30" min:"1" max:"300"`
		ClockSkewSeconds     int64 `default:"30" min:"0" max:"300"`
		InitialFudgeSeconds  int64 `default:"0" min:"-86400" max:"86400"`
		PerPeerRatePerSecond int64 `default:"5" min:"1" max:"10000"`
		GlobalRatePerSecond  int64 `default:"100" min:"1" max:"100000"`
		PerPeerRateBurst     int64 `default:"10" min:"1" max:"100000"`
		GlobalRateBurst      int64 `default:"200" min:"1" max:"1000000"`
		MaxPendingSessions   int64 `default:"256" min:"1" max:"4096"`
		ReplayCacheEntries   int64 `default:"64" min:"8" max:"4096"`
	}
	Establishment struct {
		TimeoutSeconds       int64 `default:"10" min:"1" max:"300"`
		RetryIntervalSeconds int64 `default:"2" min:"1" max:"30"`
		MaxAttempts          int64 `default:"5" min:"1" max:"32"`
		PaddingMinBytes      int64 `default:"0" min:"0" max:"384"`
		PaddingMaxBytes      int64 `default:"256" min:"20" max:"384"`
	}
	Heartbeat struct {
		IntervalMinSeconds         int64 `default:"15" min:"1" max:"3600"`
		IntervalMaxSeconds         int64 `default:"30" min:"1" max:"3600"`
		BurstMinPackets            int64 `default:"3" min:"1" max:"64"`
		BurstMaxPackets            int64 `default:"5" min:"1" max:"64"`
		ResponseDelayMinSeconds    int64 `default:"0" min:"0" max:"3600"`
		ResponseDelayMaxSeconds    int64 `default:"10" min:"0" max:"3600"`
		ResponseBurstMinPackets    int64 `default:"3" min:"1" max:"64"`
		ResponseBurstMaxPackets    int64 `default:"5" min:"1" max:"64"`
		MaxPendingResponsesPerPeer int64 `default:"8" min:"1" max:"64"`
		MaxPendingResponsesGlobal  int64 `default:"1024" min:"1" max:"65536"`
		PaddingMinBytes            int64 `default:"0" min:"0" max:"4096"`
		PaddingMaxBytes            int64 `default:"256" min:"0" max:"4096"`
		LivenessTimeoutSeconds     int64 `default:"120" min:"1" max:"86400"`
		ClockSampleMaxAgeSeconds   int64 `default:"30" min:"1" max:"3600"`
		MaxOutstandingBursts       int64 `default:"16" min:"1" max:"1024"`
	}
	Replay struct {
		WindowPackets int64 `default:"8192" min:"64" max:"1048576"`
	}
	Rekey struct {
		AfterPackets         int64 `default:"16777216" min:"1" max:"4294901759"`
		AfterSeconds         int64 `default:"120" min:"1" max:"86400"`
		MaxKeyAgeSeconds     int64 `default:"180" min:"2" max:"172800"`
		MaxPacketsPerKey     int64 `default:"4294901760" min:"2" max:"4294901760"`
		RetryIntervalSeconds int64 `default:"1" min:"1" max:"30"`
		MaxAttempts          int64 `default:"5" min:"1" max:"32"`
		TimeoutSeconds       int64 `default:"10" min:"1" max:"300"`
		OverlapSeconds       int64 `default:"10" min:"1" max:"300"`
		OverlapPackets       int64 `default:"4096" min:"1" max:"1048576"`
	}
	Fragmentation struct {
		MaxDatagramBytes          int64 `default:"1232" min:"512" max:"65507"`
		MaxReassembledPacketBytes int64 `default:"2048" min:"64" max:"65535"`
		MaxFragmentsPerPacket     int64 `default:"64" min:"1" max:"1024"`
		MaxPendingPerPeer         int64 `default:"32" min:"1" max:"1024"`
		MaxPendingGlobal          int64 `default:"1024" min:"1" max:"65536"`
		MaxBytesPerPeer           int64 `default:"262144" min:"4096" max:"67108864"`
		MaxBytesGlobal            int64 `default:"8388608" min:"1048576" max:"536870912"`
		TimeoutSeconds            int64 `default:"5" min:"1" max:"300"`
	}
	Recovery struct {
		RetryInitialSeconds   int64  `default:"1" min:"1" max:"300"`
		RetryMaxSeconds       int64  `default:"30" min:"1" max:"3600"`
		MaxAttempts           int64  `default:"10" min:"1" max:"100"`
		QueueMaxPackets       int64  `default:"128" min:"1" max:"65536"`
		QueueMaxBytes         int64  `default:"262144" min:"1024" max:"67108864"`
		QueueMaxAgeSeconds    int64  `default:"10" min:"1" max:"3600"`
		QueueMaxPacketsGlobal int64  `default:"4096" min:"1" max:"1048576"`
		QueueMaxBytesGlobal   int64  `default:"8388608" min:"1048576" max:"536870912"`
		QueueDropPolicy       string `default:"drop-newest"`
	}
}

func DefaultConfig() Config {
	var c Config
	v := reflect.ValueOf(&c).Elem()
	for i := 0; i < v.NumField(); i++ {
		s := v.Field(i)
		for j := 0; j < s.NumField(); j++ {
			f := s.Field(j)
			d := s.Type().Field(j).Tag.Get("default")
			if f.Kind() == reflect.String {
				f.SetString(d)
			} else {
				n, _ := strconv.ParseInt(d, 10, 64)
				f.SetInt(n)
			}
		}
	}
	return c
}

func ParseConfig(r io.Reader) (Config, error) {
	c := DefaultConfig()
	b, err := io.ReadAll(io.LimitReader(r, 65537))
	if err != nil {
		return Config{}, err
	}
	if len(b) > 65536 || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return Config{}, errors.New("invalid tuning file encoding or size")
	}
	v := reflect.ValueOf(&c).Elem()
	section := ""
	seen := make(map[string]bool)
	for line, raw := range strings.Split(string(b), "\n") {
		raw = strings.TrimSuffix(raw, "\r")
		if len(raw) > 4096 {
			return Config{}, fmt.Errorf("line %d exceeds 4096 bytes", line+1)
		}
		s := strings.TrimSpace(raw)
		if s == "" || s[0] == '#' || s[0] == ';' {
			continue
		}
		for i := 1; i < len(s); i++ {
			if (s[i] == '#' || s[i] == ';') && (s[i-1] == ' ' || s[i-1] == '\t') {
				s = strings.TrimSpace(s[:i])
				break
			}
		}
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			section = s[1 : len(s)-1]
			if !v.FieldByName(section).IsValid() || seen["["+section+"]"] {
				return Config{}, fmt.Errorf("invalid or repeated section on line %d", line+1)
			}
			seen["["+section+"]"] = true
			continue
		}
		key, value, ok := strings.Cut(s, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !ok || section == "" || key == "" || value == "" || value[0] == '#' || value[0] == ';' {
			return Config{}, fmt.Errorf("invalid assignment on line %d", line+1)
		}
		field := v.FieldByName(section).FieldByName(key)
		name := section + "." + key
		if !field.IsValid() || seen[name] {
			return Config{}, fmt.Errorf("unknown or repeated setting on line %d", line+1)
		}
		seen[name] = true
		if field.Kind() == reflect.String {
			field.SetString(value)
			continue
		}
		digits := value
		if name == "Admission.InitialFudgeSeconds" && (strings.HasPrefix(digits, "-") || strings.HasPrefix(digits, "+")) {
			digits = digits[1:]
		}
		if digits == "" || strings.IndexFunc(digits, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			return Config{}, fmt.Errorf("invalid decimal %s", name)
		}
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("decimal overflow %s", name)
		}
		field.SetInt(n)
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c Config) Validate() error {
	v := reflect.ValueOf(c)
	for i := 0; i < v.NumField(); i++ {
		s := v.Field(i)
		for j := 0; j < s.NumField(); j++ {
			f := s.Field(j)
			meta := s.Type().Field(j)
			if f.Kind() != reflect.Int64 {
				continue
			}
			lo, _ := strconv.ParseInt(meta.Tag.Get("min"), 10, 64)
			hi, _ := strconv.ParseInt(meta.Tag.Get("max"), 10, 64)
			if f.Int() < lo || f.Int() > hi {
				return fmt.Errorf("%s.%s must be between %d and %d", v.Type().Field(i).Name, meta.Name, lo, hi)
			}
		}
	}
	if c.General.Role != "client" && c.General.Role != "server" {
		return errors.New("General.Role must explicitly be client or server")
	}
	if c.General.LogLevel != "info" && c.General.LogLevel != "error" && c.General.LogLevel != "debug" {
		return errors.New("invalid General.LogLevel")
	}
	if c.Recovery.QueueDropPolicy != "drop-newest" && c.Recovery.QueueDropPolicy != "drop-oldest" {
		return errors.New("invalid Recovery.QueueDropPolicy")
	}
	a, h, r, f, q := c.Admission, c.Heartbeat, c.Rekey, c.Fragmentation, c.Recovery
	checks := []struct {
		ok   bool
		name string
	}{
		{a.ClockSkewSeconds%a.TimeBucketSeconds == 0 && a.ClockSkewSeconds/a.TimeBucketSeconds <= 10, "admission clock allowance"},
		{a.MaxPendingSessions <= c.General.MaxPeers && a.PerPeerRatePerSecond <= a.GlobalRatePerSecond && a.PerPeerRateBurst <= a.GlobalRateBurst, "admission limits"},
		{(c.Establishment.MaxAttempts-1)*c.Establishment.RetryIntervalSeconds < c.Establishment.TimeoutSeconds, "establishment retry deadline"},
		{c.Establishment.PaddingMinBytes <= c.Establishment.PaddingMaxBytes, "establishment padding range"},
		{h.IntervalMinSeconds <= h.IntervalMaxSeconds && h.BurstMinPackets <= h.BurstMaxPackets && h.ResponseDelayMinSeconds <= h.ResponseDelayMaxSeconds && h.PaddingMinBytes <= h.PaddingMaxBytes, "heartbeat ranges"},
		{h.ResponseBurstMinPackets <= h.ResponseBurstMaxPackets, "heartbeat reply burst range"},
		{h.MaxPendingResponsesPerPeer <= h.MaxPendingResponsesGlobal, "heartbeat response caps"},
		{h.LivenessTimeoutSeconds >= 3*h.IntervalMaxSeconds+h.ResponseDelayMaxSeconds, "heartbeat liveness"},
		{h.ClockSampleMaxAgeSeconds > h.ResponseDelayMaxSeconds && h.ClockSampleMaxAgeSeconds < h.LivenessTimeoutSeconds, "heartbeat sample age"},
		{h.PaddingMinBytes <= f.MaxDatagramBytes-64, "heartbeat padding fit"},
		{c.Replay.WindowPackets&(c.Replay.WindowPackets-1) == 0, "replay window power of two"},
		{r.AfterPackets < r.MaxPacketsPerKey && r.AfterSeconds+r.TimeoutSeconds < r.MaxKeyAgeSeconds, "rekey hard limits"},
		{(r.MaxAttempts-1)*r.RetryIntervalSeconds < r.TimeoutSeconds, "rekey retry deadline"},
		{f.MaxPendingPerPeer <= f.MaxPendingGlobal && f.MaxBytesPerPeer <= f.MaxBytesGlobal, "fragment budgets"},
		{!keyexchange.Hybrid || f.MaxReassembledPacketBytes >= 1348, "hybrid handshake reassembly bound (requires 1348 bytes)"},
		{f.MaxBytesPerPeer >= f.MaxReassembledPacketBytes+64*f.MaxFragmentsPerPacket+256, "fragment allocation budget"},
		{f.MaxBytesGlobal+q.QueueMaxBytesGlobal < c.General.MaxStateBytes, "global state budget"},
		{(f.MaxReassembledPacketBytes+f.MaxDatagramBytes-77)/(f.MaxDatagramBytes-76) <= f.MaxFragmentsPerPacket, "fragment count fit"},
		{q.RetryInitialSeconds <= q.RetryMaxSeconds && q.QueueMaxPackets <= q.QueueMaxPacketsGlobal && q.QueueMaxBytes <= q.QueueMaxBytesGlobal, "recovery limits"},
	}
	for _, check := range checks {
		if !check.ok {
			return fmt.Errorf("invalid %s", check.name)
		}
	}
	return nil
}

func (c Config) Profile() Profile {
	return Profile{uint32(c.Admission.TimeBucketSeconds), uint32(c.Establishment.TimeoutSeconds), uint32(c.Rekey.TimeoutSeconds), uint32(c.Rekey.MaxKeyAgeSeconds), uint32(c.Rekey.MaxPacketsPerKey), uint32(c.Rekey.OverlapSeconds), uint32(c.Rekey.OverlapPackets)}
}

// Profiles and tuning share the group-readable policy; retain the flag for callers.
func ValidateConfigMode(mode os.FileMode, _ bool) error {
	if !mode.IsRegular() || mode.Perm()&0137 != 0 || mode.Perm()&0400 == 0 {
		return errors.New("unsafe configuration file permissions")
	}
	return nil
}

func OpenConfig(path string, secret bool) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err := ValidateConfigMode(before.Mode(), secret); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !os.SameFile(before, after) {
		f.Close()
		return nil, errors.New("configuration changed while opening")
	}
	if err := ValidateConfigMode(after.Mode(), secret); err != nil {
		f.Close()
		return nil, err
	}
	if err := configOwner(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func LoadConfig(path string) (Config, error) {
	f, err := OpenConfig(path, false)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	return ParseConfig(f)
}
