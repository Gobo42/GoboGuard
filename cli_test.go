//go:build !windows

package main

import "testing"

func TestCLI(t *testing.T) {
	for _, args := range [][]string{{"wg0"}, {"--foreground", "wg0"}, {"--config", "/etc/wireguard/tuning.conf", "wg0"}, {"--check-config", "/etc/wireguard/wg0.conf"}} {
		if _, err := parseCLI(args); err != nil {
			t.Fatal(args, err)
		}
	}
	for _, args := range [][]string{nil, {"../wg0"}, {"wg0", "wg1"}, {"--check-config", "x", "wg0"}, {"--config"}, {"--unknown", "wg0"}} {
		if _, err := parseCLI(args); err == nil {
			t.Fatal("accepted", args)
		}
	}
}
