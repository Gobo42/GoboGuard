//go:build !windows

// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"flag"
	"io"
	"regexp"

	"golang.zx2c4.com/wireguard/outer"
)

type cliOptions struct {
	foreground           bool
	config, check, iface string
}

var interfacePattern = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)

func parseCLI(args []string) (cliOptions, error) {
	var o cliOptions
	f := flag.NewFlagSet("goboguard", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.BoolVar(&o.foreground, "f", false, "")
	f.BoolVar(&o.foreground, "foreground", false, "")
	f.StringVar(&o.config, "config", "/etc/wireguard/goboguard.conf", "")
	f.StringVar(&o.check, "check-config", "", "")
	if err := f.Parse(args); err != nil {
		return o, err
	}
	if o.check != "" {
		if f.NArg() != 0 {
			return o, errors.New("check-config takes no interface")
		}
		return o, nil
	}
	if f.NArg() != 1 || !interfacePattern.MatchString(f.Arg(0)) || f.Arg(0) == "." || f.Arg(0) == ".." {
		return o, errors.New("one valid interface name required")
	}
	o.iface = f.Arg(0)
	return o, nil
}

func checkInterfaceFile(path string, c outer.Config) error {
	f, err := outer.OpenConfig(path, true)
	if err != nil {
		return err
	}
	defer f.Close()
	return outer.CheckWireguard(f, c)
}
