//go:build !windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/internal/keyexchange"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/outer"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	ExitSetupSuccess = 0
	ExitSetupFailed  = 1
)

const (
	ENV_WG_TUN_FD             = "WG_TUN_FD"
	ENV_WG_UAPI_FD            = "WG_UAPI_FD"
	ENV_WG_PROCESS_FOREGROUND = "WG_PROCESS_FOREGROUND"
)

func printUsage() {
	fmt.Printf("Usage: %s [-f|--foreground] [--config FILE] INTERFACE\n       %s [--config FILE] --check-config WG-CONFIG\n", os.Args[0], os.Args[0])
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Printf("goboguard v%s\n\nUserspace Goboguard daemon for %s-%s.\nKey exchange: %s (compile-time selection).\nBased on WireGuard; copyright notices and licenses are distributed with the source.\n", Version, runtime.GOOS, runtime.GOARCH, keyexchange.Name)
		return
	}

	options, err := parseCLI(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		printUsage()
		os.Exit(ExitSetupFailed)
	}
	if err := keyexchange.Check(); err != nil {
		fmt.Fprintln(os.Stderr, "key exchange:", err)
		os.Exit(ExitSetupFailed)
	}
	tuning, err := outer.LoadConfig(options.config)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tuning configuration:", err)
		os.Exit(ExitSetupFailed)
	}
	if options.check != "" {
		if err := checkInterfaceFile(options.check, tuning); err != nil {
			fmt.Fprintln(os.Stderr, "interface configuration:", err)
			os.Exit(ExitSetupFailed)
		}
		fmt.Println("Goboguard configuration is valid")
		return
	}
	foreground, interfaceName := options.foreground, options.iface
	outerBind, err := outer.NewBind(conn.NewDefaultBind(), tuning)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(ExitSetupFailed)
	}
	if err := outerBind.EnableLeases("/run/goboguard"); err != nil {
		fmt.Fprintln(os.Stderr, "runtime leases:", err)
		os.Exit(ExitSetupFailed)
	}
	if os.Getenv(ENV_WG_TUN_FD) == "" {
		if _, err := net.InterfaceByName(interfaceName); err == nil {
			fmt.Fprintln(os.Stderr, "interface already exists")
			os.Exit(ExitSetupFailed)
		}
	}
	if !foreground {
		foreground = os.Getenv(ENV_WG_PROCESS_FOREGROUND) == "1"
	}

	// get log level (default: info)

	logLevel := func() int {
		level := os.Getenv("LOG_LEVEL")
		if level == "" {
			level = tuning.General.LogLevel
		}
		switch level {
		case "verbose", "debug":
			return device.LogLevelVerbose
		case "error":
			return device.LogLevelError
		case "silent":
			return device.LogLevelSilent
		}
		return device.LogLevelError
	}()

	// open TUN device (or use supplied fd)

	tdev, err := func() (tun.Device, error) {
		tunFdStr := os.Getenv(ENV_WG_TUN_FD)
		if tunFdStr == "" {
			return tun.CreateTUN(interfaceName, 1500)
		}

		// construct tun device from supplied fd

		fd, err := strconv.ParseUint(tunFdStr, 10, 32)
		if err != nil {
			return nil, err
		}

		err = unix.SetNonblock(int(fd), true)
		if err != nil {
			return nil, err
		}

		file := os.NewFile(uintptr(fd), "")
		return tun.CreateTUNFromFile(file, 1500)
	}()

	if err == nil {
		realInterfaceName, err2 := tdev.Name()
		if err2 == nil {
			interfaceName = realInterfaceName
		}
	}

	logger := device.NewLogger(
		logLevel,
		fmt.Sprintf("(%s) ", interfaceName),
	)

	logger.Verbosef("Starting Goboguard version %s; key exchange %s", Version, keyexchange.Name)

	if err != nil {
		logger.Errorf("Failed to create TUN device: %v", err)
		os.Exit(ExitSetupFailed)
	}

	// open UAPI file (or use supplied fd)

	fileUAPI, err := func() (*os.File, error) {
		uapiFdStr := os.Getenv(ENV_WG_UAPI_FD)
		if uapiFdStr == "" {
			return ipc.UAPIOpen(interfaceName)
		}

		// use supplied fd

		fd, err := strconv.ParseUint(uapiFdStr, 10, 32)
		if err != nil {
			return nil, err
		}

		return os.NewFile(uintptr(fd), ""), nil
	}()
	if err != nil {
		logger.Errorf("UAPI listen error: %v", err)
		os.Exit(ExitSetupFailed)
		return
	}
	// daemonize the process

	if !foreground {
		env := os.Environ()
		env = append(env, fmt.Sprintf("%s=3", ENV_WG_TUN_FD))
		env = append(env, fmt.Sprintf("%s=4", ENV_WG_UAPI_FD))
		env = append(env, fmt.Sprintf("%s=1", ENV_WG_PROCESS_FOREGROUND))
		files := [3]*os.File{}
		if logLevel != device.LogLevelSilent {
			files[0], _ = os.Open(os.DevNull)
			files[1] = os.Stdout
			files[2] = os.Stderr
		} else {
			files[0], _ = os.Open(os.DevNull)
			files[1], _ = os.Open(os.DevNull)
			files[2], _ = os.Open(os.DevNull)
		}
		attr := &os.ProcAttr{
			Files: []*os.File{
				files[0], // stdin
				files[1], // stdout
				files[2], // stderr
				tdev.File(),
				fileUAPI,
			},
			Dir: ".",
			Env: env,
		}

		path, err := os.Executable()
		if err != nil {
			logger.Errorf("Failed to determine executable: %v", err)
			os.Exit(ExitSetupFailed)
		}

		process, err := os.StartProcess(
			path,
			os.Args,
			attr,
		)
		if err != nil {
			logger.Errorf("Failed to daemonize: %v", err)
			os.Exit(ExitSetupFailed)
		}
		process.Release()
		return
	}

	cleanupMarker, err := createMarker(interfaceName)
	if err != nil {
		logger.Errorf("Runtime ownership: %v", err)
		tdev.Close()
		os.Exit(ExitSetupFailed)
	}
	defer cleanupMarker()
	device := device.NewDevice(tdev, outerBind, logger)

	logger.Verbosef("Device started")

	errs := make(chan error)
	term := make(chan os.Signal, 1)

	uapi, err := ipc.UAPIListen(interfaceName, fileUAPI)
	if err != nil {
		logger.Errorf("Failed to listen on uapi socket: %v", err)
		os.Exit(ExitSetupFailed)
	}

	go func() {
		for {
			conn, err := uapi.Accept()
			if err != nil {
				errs <- err
				return
			}
			go device.IpcHandle(conn)
		}
	}()

	logger.Verbosef("UAPI listener started")
	if tuning.General.LogLevel == "info" {
		fmt.Fprintf(os.Stderr, "Goboguard v%s started for %s (role %s)\n", Version, interfaceName, tuning.General.Role)
	}

	// wait for program to terminate

	signal.Notify(term, unix.SIGTERM)
	signal.Notify(term, os.Interrupt)

	select {
	case <-term:
	case <-errs:
	case <-device.Wait():
	}

	// clean up

	uapi.Close()
	device.Close()

	logger.Verbosef("Shutting down")
}
