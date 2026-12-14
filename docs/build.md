# Build and install Goboguard

Goboguard is experimental software. Both ends require Goboguard;
ordinary WireGuard peers cannot connect. The protocol has not had an independent
security review or full platform validation. Earlier v0.2 builds passed a Debian
13 amd64 deployment with startup/restart and live DNS/HTTPS egress tests.
Version 0.3.1 includes the Linux UDP reply-source correction, verified locally
and by owner-provided AU captures and tunnel pings. See the
[release notes](release-notes-v0.3.1.md) for scope and remaining validation limits.

After installation, follow the [Configuration guide](configuration.md) to
create a server/client pair, then [Operate Goboguard](operations.md) to start,
verify, monitor and upgrade it. For the packet flow, see
[How Goboguard works](how-it-works.md).

Build on the development host with Go 1.26.11, Python 3.11 or newer, and Make.
The independent Python protocol checks in `make test` also load the system
libsodium shared library (Debian package `libsodium23`). This is a test-only
dependency; release binaries use Go cryptography and do not link libsodium.
Build and test with the following commands:

```sh
make
make test
python3 scripts/package.py --arch amd64 --key-exchange classic
python3 scripts/package.py --arch arm64 --key-exchange classic
```

The untagged/classic build keeps the existing X25519 inner handshake and
requires no CGO or OpenSSL. Development binaries are written to
`/build/goboguard/bin/goboguard-classic`.

For the X25519 + ML-KEM-768 build, use Go's standard-library `crypto/mlkem`:

```sh
make KEY_EXCHANGE=hybrid
make KEY_EXCHANGE=hybrid test
python3 scripts/package.py --arch amd64 --key-exchange hybrid
python3 scripts/package.py --arch arm64 --key-exchange hybrid
```

The hybrid development binary is `/build/goboguard/bin/goboguard-hybrid`.
Both modes use `CGO_ENABLED=0`; no C compiler, pkg-config, OpenSSL headers or
libcrypto are required. The module minimum is Go 1.26, and the build tooling
pins Go 1.26.11. Release packaging rejects an incorrect ELF architecture or
dynamic loader/dependencies. Archive names include `classic` or `hybrid`, and
`build-info.json` records the mode, Go version, flags and `crypto/mlkem` provider
for hybrid artifacts.

To compile directly, use
`CGO_ENABLED=0 go build -o /build/goboguard/bin/goboguard-classic .` for classic,
or `CGO_ENABLED=0 go build -tags=goboguard_mlkem -o /build/goboguard/bin/goboguard-hybrid .`
for hybrid, with the /build environment settings below.
The hybrid tag never chooses classic. `goboguard --version` identifies the
compiled exchange.

Both modes cross-compile through Go's `GOOS`/`GOARCH`; the release script targets
Linux amd64 and arm64. Cross-compilation doesn't establish hardware runtime
support. Android 0.3.0 accepts the same exchange through its build script's
`--key-exchange classic|hybrid` option; see the Android project README.
Android's JNI build has its
own native-toolchain requirements, independent of the ML-KEM provider.
Go's race detector also needs its usual C-toolchain support for test builds.

All direct build/test commands must set `GOCACHE=/build/cache`,
`GOMODCACHE=/build/mod`, `GOTMPDIR=/build/tmp`, and `TMPDIR=/build/tmp`.
Make and release tooling set these values automatically. Prepare missing
Go toolchains under /build; do not redirect source directories with
symlinks.

`/build` must be mounted and writable with at least 1 GiB free. Go caches,
temporary files, binaries and package staging stay there. Finished archives and
SHA-256 sidecars are written to ignored `dist/`. The packaging script accepts
`--output-dir DIRECTORY`, including trailing separators, and refuses symlinks
and existing archive/checksum destinations.

On the separate Linux installation host, install Bash, iproute2, wireguard-tools,
and systemd. DNS settings require a resolvconf provider; default routes require
nftables or iptables. Verify and extract the archive, then enter its root:

```sh
sha256sum -c goboguard_0.3.1_linux_amd64_hybrid.tar.gz.sha256
tar -xzf goboguard_0.3.1_linux_amd64_hybrid.tar.gz
cd goboguard
sudo install -m 0755 bin/goboguard /usr/local/bin/goboguard
sudo install -m 0755 bin/goboguard-config /usr/local/bin/goboguard-config
test -d /usr/local/libexec || sudo install -d -m 0755 /usr/local/libexec
sudo install -m 0755 libexec/goboguard-quick /usr/local/libexec/goboguard-quick
sudo install -m 0644 systemd/goboguard@.service /etc/systemd/system/
```

The optional `goboguard-config` command requires Python 3.11 or newer and
wireguard-tools. Run it from a directory containing the literal `server.conf`
and/or `client.conf` files. See [Generate configurations](config-generator.md)
for prompts and scripting options. It creates files only; service activation
remains a separate step.

Choose the classic archive instead if retaining the Phase 1 exchange. Upgrade
both peers to the same exchange during a maintenance window. A classic 0.2.0
binary retains the 0.1.1 handshake; a hybrid binary cannot connect to it.
Hybrid 0.2.1 changes the provider from OpenSSL to Go without changing the
0.2.0 hybrid handshake format, credentials or tuning format.
Changing configuration cannot switch exchanges. Roll back by rebuilding or
selecting the classic artifact and replacing both endpoints' binaries.
This release work does not upgrade any running server automatically.

If `/etc/wireguard` does not exist, create it as root:root with mode 0750.
Preserve an existing directory's owner and mode. Copy the tuning example to
`/etc/wireguard/goboguard.conf` with mode 0640, and the interface example to
`/etc/wireguard/wg0.conf` with mode 0640. Refuse to overwrite existing files.
All interface/tuning profiles permit group read; legacy mode 0600 remains
compatible. Application-owned configuration/runtime directories use 0750;
shared system parents retain their existing permissions.
Replace the key placeholders and choose a distinct random PSK for each peer.
Set `Role=client` only on the initiating system; the listener uses `server`.
Every client peer needs an Endpoint. Only one connection per system pair and
one active use of a PSK are supported on a host.

Validate before making network changes:

```sh
sudo goboguard --check-config /etc/wireguard/wg0.conf
sudo systemctl daemon-reload
sudo systemctl enable --now goboguard@wg0
sudo systemctl status goboguard@wg0
```

Restart the unit after changing tuning. `wg show wg0` displays inner WireGuard
state; the oneshot unit reports setup status and does not supervise a background
daemon crash. The helper always starts Goboguard userspace. It refuses existing
interfaces and checks a live ownership marker before teardown. Runtime leases
and markers live in root-owned `/run/goboguard` (0750); non-secret files use
0640. A stale marker is reclaimed only when its recorded process no longer
exists. An unrelated reused PID requires operator inspection before removal.

Keep clocks reasonably synchronized for initial admission. Authenticated
heartbeats adjust Goboguard's per-server offset; they do not change host time.
Both directions send randomized heartbeat bursts, defaulting to 3-5 packets.
In `[Heartbeat]`, `BurstMinPackets`/`BurstMaxPackets` control client requests;
`ResponseBurstMinPackets`/`ResponseBurstMaxPackets` control server replies.
The server schedules one reply burst per new request ID after the configured
response delay. Replies echo that ID, each with a fresh nonce, packet counter
and server timestamp. Clients use only the first fresh authenticated reply for
clock and liveness updates. These replies retain the existing unpadded 72-byte
UDP payload. Outer heartbeat compatibility does not permit different compiled
inner exchanges to connect. Pending-response
caps count scheduled bursts. Restart after changing these settings.
The default outer UDP cap is 1232 bytes; lower it for a smaller path MTU.
Internal fragmentation preserves inner MTU1500 but does not retransmit loss.
Hybrid initiation/response sizes are 1348/1196 bytes. Reassembly must allow at
least 1348 bytes even with a smaller inner MTU; startup and negotiated-capacity
checks enforce that minimum.

The helper derives from WireGuard's GPL-2.0 wg-quick; its notice and full license
are included. The Go fork retains WireGuard's MIT license and notices.
Go cryptographic fixes require rebuilding and redistributing the executable;
keep `build-info.json` with deployment records. Historical 0.2.0 hybrid archives
contain static OpenSSL and remain unchanged. The recorded Debian 13 POP, DNS,
ICMP and five-minute throughput tests used that 0.2.0 backend. This source
migration doesn't update the POP automatically. The full Debian 12/Ubuntu 24.04
compatibility matrix remains unverified.
