# Goboguard

Goboguard is an experimental userspace WireGuard fork with an authenticated
outer session. Linux and Android share the Go core. WireGuard routing,
configuration and unique peer PSKs are retained. The default classic build
retains the original inner exchange. An optional hybrid build adds
Go's standard-library ML-KEM-768 alongside X25519; select it at compilation with
`make KEY_EXCHANGE=hybrid` on Linux, or the Android build script's
`--key-exchange hybrid`. See [key exchange](docs/key-exchange.md).
Both Linux compilations build without CGO or OpenSSL.

## Why Goboguard exists

Goboguard has two primary goals:

- **Make VPN traffic harder to profile and fingerprint.** Nonce-first
  symmetric wrapping obscures the inner WireGuard handshake and fixed headers.
  Randomized heartbeats disrupt predictable idle patterns, while internal
  fragmentation changes visible packet boundaries and size patterns.
- **Provide post-quantum resistance.** The outer layer uses a high-entropy
  256-bit PSK and symmetric cryptography; the hybrid build adds
  ML-KEM-768 alongside X25519 to the inner exchange.

These are design intentions, with no guarantee of evading fingerprinting or
flow analysis, and no claim of unbreakable encryption. The initial admission
is authenticated cleartext; packet sizes, timing and a peer identifier stable within each time bucket
remain observable. See [Purpose and limits](docs/how-it-works.md#purpose-and-limits).

Run NTP or an equivalent time-synchronization service on both endpoints.
Time-bound admission requires initial clock agreement before heartbeats can
learn an offset; see [Clock synchronization](docs/configuration.md#clock-synchronization).

## Implemented behavior

Version 0.3.1 uses outer v2: padded nonce-first admission, PSK-keyed rotating
identifiers, admission nonce replay protection, and time-bound
HMAC/HKDF key establishment, XChaCha20-Poly1305 packets, replay windows,
heartbeat bursts with clock correction, authenticated inner key rotation,
fragmentation and bounded recovery queues. The listener is the server; the
client initiates. Both endpoints need Goboguard. When upgrading from outer v1,
upgrade every server and client to v0.3.x together: outer v1 is unsupported.
Version 0.3.1 fixes reply source-address selection on Linux servers with multiple
addresses and remains compatible with 0.3.0 peers using the same compiled exchange.
See the [0.3.1 release notes](docs/release-notes-v0.3.1.md).
After a server restart, aligned clients may
wait one time bucket (30 seconds by default) plus retry delays before admission.

The tunnel supports a full 1500-byte inner MTU through internal fragmentation.
At the default 1232-byte outer UDP limit, full-size inner packets become two
outer datagrams. Large file transfers can therefore roughly double the data
packet count, with extra per-packet overhead. The changed packet boundaries
and size patterns are also part of the obfuscation design.

Build and deployment instructions are in [docs/build.md](docs/build.md).
Each binary supports one exchange; both endpoints must use the same exchange.
There is no runtime mode setting or automatic downgrade. Android 0.3.0 shares
outer v2 and the same compile-time selection. Basic v0.3.0 phone traffic is
verified; this Linux patch release does not rebuild the Android app.
Normal interface settings stay in `/etc/wireguard/wg0.conf`; operational tuning
uses the commented `/etc/wireguard/goboguard.conf`. The Linux lifecycle unit is
`goboguard@wg0.service` and always uses the Goboguard userspace executable.

Use `goboguard-config` to generate paired `server.conf` and `client.conf` files
in your current directory. It prompts for missing information and accepts
CLI answers for scripts. See [Generate configurations](docs/config-generator.md).

## Documentation

Choose a guide for your task:

| Guide | What it covers |
|---|---|
| [Build and install](docs/build.md) | Build storage, release artifacts, prerequisites and installation. |
| [Configuration guide](docs/configuration.md) | A server/client setup, credentials, routing and all 61 tuning settings with defaults and limits. |
| [Configuration generator](docs/config-generator.md) | Generate profiles, allocate unused client addresses, add a server peer, and script the workflow. |
| [Operations guide](docs/operations.md) | Service lifecycle, monitoring, upgrades, rollback, troubleshooting, outer capture and the hybrid throughput graph. |
| [How Goboguard works](docs/how-it-works.md) | Packet flow, outer establishment, inner encryption, heartbeats, time correction, replay, rotation and recovery. |
| [Compiled key exchange](docs/key-exchange.md) | Classic versus X25519 + ML-KEM-768, build requirements and security scope. |
| [0.3.1 release notes](docs/release-notes-v0.3.1.md) | Linux UDP reply-source fix, compatibility and upgrade guidance. |
| [UDP reply-source bug](docs/bug-udp-reply-source.md) | Symptoms, reproduction, root cause and verification of the fix. |

## Validation status

This project has unit, vector, loopback and paired userspace tunnel tests. It has
passed a Debian 13 amd64 server deployment with live DNS and HTTPS internet
egress on earlier v0.2 builds. The 0.3.1 reply-source correction has local
regression and paired-tunnel verification. The owner also verified corrected
anchor-address replies and successful tunnel pings on a DigitalOcean AU server.
Basic v0.3.0 Linux/Android traffic is verified. Independent security review, the full platform/hardware matrix and
long-running performance/soak gates remain pending. The custom
outer PSK exchange has no forward secrecy after PSK compromise. Do not treat
this development version as production-validated software.

The source starts from WireGuard Go and preserves its MIT license and notices.
The Linux helper derives from GPL-2.0 wg-quick, with its source and license
included. The reference checkouts in the parent workspace remain unchanged.
