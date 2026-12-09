# Configure Goboguard

This guide is for Linux administrators configuring Goboguard 0.3.0. It covers
interface credentials, routing and every outer-session tuning setting. For
installation, see [Build and install](build.md); for service commands, see
[Operate Goboguard](operations.md).

## Configuration files

The standard helper and systemd unit use these files:

| File | Purpose | Owner and mode |
|---|---|---|
| `/etc/wireguard/wg0.conf` | Private key, peers, PSKs, addresses, endpoints, routes and interface MTU | `root:root`, `0640` |
| `/etc/wireguard/goboguard.conf` | Role, timing, heartbeat bursts, fragmentation and resource limits | `root:root`, `0640` |

Replace `wg0` with your interface name. A new `/etc/wireguard` directory uses
`root:root`, mode `0750`; preserve an existing directory's compatible ownership
and permissions. Files must be regular files, not symlinks. The daemon requires
configuration ownership to match its effective service user; the supplied
helper runs as root. Group write/execute and all other-user permissions are
rejected. All interface and tuning configuration files allow group read;
legacy `0600` files remain accepted. Application-owned configuration/runtime
directories use `0750`. Choose an appropriate trusted service group when
installing files; the examples use `root:root`.

The tuning file is shared by interfaces started with the supplied helper.
The daemon's `--config FILE` option selects another tuning file for direct
invocations and validation; the helper and unit have no per-interface tuning
file option. Configuration changes take effect after a restart.

## Choose the role and compiled exchange

Use `Role = server` on the listener and `Role = client` on the initiating
system. Roles stay fixed for the running configuration. The server learns the
authenticated client's endpoint. Every client peer needs an `Endpoint`.
Simultaneous outer initiation and multiple connections between the same pair
of systems aren't supported. A server can have multiple distinct client peers.

Both endpoints must use the same compiled exchange: `classic` or
`x25519-mlkem768`. Inspect each binary with `goboguard --version`. No setting
in either configuration file changes the exchange, and there is no automatic
fallback. Android 0.2.0 provides both compiled variants; earlier APKs use
classic and can't connect to a hybrid server. See
[Compiled key exchange](key-exchange.md).

## Clock synchronization

Run NTP or an equivalent time-synchronization service on both endpoints before
connecting. This is strongly recommended: admission authentication and initial
key derivation include a time bucket, so initial clock agreement is a
prerequisite for establishing the session.

With defaults, aim for clocks well within 30 seconds of each other. The server
checks its current 30-second bucket and the adjacent buckets; depending on
bucket boundaries, it can accept some offsets approaching 60 seconds. Don't
rely on a general one- or two-minute tolerance: a two-minute offset is outside
the default window. Larger configured allowances broaden the period in which
an admission can authenticate.

The allowance is already tunable through `Admission.ClockSkewSeconds`. For a
nominal two-minute allowance, edit the existing `[Admission]` section on the
server to contain:

```ini
[Admission]
TimeBucketSeconds = 30
ClockSkewSeconds = 120
```

Merge these settings into the file rather than adding a duplicate section.
With 30-second buckets, the server then checks its current bucket and four
buckets on either side. Acceptance is quantized, not a strict absolute
120-second timestamp test. `ClockSkewSeconds` is a local acceptance policy;
`TimeBucketSeconds` must still match at both endpoints. The allowance must be
a multiple of the bucket width, no more than 300 seconds and at most 10
neighboring buckets on either side. Validate and restart after editing.

Authenticated heartbeat replies subsequently maintain an in-memory per-peer
offset. They don't set the host clock, replace NTP, or correct an offset that
prevents the initial admission. `InitialFudgeSeconds` supplies an initial
client offset when needed. Admission's time bound and accepted-nonce cache protect initial authentication;
established packets have separate counter-based replay protection.

## Prepare credentials

For paired profiles with generated keys and automatic client address allocation,
use the [configuration generator](config-generator.md). It keeps both private
profiles in your working directory until you distribute them securely. The
following procedure is the alternative for generating keys on each endpoint.

Install `wireguard-tools` on each endpoint. Generate each endpoint's private
key locally; exchange only public keys. After creating `/etc/wireguard`, run
the following on each endpoint to create a key pair without overwriting files:

```sh
sudo bash -c '
set -e -o noclobber
umask 077
wg genkey > /etc/wireguard/wg0.private
wg pubkey < /etc/wireguard/wg0.private > /etc/wireguard/wg0.public
'
```

Generate a unique random preshared key (PSK) once for each client/server pair:

```sh
sudo bash -c '
set -e -o noclobber
umask 077
wg genpsk > /etc/wireguard/client-one.psk
'
```

Transfer the PSK to the other endpoint through your existing secure credential
channel. Both endpoints use the same PSK for this pair. Keep private-key and
PSK files at `0600`. Goboguard rejects missing/zero PSKs, duplicate PSKs or
peer public keys within a configuration, and a peer with the local public key.
Host leases also prevent concurrent use of a pair or PSK across instances.

Put the key **values**, not filenames, in `wg0.conf`. The extra files above
are credential storage; the daemon doesn't read them automatically.

## Configure a server and a client

These examples create an IPv4 split tunnel to the server's tunnel address.
They don't require DNS integration or internet forwarding. Substitute a
server address reachable outside the tunnel, and allow its UDP listening port
through the server and network firewalls.

On the server, create `/etc/wireguard/wg0.conf` with mode `0640`:

```ini
[Interface]
PrivateKey = SERVER_PRIVATE_KEY
Address = 10.66.0.1/24
ListenPort = 443
MTU = 1500

[Peer]
PublicKey = CLIENT_PUBLIC_KEY
PresharedKey = PAIR_PSK
AllowedIPs = 10.66.0.2/32
```

On the client, create `/etc/wireguard/wg0.conf` with mode `0640`:

```ini
[Interface]
PrivateKey = CLIENT_PRIVATE_KEY
Address = 10.66.0.2/32
MTU = 1500

[Peer]
PublicKey = SERVER_PUBLIC_KEY
PresharedKey = PAIR_PSK
Endpoint = SERVER_ADDRESS:443
AllowedIPs = 10.66.0.1/32
```

Replace `SERVER_PRIVATE_KEY` and `CLIENT_PRIVATE_KEY` with each endpoint's
generated private key. Replace `SERVER_PUBLIC_KEY` and `CLIENT_PUBLIC_KEY`
with the corresponding public keys, and `PAIR_PSK` with the shared random PSK.
Replace `SERVER_ADDRESS` with the server's public IP or hostname. For an IPv6
endpoint, use `[SERVER_IPV6_ADDRESS]:443`.

On the server, the minimal `/etc/wireguard/goboguard.conf` is:

```ini
[General]
Role = server
```

On the client, the minimal `/etc/wireguard/goboguard.conf` is:

```ini
[General]
Role = client
```

All omitted tuning settings take the defaults listed in this guide. For a
fully commented file, start with the packaged
[`goboguard.conf.example`](../config/goboguard.conf.example).

### Routes, DNS and hooks

`AllowedIPs` selects destinations sent to a peer and permitted source addresses
received from that peer. The helper normally installs corresponding routes.
`Address` assigns local tunnel addresses; it doesn't select remote destinations.
`ListenPort = 443` selects **UDP**, independently of any TCP 443 service.

For a selected POP-local service at `7.7.7.7`, use
`AllowedIPs = 7.7.7.7/32` on the client instead of `10.66.0.1/32`. That address
must already belong to the selected server; don't assign it on the client.
Only selected destinations enter the tunnel. Add `10.66.0.1/32` as another
allowed prefix if you also need the server's tunnel address.

For IPv4 internet egress, use `AllowedIPs = 0.0.0.0/0` on the client and
configure forwarding, firewall policy and a return route or NAT on the server.
Goboguard doesn't enable forwarding or NAT automatically. Configure IPv6
forwarding and return routing separately before using `::/0`; the tested POP's
IPv6 internet egress is not implemented.

`DNS` invokes a `resolvconf` provider through the helper. Omit it when retaining
the host resolver. `Table = auto` is the default; `Table = off` disables helper
route installation. A numeric table chooses a routing table. `FwMark` and
`PersistentKeepalive` retain their WireGuard meanings; the latter doesn't
replace Goboguard's outer heartbeats.

`PreUp`, `PostUp`, `PreDown` and `PostDown` execute as root through Bash and
expand `%i` to the interface name. Review hooks before enabling a profile.
`SaveConfig = true` writes runtime interface state on shutdown and can replace
manual edits; omit it for file-managed configurations.

## Tuning syntax

The tuning parser accepts case-sensitive INI sections and `Name = value`
assignments. Whole-line comments start with `#` or `;`. Inline comments need
whitespace before the marker. Values are unquoted; integers are decimal
without unit suffixes. Only `InitialFudgeSeconds` accepts a sign. There is no
include directive, variable expansion or live reload.

Files must be UTF-8, no more than 65,536 bytes, without NUL bytes; individual
lines must not exceed 4,096 bytes. Unknown names, duplicate sections/settings,
out-of-range values and inconsistent limits fail validation. Values aren't
silently clamped. `Role` is the only setting without a usable default.

### Settings that must match

The following values enter the authenticated peer profile and must match at
both endpoints:

- `Admission.TimeBucketSeconds`
- `Establishment.TimeoutSeconds`
- `Rekey.TimeoutSeconds`
- `Rekey.MaxKeyAgeSeconds`
- `Rekey.MaxPacketsPerKey`
- `Rekey.OverlapSeconds`
- `Rekey.OverlapPackets`

Roles are complementary. Both ends also need matching identities/PSK and
compiled exchange. Datagram size, reassembly capacity and fragment count are
negotiated downward; heartbeat timing compatibility is checked during
establishment. Other settings control local policy, subject to validation.

## Tuning reference

The tables list all 61 settings. Numeric bounds are inclusive; additional
relationships follow the tables. Time settings use seconds, sizes use bytes,
and counts use packets/items as stated.

### General

These settings select the role and process-wide limits:

| Setting | Default | Range or values | Meaning |
|---|---|---|---|
| `FormatVersion` | `1` | `1` | Tuning format version. |
| `Role` | Required | `client`, `server` | Initiator or listener. |
| `MaxPeers` | `1024` | `1`–`65536` | Maximum configured peers. |
| `MaxStateBytes` | `67108864` | `1048576`–`1073741824` | Charged outer-state budget, not total process RSS. |
| `LogLevel` | `info` | `error`, `info`, `debug` | Logging level; see operational logging limits. |

### Admission

These settings control initial authentication and admission pressure:

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `TimeBucketSeconds` | `30` | `1`–`300` | Unix-time bucket width; must match. |
| `ClockSkewSeconds` | `30` | `0`–`300` | Local acceptance allowance in whole buckets. |
| `InitialFudgeSeconds` | `0` | `-86400`–`86400` | Initial offset added to the client's epoch. |
| `PerPeerRatePerSecond` | `5` | `1`–`10000` | Verified, fresh admissions/second per peer. |
| `GlobalRatePerSecond` | `100` | `1`–`100000` | Global verified, fresh admissions/second. |
| `PerPeerRateBurst` | `10` | `1`–`100000` | Per-peer token-bucket capacity in datagrams. |
| `GlobalRateBurst` | `200` | `1`–`1000000` | Global token-bucket capacity in datagrams. |
| `MaxPendingSessions` | `256` | `1`–`4096` | Simultaneous pending outer establishments. |
| `ReplayCacheEntries` | `64` | `8`–`4096` | Accepted nonces retained per server peer until their bucket expires; full caches reject new admissions. |

`ClockSkewSeconds` must be a multiple of `TimeBucketSeconds`, allowing at most
10 neighboring buckets on either side. Defaults accept the server's current
30-second bucket and its immediate neighbors. This is bucket-based acceptance,
not a strict absolute timestamp-difference test; quantization can admit a
wall-clock difference approaching 60 seconds. It is separate from the
packet-counter replay window.

Only HMAC-verified, non-replayed admissions consume the limits. Replay entries
are recorded when an exchange is created, allowing a rate-rejected packet to
succeed on retry. The server rejects buckets at or before its startup bucket;
with aligned clocks, allow up to one bucket plus client retry delays after a
restart. This in-memory cache does not provide durable replay protection.

The rotating identifier table reserves 64 bytes per peer per eligible bucket;
the nonce cache reserves 48 bytes per configured entry. Startup refuses peer
configuration that cannot fit the charged state budget.

### Establishment

These settings bound one outer establishment exchange:

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `TimeoutSeconds` | `10` | `1`–`300` | Overall exchange deadline. |
| `RetryIntervalSeconds` | `2` | `1`–`30` | Delay between retransmissions of a flight. |
| `MaxAttempts` | `5` | `1`–`32` | Maximum sends of a cached flight. |
| `PaddingMinBytes` | `0` | `0`–`384` | Minimum outgoing handshake padding; admissions use at least 20 bytes. |
| `PaddingMaxBytes` | `256` | `20`–`384` | Maximum outgoing handshake padding; must be at least the minimum. |

Server HELLO/READY padding is bounded by the client packet being answered.
Handshake padding lengths are randomized; encrypted flights can select a zero
length. Admission padding contains random bytes. HELLO, FINISH and READY padding
is zero-filled inside authenticated ciphertext.
Receive ranges are fixed by outer v2, independent of local send settings; see
[Outer establishment](how-it-works.md#outer-establishment). There is no timer
HELLO retransmission and no v1 fallback. Upgrade all endpoints together.

### Heartbeat

These settings control client bursts, delayed server reply bursts and liveness:

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `IntervalMinSeconds` | `15` | `1`–`3600` | Minimum randomized interval between client bursts. |
| `IntervalMaxSeconds` | `30` | `1`–`3600` | Maximum randomized interval between client bursts. |
| `BurstMinPackets` | `3` | `1`–`64` | Minimum client packets per burst. |
| `BurstMaxPackets` | `5` | `1`–`64` | Maximum client packets per burst. |
| `ResponseDelayMinSeconds` | `0` | `0`–`3600` | Minimum delay before a server reply burst. |
| `ResponseDelayMaxSeconds` | `10` | `0`–`3600` | Maximum delay before a server reply burst. |
| `ResponseBurstMinPackets` | `3` | `1`–`64` | Minimum server packets per reply burst. |
| `ResponseBurstMaxPackets` | `5` | `1`–`64` | Maximum server packets per reply burst. |
| `MaxPendingResponsesPerPeer` | `8` | `1`–`64` | Pending delayed reply bursts per peer. |
| `MaxPendingResponsesGlobal` | `1024` | `1`–`65536` | Pending delayed reply bursts across peers. |
| `PaddingMinBytes` | `0` | `0`–`4096` | Minimum padding inside client heartbeat ciphertext. |
| `PaddingMaxBytes` | `256` | `0`–`4096` | Maximum requested padding; negotiated cap may reduce it. |
| `LivenessTimeoutSeconds` | `120` | `1`–`86400` | Maximum age of accepted liveness evidence. |
| `ClockSampleMaxAgeSeconds` | `30` | `1`–`3600` | Maximum burst-to-reply age for accepting a clock sample. |
| `MaxOutstandingBursts` | `16` | `1`–`1024` | Tracked unanswered IDs; pressure discards oldest tracking. |

Server replies have no padding and retain a 72-byte UDP payload. Request/reply
burst counts are independent. Duplicate packets in a burst don't schedule
additional reply bursts or repeatedly update the client's clock/liveness.

### Replay

This setting controls authenticated data-packet reordering:

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `WindowPackets` | `8192` | `64`–`1048576` | Power-of-two counter window per receive generation. |

### Rekey

These settings govern **outer** directional-key rotation, independently of the
inner WireGuard handshake/rekey schedule:

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `AfterPackets` | `16777216` | `1`–`4294901759` | Soft rotation trigger by sent-packet count. |
| `AfterSeconds` | `120` | `1`–`86400` | Soft rotation trigger by key age. |
| `MaxKeyAgeSeconds` | `180` | `2`–`172800` | Hard key-age limit. |
| `MaxPacketsPerKey` | `4294901760` | `2`–`4294901760` | Hard counter-use limit. |
| `RetryIntervalSeconds` | `1` | `1`–`30` | Delay between update retries. |
| `MaxAttempts` | `5` | `1`–`32` | Maximum sends for an update phase. |
| `TimeoutSeconds` | `10` | `1`–`300` | Key-update convergence deadline; must match. |
| `OverlapSeconds` | `10` | `1`–`300` | Time limit for retaining the old receive generation. |
| `OverlapPackets` | `4096` | `1`–`1048576` | Packet limit for retaining the old receive generation. |

### Fragmentation

Keep `MTU = 1500` in `wg0.conf` when you want a full 1500-byte inner MTU.
Internal fragmentation lets that fit the default 1232-byte outer UDP cap.
Full-size inner packets then produce two outer datagrams, which can roughly
double bulk-transfer data-packet counts. Smaller negotiated caps can require
more fragments. See [Fragmentation](how-it-works.md#fragmentation) for the
overhead and intended obfuscation effect.

These settings bound encrypted outer datagrams and incomplete reassembly:

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `MaxDatagramBytes` | `1232` | `512`–`65507` | Complete UDP payload, including outer nonce/tag; excludes IP/UDP headers. |
| `MaxReassembledPacketBytes` | `2048` | `64`–`65535` | Maximum reassembled inner WireGuard packet. |
| `MaxFragmentsPerPacket` | `64` | `1`–`1024` | Fragment count for one inner packet. |
| `MaxPendingPerPeer` | `32` | `1`–`1024` | Incomplete fragment sets per peer. |
| `MaxPendingGlobal` | `1024` | `1`–`65536` | Incomplete fragment sets globally. |
| `MaxBytesPerPeer` | `262144` | `4096`–`67108864` | Charged per-peer reassembly bytes. |
| `MaxBytesGlobal` | `8388608` | `1048576`–`536870912` | Charged global reassembly bytes. |
| `TimeoutSeconds` | `5` | `1`–`300` | Incomplete fragment-set lifetime. |

### Recovery

These settings bound outer reconnection and queued inner packets:

| Setting | Default | Range or values | Meaning |
|---|---|---|---|
| `RetryInitialSeconds` | `1` | `1`–`300` | Initial recovery backoff. |
| `RetryMaxSeconds` | `30` | `1`–`3600` | Backoff ceiling; delay doubles to this cap. |
| `MaxAttempts` | `10` | `1`–`100` | Establishment attempts in one recovery sequence. |
| `QueueMaxPackets` | `128` | `1`–`65536` | Per-peer queued-packet cap. |
| `QueueMaxBytes` | `262144` | `1024`–`67108864` | Per-peer queued-byte cap. |
| `QueueMaxAgeSeconds` | `10` | `1`–`3600` | Maximum queued-packet age. |
| `QueueMaxPacketsGlobal` | `4096` | `1`–`1048576` | Queued packets across peers. |
| `QueueMaxBytesGlobal` | `8388608` | `1048576`–`536870912` | Queued bytes across peers. |
| `QueueDropPolicy` | `drop-newest` | `drop-newest`, `drop-oldest` | Per-peer queue-pressure policy. |

These queues hold inner WireGuard packets before outer wrapping, not decrypted
application IP payloads. Global pressure doesn't evict another peer's queue.

## Related limits

Keep these relationships valid when changing defaults:

- Admission pending sessions must fit `General.MaxPeers`. Per-peer admission
  rate/burst limits must not exceed their global equivalents.
- For both establishment and rekey,
  `(MaxAttempts - 1) * RetryIntervalSeconds < TimeoutSeconds`.
- Each minimum must not exceed its corresponding maximum. Per-peer budgets
  must not exceed global budgets.
- Heartbeat liveness must be at least
  `3 * IntervalMaxSeconds + ResponseDelayMaxSeconds`. Clock sample age must be
  greater than the maximum response delay and less than liveness timeout.
  Both peers' negotiated timing must also be compatible.
- Heartbeat minimum padding must fit `MaxDatagramBytes - 64`.
- `AfterPackets < MaxPacketsPerKey` and
  `AfterSeconds + TimeoutSeconds < MaxKeyAgeSeconds`.
- Interface `MTU + 47` must fit `MaxReassembledPacketBytes`. Hybrid additionally
  requires at least 1348 reassembly bytes for its handshake, even at a small MTU.
- The ceiling of `MaxReassembledPacketBytes / (MaxDatagramBytes - 76)` must fit
  `MaxFragmentsPerPacket`. Per-peer fragment memory must be at least
  `MaxReassembledPacketBytes + 64 * MaxFragmentsPerPacket + 256`.
- `Fragmentation.MaxBytesGlobal + Recovery.QueueMaxBytesGlobal` must be
  **less than** `General.MaxStateBytes`. Other charged state still needs space;
  this isn't a guarantee that every configured peer fits at once.

## Validate the configuration

Run validation on each endpoint before starting or restarting its tunnel:

```sh
sudo /usr/local/bin/goboguard --check-config /etc/wireguard/wg0.conf
```

Success prints `Goboguard configuration is valid`. Validation checks local
files, permissions, credentials, MTU and tuning relationships without creating
an interface. It doesn't contact the peer, compare remote profile values,
verify DNS resolution or prove that routing/firewall policy is correct.

For a separate tuning file, put the option before the check:

```sh
sudo /usr/local/bin/goboguard --config /etc/wireguard/test-tuning.conf \
  --check-config /etc/wireguard/wg0.conf
```

After both checks pass, follow [Start and verify a tunnel](operations.md#start-and-verify-a-tunnel).
