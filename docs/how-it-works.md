# How Goboguard works

This guide explains the implemented v0.3.1 outer-v2 packet flow for operators and
developers. It describes the outer session, inner key exchange, heartbeats,
replay protection, key rotation and recovery. For settings and commands, see
the [Configuration guide](configuration.md) and [Operations guide](operations.md).

## Purpose and limits

Goboguard was created with two primary goals: **make VPN traffic harder to
profile and fingerprint**, and **provide post-quantum resistance**. It combines
nonce-first symmetric wrapping, randomized idle traffic and internal
fragmentation to reduce recognizable protocol and flow patterns. Strong
symmetric PSKs and the hybrid X25519 + ML-KEM-768 exchange support the
post-quantum goal. Better obfuscation doesn't mean perfect concealment:
an observer can still analyze the resulting traffic.

The design connects these goals to the following choices:

- **A symmetric outer exchange with nonce-first packets.** Authentication uses
  derived PSK material from the first flight, without exposing the inner
  WireGuard handshake. Packets begin with a random nonce rather than a fixed
  protocol marker. The first admission is HMAC-authenticated cleartext;
  subsequent outer messages use symmetric authenticated encryption.
- **Different packet boundaries.** Internal fragmentation preserves a full
  1500-byte inner MTU while splitting large packets into smaller encrypted
  outer datagrams. This changes the packet sizes and counts an observer sees,
  as another part of the obfuscation design.
- **Randomized idle traffic.** Client heartbeat intervals, burst sizes and
  padding vary; server reply delays and burst sizes vary independently. This
  avoids a strictly periodic single-packet keepalive pattern. Heartbeats still
  produce idle traffic, and application traffic isn't fully reshaped.
- **Quantum-resistant confidentiality as a goal.** The outer layer starts from
  a random 256-bit PSK and symmetric primitives; the hybrid inner exchange
  adds ML-KEM-768 alongside X25519. Public nonces bind exchanges and support
  safe encryption; they aren't secrets or substitutes for PSK entropy.

Nonce-first framing alone doesn't prove resistance to fingerprinting.
Handshake lengths vary, but an admission identifier remains linkable within
one time bucket. Traffic timing, direction and endpoints remain observable. Resistance to passive classifiers and active
probing hasn't been established by the functional or throughput tests.

## Two encryption layers

Goboguard is a userspace WireGuard fork. Applications send ordinary IP traffic;
Linux routing selects the tunnel, and Goboguard's inner WireGuard layer
encrypts the IP packet. An independent outer layer wraps the resulting
WireGuard packet before sending it over UDP.

The outbound flow is:

```mermaid
flowchart LR
    A[Application IP packet] --> B[Linux route and TUN]
    B --> C[Inner WireGuard encryption]
    C --> D[Outer framing and fragmentation]
    D --> E[Outer authenticated encryption]
    E --> F[UDP to the peer]
```

On reception, outer authentication/replay checks and reassembly precede inner
WireGuard processing. Inner authenticated IP packets reach the TUN device and
Linux routing. Internal outer-key control records are consumed internally;
they aren't delivered as application IP packets.

The layers have different jobs:

| Layer | Key establishment | Packet protection |
|---|---|---|
| Inner classic | WireGuard Noise IKpsk2 with X25519 and the configured PSK | WireGuard transport encryption |
| Inner hybrid | X25519 plus Go crypto/mlkem ML-KEM-768 mixed into the authenticated Noise exchange, retaining the PSK | WireGuard transport encryption |
| Outer | Derived PSK material, time bucket and fresh endpoint nonces | XChaCha20-Poly1305 with directional keys |

The compiled exchange changes the **inner** establishment. It doesn't add
ML-KEM to the initial outer admission. Both endpoints require Goboguard and
the same compiled exchange; ordinary WireGuard peers aren't compatible.

## Roles and peer identity

The configured server listens; the client initiates outer establishment.
Roles don't negotiate or switch during a session. There is no simultaneous
outer initiation or parallel connection for the same system pair. This role
restriction doesn't prevent either side from initiating an inner rekey.

Each endpoint has a WireGuard static identity and each pair has a unique
nonzero PSK. The BLAKE2s peer identifier remains available locally; it is no
longer sent in admissions. Outer v2 derives a separate admission-identifier key
from the PSK, both identities and the protocol profile:

```text
id_key = HKDF-Expand(root, "admission-id", context)
rid(bucket) = HMAC-SHA256(id_key, "goboguard/rid/v2\0" || be64(bucket))[0:16]
```

The server precomputes identifiers for eligible buckets and uses a bounded
lookup before verifying the admission HMAC. The identifier changes each bucket,
but admissions from one client within that bucket remain linkable.
Linux pair/PSK leases prevent concurrent local instances from using the same
pair or PSK, including a reversed-role duplicate.

## Outer establishment

Before sending inner WireGuard packets over the outer session, the endpoints
complete four flights:

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: ADMISSION: nonce, rotating identifier, HMAC, random padding
    S->>C: SERVER_HELLO: nonce, encrypted confirmation and capabilities, tag
    C->>S: CLIENT_FINISH: nonce, encrypted confirmation and capabilities, tag
    S->>C: SERVER_READY: nonce, encrypted confirmation, tag
    Note over C,S: Inner WireGuard exchange and transport use the active outer session
```

1. The client adds its clock correction to Unix epoch seconds, selects a
   bucket and generates a fresh 24-byte nonce. It sends the nonce, rotating
   16-byte identifier, 32-byte HMAC and random padding. The HMAC covers the
   nonce, identifier, bucket and every padding byte.
2. The server verifies the HMAC before consuming admission rate limits. It
   rejects used nonces, applies per-peer/global limits and pending-state bounds,
   then sends an encrypted SERVER_HELLO with confirmation and capabilities.
3. The client authenticates the reply and sends padded CLIENT_FINISH with its
   confirmation, capabilities and transcript binding.
4. The server authenticates FINISH and returns padded SERVER_READY. The client
   authenticates READY before using the established outer transport.

HKDF-SHA256 uses the context label `goboguard/outer/v2\0` and derives separate
admission, identifier, confirmation and directional traffic keys. The accepted
bucket, both nonces and complete authenticated handshake transcript bind the
session keys. Outer v1 is unsupported; upgrade every endpoint together.

| Flight | Accepted UDP payload size | Padding sent |
|---|---|---|
| Admission | 92–456 bytes | Uniform random length from max(20, configured minimum) to configured maximum; random contents. |
| SERVER_HELLO | 92–456 bytes | Encrypted zero padding; total no larger than the admission it answers. |
| CLIENT_FINISH | 124–508 bytes | Configured random length of encrypted zero padding. |
| SERVER_READY | 72–508 bytes | Encrypted zero padding; total no larger than the FINISH it answers. |

Padding lengths are selected independently for each new flight. The encrypted
flights can select zero bytes. Their padding is zero-filled, appended after the
frame payload and covered by AEAD authentication. Admission padding is random
because it is sent outside encryption.
Cached retransmissions retain the original padding, nonce and ciphertext.

`Establishment.PaddingMinBytes` and `PaddingMaxBytes` default to 0 and 256.
Send settings need not agree; receive bounds are protocol constants. All four
flights fit the smallest supported 512-byte outer datagram cap.

Retries resend cached wire bytes. The server never sends timer-driven HELLO
retries: it answers identical admissions from the pending candidate, bounded by
the attempt limit. A fresh authenticated admission replaces a pending exchange
while preserving the committed READY reply. Each server handshake response is
bounded by the client datagram it answers, in both bytes and packet count.

Peer-profile values must match. Packet-size/reassembly limits negotiate to the
smaller supported values, while incompatible heartbeat timing or insufficient
reassembly capacity rejects establishment.

### What appears on the wire

The initial admission is authenticated cleartext:

```text
24-byte nonce | 16-byte rotating identifier | 32-byte HMAC | random padding
```

Subsequent outer datagrams
have the following layout:

```text
24-byte nonce | encrypted frame header + payload + padding | 16-byte AEAD tag
```

The encrypted frame header is 16 bytes and carries version/type, generation,
packet counter, payload length and padding length. Frame types, heartbeat IDs,
server timestamps and inner packets are inside ciphertext. A normal unpadded
data frame adds 56 bytes to its inner WireGuard packet. Fragment metadata adds
another 20 bytes per fragment.

The admission identifier is visible and stable within one time bucket. Packet
lengths, timing, endpoints and burst patterns also remain observable. Outer
encryption doesn't remove traffic analysis or make the listener invisible.

## Inner key exchange

Once outer establishment permits packet forwarding, the inner device performs
the compiled WireGuard exchange. Classic retains the original X25519 handshake.
Hybrid additionally creates an ephemeral ML-KEM-768 key pair at the initiator.
The responder encapsulates to the encrypted KEM public key; the initiator
decapsulates the encrypted KEM ciphertext.

Both endpoints mix the KEM secret into the Noise chaining key using
HKDF-BLAKE2s while retaining the X25519 and PSK contributions. Final
authenticated confirmation is required; a decapsulation call alone
doesn't authenticate a peer. Invalid contributions or a mismatched compiled
exchange don't establish inner transport.

Classic initiation/response packets are 148/92 bytes. Hybrid packets are
1348/1196 bytes and use distinct handshake types. The outer layer fragments
them when necessary. Subsequent inner transport encryption stays the same.
See [Compiled key exchange](key-exchange.md) for construction and native-key
lifecycle details.

## Heartbeats and clock correction

An active client schedules heartbeat bursts at randomized intervals, defaulting
to 15–30 seconds. A burst contains 3–5 independently encrypted packets by
default. They share one incrementing 64-bit heartbeat ID but have fresh outer
nonces/counters and randomized padding. Burst IDs restart with a new outer
session; they are separate from the per-generation packet counter.

The server processes the first new ID, updates liveness and schedules one
reply burst after a randomized delay, defaulting to 0–10 seconds. Further
packets with the same or older ID don't schedule another reply. The server's
reply count is independently randomized, defaulting to 3–5 packets.

Each reply contains the echoed ID and the server's Unix epoch at send time,
with a fresh nonce/counter. Replies have no padding and are 72-byte UDP
payloads. The client accepts only the first fresh reply for a tracked ID for
clock and liveness updates:

```text
fudge_seconds = authenticated_server_send_epoch - local_receipt_epoch
effective_epoch = local_epoch + fudge_seconds
```

The offset begins at `InitialFudgeSeconds`, normally zero, and remains in
memory per peer. It doesn't change the operating-system clock or rewrite the
configuration. The calculation doesn't estimate one-way latency. Samples
older than `ClockSampleMaxAgeSeconds`, untracked IDs and later duplicate
replies don't alter clock/liveness state. Initial admission still requires
clocks to be close enough before a heartbeat can authenticate a correction.

NTP or an equivalent time-synchronization service is strongly recommended on
both endpoints. Aim for an initial difference well below 30 seconds with the
default tuning. Bucket boundaries can permit some differences approaching one
minute, but a one- or two-minute allowance isn't guaranteed; two minutes is
outside the default window. Heartbeat correction cannot bootstrap a session
whose initial admission fails. See [Clock synchronization](configuration.md#clock-synchronization).
The server's `Admission.ClockSkewSeconds` makes the acceptance allowance
tunable; the configuration guide includes a two-minute example.

## Replay protection and time

Admission time checks and packet replay checks are separate:

- Admission authenticates a quantized Unix-time bucket. At defaults, the
  server checks its current 30-second bucket and one neighboring bucket on
  each side. This is not an exact per-packet wall-clock difference check.
  Accepted nonces remain in a bounded per-peer cache until their bucket expires;
  a full cache rejects new admissions. On startup the server rejects admission
  buckets at or before its startup bucket. With aligned clocks this can defer
  connection establishment by one bucket plus retry delays (30 seconds by
  default). The cache is in memory; it is not durable replay protection across
  restarts or arbitrary wall-clock changes.
- Active traffic authenticates its frame and enforces a sliding receive
  counter window, defaulting to 8192 packets per generation. It rejects
  duplicates, counters outside the window and invalid generations. Counters
  don't wrap; hard limits require rotation or recovery.

Deadlines, key ages, queue expiry and liveness use Linux CLOCK_BOOTTIME, which
includes suspended time. Wall-clock adjustments don't extend these lifetimes.
Authenticated fresh heartbeat events update liveness; the default liveness
timeout is 120 seconds.

## Outer key rotation

Each direction rotates its outer key independently. Defaults trigger an
update after 120 seconds or 16,777,216 sent packets, with a hard 180-second
key-age limit and a separate hard packet limit. These are outer-key settings,
not the inner WireGuard handshake schedule or a change in compiled exchange.

Updates travel in authenticated **inner WireGuard control records**. The
control sequence is UPDATE, STAGED_ACK, ACTIVATE and ACTIVE_ACK. A peer stages
the replacement before activation; ordinary traffic under a staged generation
isn't accepted. Session/direction/generation checks bind the transition.

The receiver temporarily retains the old generation for reordered packets,
retiring it when either overlap bound is reached: 10 seconds or 4096 packets
by default. The sender waits a complete remote overlap after ACTIVE_ACK before
another rotation. Failed convergence or hard limits discard the outer session
and enter recovery rather than continuing with expired keys.

## Fragmentation

The default maximum complete outer UDP payload is 1232 bytes, excluding IP/UDP
headers. If an inner WireGuard packet doesn't fit, the outer layer splits it
and independently authenticates/encrypts each fragment. This is protocol-level
fragmentation, not a request for IP-layer fragmentation.

The receiver validates fragments, enforces per-peer/global memory and count
budgets, and reassembles the inner packet before dispatch. Incomplete sets
expire after five seconds by default. There is no outer data-fragment
retransmission: a missing fragment discards the incomplete packet; inner
handshake retry or the application's transport handles loss as applicable.

MTU 1500 is the inner default. The reassembly cap must cover `MTU + 47` bytes;
hybrid also needs at least 1348 bytes for initiation. Establishment fails if
negotiated limits can't carry the required packets. Lowering the outer cap
increases fragment overhead; it doesn't increase the physical path MTU.

At the default 1232-byte outer UDP cap, each fragment carries up to 1156 bytes
of the inner WireGuard packet: the remaining 76 bytes hold outer framing,
fragment metadata, nonce and tag. A full-size 1500-byte IP packet, after inner
WireGuard encapsulation, therefore becomes **two outer datagrams**, then is
reassembled before inner decryption and IP delivery.

Large file transfers dominated by full-size packets can roughly double their
outbound data-packet count compared with one outer datagram per inner packet.
This doesn't mean twice as many application bytes: the extra cost is fragment
framing, network headers and per-packet processing. ACKs, small packets,
heartbeats, retries and the negotiated datagram cap affect the total capture
count, so an entire flow needn't show an exact 2:1 ratio.

Changing packet boundaries and wire-size patterns contributes to the design
goal of making traffic harder to profile. Fragmentation is deterministic for
a given packet and cap, so its own patterns remain observable.

## Recovery and bounded state

On liveness/key expiry, failed establishment or failed key update, the runtime
clears invalid session state and incomplete fragments. The initiating client
reestablishes the outer session with bounded retries. Recovery backoff doubles
from one second up to 30 seconds by default.

While unavailable or during a key transition, bounded queues can retain inner
WireGuard packets before outer wrapping. They don't hold decrypted application
IP packets. Packet count, bytes and age limits bound retention. After a
recovery sequence exhausts its attempts, queued packets are cleared and demand
is disabled; later outbound traffic can trigger another sequence subject to
the backoff gate. Queues and session state aren't durable across process exit.

Runtime budgets bound charged outer allocations, rather than the entire
process, Go runtime or inner WireGuard memory. Pressure can drop or reject
work; it doesn't promise lossless delivery.

## Security and verification scope

Quantum resistance isn't a claim that a PSK or symmetric cipher is
unbreakable. Generic quantum search, such as Grover's algorithm, offers a
theoretical speedup for brute-force key search; strong random keys remain
essential. [NIST's post-quantum FAQ](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs)
discusses this distinction and its practical constraints. That guidance is
background on symmetric cryptography, not validation of Goboguard's composition.

The initial outer PSK composition has no forward secrecy after PSK compromise.
The hybrid adds a post-quantum contribution to **inner session confidentiality**;
it doesn't make X25519 identity authentication itself post-quantum or upgrade
the outer admission to a KEM exchange. Its security depends on the full
authenticated composition, not the algorithm names alone.

Unit, interoperability, tamper/replay, paired-tunnel and live POP tests provide
implementation evidence. The [recorded throughput run](operations.md#recorded-hybrid-throughput-test)
also exercised hybrid rekeys and heartbeat-sized bursts. Independent protocol
review, the complete platform/fault/soak/performance matrix, and Android
continuity/hybrid support remain pending. Goboguard is experimental; these
guides don't claim production security validation.
