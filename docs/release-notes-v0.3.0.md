# Goboguard v0.3.0

Version 0.3.0 replaces the outer admission protocol with v2. Upgrade every
server and client together, including Android. Versions using outer v1 cannot
connect; there is no negotiation or fallback. Keep the same classic/hybrid
inner-exchange selection at both ends.

## Changes

- Admission HMAC verification and replay rejection precede admission rate
  limits, preventing forged packets from consuming legitimate admission tokens.
- A bounded per-peer nonce cache rejects replayed admissions. A full cache
  rejects new admissions until eligible entries expire; it never evicts a live
  nonce to make room.
- A PSK-derived identifier rotates each time bucket. The BLAKE2s identifier
  remains local and is no longer sent in admissions.
- All four handshake flights have variable padding. Admission padding is
  random and HMAC authenticated; encrypted flights append zero-filled padding
  inside authenticated encryption. Their randomized lengths can include zero. Server replies never exceed the client packet
  being answered, and HELLO retransmissions require a client retransmission.
- Fresh admissions replace pending exchanges while preserving committed READY
  replies. Dispatch follows exchange state instead of fixed packet lengths.
- Classic and hybrid inner handshake packets continue through an outer rekey.
- Linux and the patched Android BOOTTIME toolchain use Go 1.26.11. Android
  identifies this release as version 0.3.0, version code 6.

## Configuration and upgrade

Existing private keys, peer PSKs, endpoints, addresses and interface profiles
continue to work after both endpoints upgrade. The tuning file keeps
`FormatVersion = 1` and adds three settings with defaults when omitted:

```ini
[Admission]
ReplayCacheEntries = 64

[Establishment]
PaddingMinBytes = 0
PaddingMaxBytes = 256
```

Merge settings into existing sections; do not add duplicate sections.
`ReplayCacheEntries` accepts 8–4096. Handshake minimum padding accepts 0–384,
maximum accepts 20–384, and minimum must not exceed maximum. Admissions always
add at least 20 bytes. Send padding settings need not match between peers.

After a server starts, it rejects admissions from its startup bucket and older
buckets. With aligned clocks, allow one bucket plus retry delays before new
connections succeed: 30 seconds at default bucket width. Keep NTP enabled.
The replay cache is in memory; this rule does not provide durable replay
protection through arbitrary clock changes or every possible restart scenario.

Stop old endpoints, install matching v0.3.0 packages on all peers, preflight the
configuration, and restart them together. Verify handshakes and application
traffic after the startup bucket passes. Roll back all endpoints together if
needed; a mixed v1/v2 deployment cannot communicate.

See [Build and install](build.md), [Configuration](configuration.md) and
[How Goboguard works](how-it-works.md) for commands and protocol details.

## Validation limits

Functional, race, malformed-input and fuzz checks support the implementation;
they do not establish crash immunity, resistance to traffic classifiers or
production cryptographic security. Independent review remains open. Previously
deployed v0.2 clients and their endurance results do not validate v0.3.0.
