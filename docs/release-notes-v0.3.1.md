# Goboguard v0.3.1

Version 0.3.1 fixes Linux UDP replies leaving from the wrong local address on
servers with multiple addresses, including DigitalOcean Reserved IP setups.

## Fixed

The receive-offload path moved datagrams between batch buffers without copying
their ancillary address metadata. Replies could then use the server's primary
IP instead of the local address that received the request. Stateful client
firewalls could reject the replies, preventing tunnel establishment.

The corrected path preserves the packet-info metadata for every output datagram,
including ordinary packets and packets split from a UDP GRO aggregate. This
retains the local reply source address and interface alongside the sender's
address and port. Authentication and reply policy are unchanged.

See the [bug report](bug-udp-reply-source.md) for reproduction and root cause.

## Upgrade

Install the matching classic or hybrid v0.3.1 executable on affected Linux
servers and restart their Goboguard instances. Allow the startup time bucket to
pass before verifying handshakes and traffic: up to 30 seconds plus retry delays
at default settings. See [Build and install](build.md) and
[Operate Goboguard](operations.md).

Version 0.3.1 remains compatible with v0.3.0 peers using the same compiled
exchange. Outer protocol v2, configuration `FormatVersion = 1`, keys, peer PSKs,
endpoints and tuning settings are unchanged. There is no outer-v1 fallback.
This Linux release does not rebuild or change the Android app's version.

## Verification

IPv4 and IPv6 metadata regression tests and a real loopback UDP reply-source
test reproduce the defect before the fix and pass afterward. Full classic and
hybrid suites, race checks and vet pass for the correction.

The owner verified the correction in a patched v0.3.0 build on DigitalOcean AU:
captured replies use the anchor address, and tunnel pings succeed. The short ping samples do not
establish sustained packet-loss or performance results. Independent security
review, broader hardware validation and Android rebuilding remain outside this
release's verification.
