# Linux UDP replies use the wrong source address

**Status:** Fixed in Linux v0.3.1. Reproduced in v0.3.0.

## Impact

On a Linux server with multiple local addresses and UDP receive offload enabled,
Goboguard can reply from its default local source instead of the address that
received the request. A stateful client firewall can reject those packets, so
the server receives setup traffic but the tunnel does not establish.

The defect applies to both classic and hybrid builds. It can affect ordinary
datagrams as well as coalesced packets because both use the offload batch-buffer
relocation path. Earlier versions were not separately tested for this report.

## Reproduction and observed behavior

In the reported DigitalOcean setup, a Reserved IP maps incoming UDP traffic to
the Droplet's local anchor address. Before the correction, the Droplet receives
the request at the anchor but sends a reply from its primary public address.
The client's OPNsense firewall records the unexpected source as a state
violation. Restricting server masquerading to VPN client subnets and deleting
the matching conntrack entries does not resolve the defect.

A self-contained local reproduction uses two loopback addresses:

1. Open the standard UDP bind with receive offload enabled.
2. Send a request from `127.0.0.1` to the server at `127.0.0.2`.
3. Receive through the normal batch path and reply using its returned endpoint.
4. Inspect the reply's source address at the client.

**Expected:** The reply comes from `127.0.0.2` and the server's listening port.

**Before the fix:** The reply comes from `127.0.0.1` and the server's listening port.

The real-socket regression is `TestStdNetBindOffloadReplySource` in
`conn/sticky_linux_test.go`. It skips when UDP receive offload is unavailable.

## Root cause and correction

`splitCoalescedMessages` moves received datagrams from tail buffers to the start
of a batch. It copied payload bytes and the remote address, but omitted the
ancillary data and its length. The subsequent endpoint construction therefore
lost `IP_PKTINFO` or `IPV6_PKTINFO`, including the received local address and
interface index. Sending a reply without that information allowed the kernel
to select its default source address.

The fix copies ancillary data and its length for each output datagram, including
in-place output. The existing packet-info handling then selects the correct
reply address and interface. It does not reflect GRO metadata into outgoing
packets or change which packets are authenticated or answered.

## Verification

- IPv4 and IPv6 tests cover preserved local addresses and interface indices for
  ordinary and split datagrams.
- A real UDP socket test verifies the source address and port seen by the client.
- The focused tests pass 20 repeated runs; full classic/hybrid suites, conn,
  outer and device race checks, and vet pass for the correction.
- The owner-provided post-fix AU capture shows both request destinations and
  reply sources using the local anchor address. Tunnel pings to `172.16.1.1`
  succeed twice out of two attempts. A separate interrupted two-packet sample
  to the client's address receives one reply; these samples are too short to
  characterize sustained packet loss.

## Resolution

Install v0.3.1 on affected Linux servers and restart the affected instances.
Keep the compiled exchange compatible with clients. Version 0.3.0 peers remain
wire-compatible; no key, endpoint, protocol or tuning migration is required.
Keep internet-access NAT scoped to the VPN client source networks.

See the [v0.3.1 release notes](release-notes-v0.3.1.md) and
[reply-source troubleshooting](operations.md#replies-leave-from-the-wrong-local-address).
