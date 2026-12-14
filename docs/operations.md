# Operate Goboguard

This guide is for Linux administrators starting, monitoring, upgrading and
troubleshooting Goboguard 0.3.1. It assumes the binary, helper and systemd unit
are installed as described in [Build and install](build.md). Prepare both
endpoints with the [Configuration guide](configuration.md).

## Before you begin

You need root access, a working Linux TUN device, Bash, iproute2,
`wireguard-tools` and systemd. A profile with `DNS` also needs a `resolvconf`
provider. Default-route handling needs nftables or iptables. Confirm network
access to the server's configured UDP port. Run NTP or an equivalent
time-synchronization service on both endpoints and verify it is synchronized
before connecting. Aim for clock differences well below 30 seconds at default
tuning; don't assume a two-minute allowance. See
[Clock synchronization](configuration.md#clock-synchronization).

Use an existing administrative connection outside the tunnel when changing
routes or upgrading both endpoints. Confirm the selected exchange on each
endpoint:

```sh
/usr/local/bin/goboguard --version
```

Hybrid output includes `Key exchange: x25519-mlkem768`; classic output includes
`Key exchange: classic`. The endpoints must agree. File configuration cannot
change or negotiate this choice.

## Start and verify a tunnel

For the examples in the configuration guide, perform these steps on both
endpoints, starting the server first:

1. Validate local files without changing network state:

   ```sh
   sudo /usr/local/bin/goboguard --check-config /etc/wireguard/wg0.conf
   ```

   Success prints `Goboguard configuration is valid`. This is local preflight,
   not a remote connectivity test.

2. Load the installed unit and enable the tunnel:

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now goboguard@wg0
   ```

3. Inspect the service, interface, routes and inner peer state:

   ```sh
   sudo systemctl status goboguard@wg0 --no-pager
   ip address show dev wg0
   sudo wg show wg0
   ```

4. On the client, generate traffic to an allowed destination:

   ```sh
   ip route get 10.66.0.1
   ping -c 3 10.66.0.1
   sudo wg show wg0 latest-handshakes
   ```

   With the split-tunnel example, the route uses `wg0`, ping replies arrive,
   and the peer's latest-handshake epoch becomes nonzero. If your allowed
   destination is instead `7.7.7.7`, use that address for the route and traffic
   probes. Test an actual permitted application when ICMP is blocked.

5. Check the UDP listener on the server:

   ```sh
   sudo ss -lunp 'sport = :443'
   ```

   For the example, Goboguard owns UDP 443. TCP 443 is a separate service.

The unit uses `Type=oneshot` and `RemainAfterExit=yes`, so `active (exited)`
is the expected setup state. The helper starts the daemon in the background.
**The unit does not supervise daemon crashes.** A green service status alone
doesn't prove the daemon or tunnel is healthy; use peer traffic and listener
checks as well.

## Stop or restart a tunnel

Restart after editing either configuration file. Validate first:

```sh
sudo /usr/local/bin/goboguard --check-config /etc/wireguard/wg0.conf
sudo systemctl restart goboguard@wg0
```

To stop without changing boot enablement:

```sh
sudo systemctl stop goboguard@wg0
```

To stop and disable boot startup:

```sh
sudo systemctl disable --now goboguard@wg0
```

The helper supports manual operation when systemd isn't managing the tunnel:

```sh
sudo /usr/local/libexec/goboguard-quick up wg0
sudo /usr/local/libexec/goboguard-quick down wg0
```

It also accepts an absolute interface-config filename, such as
`/etc/wireguard/wg0.conf`. Choose one lifecycle owner; don't manually tear down
an interface while leaving its unit marked active. The helper always uses
`/usr/local/bin/goboguard` and the default tuning path.

`SaveConfig = true` saves runtime interface state during shutdown, which can
replace edits made while the tunnel was running. Omit it for file-managed
profiles. The helper's `save` command also writes the configuration; `strip`
prints configuration containing credentials. Don't include either output or
`wg show ... dump` in shared diagnostics.

## Monitor health and logs

Inspect startup, shutdown and available daemon logs with:

```sh
sudo journalctl -u goboguard@wg0 -b -n 100 --no-pager
sudo wg show wg0
sudo wg show wg0 latest-handshakes
sudo ss -lunp 'sport = :443'
```

A nonzero inner handshake confirms a completed exchange at that time. It
doesn't independently confirm current outer liveness. Monitor a permitted
application, recent handshakes, receive traffic and the process/listener.
Default heartbeats continue during idle periods; wait across several intervals
when checking continuity.

Earlier builds, including the deployed Linux 0.2.4 binary, can leave
`wg show` transmitted bytes at zero for the outer-send path even when
traffic passes. The current source and Android 0.2.1 count successfully accepted
inner sends, including queued packets; this does not prove UDP delivery.
Use receive counters, application results, iperf and captures alongside status
when diagnosing connectivity.

For more Linux daemon/inner-handshake logging, set `LogLevel = debug` under
`[General]` and restart. `LOG_LEVEL`, if set in the daemon's environment,
overrides the tuning value. The Linux build doesn't attach the Android outer
diagnostic logger: choosing `debug` doesn't provide the Android outer event
stream, heartbeat counters or clock-offset snapshots. Restore the desired
level after collecting diagnostics.

## Change tuning

Back up the existing file, preserve its owner/mode, edit it, run preflight and
restart. Interface and tuning `.conf` files use `0640`, including `wg0.conf`.
Application-owned configuration/runtime directories use `0750`. Don't use a
blanket `chmod 600` on all settings
files or relax credential permissions to fix a tuning-file error.

Coordinate changes to the seven
[matching profile settings](configuration.md#settings-that-must-match) on both
endpoints. For heartbeat bursts, edit client `BurstMinPackets`/`BurstMaxPackets`
and server `ResponseBurstMinPackets`/`ResponseBurstMaxPackets` independently.
Keep liveness and clock-sample limits compatible with maximum intervals and
response delay. For packet size, tune the outer datagram cap before reducing
the inner MTU; see [Fragmentation](how-it-works.md#fragmentation).

The full 1500-byte inner MTU is supported through internal fragmentation.
With the default outer cap, a full-size data packet becomes two UDP datagrams,
so bulk transfers can roughly double their data-packet count. Account for this
when interpreting captures, packet-rate limits and CPU load; it isn't twice
the application data. The changed packet-size pattern is also part of the
obfuscation design described in [Purpose and limits](how-it-works.md#purpose-and-limits).

## Upgrade or roll back

Changing between classic and hybrid requires replacing binaries on **both**
endpoints. Plan an interruption; there is no mixed-mode transition or automatic
downgrade. Keep your administrative connection outside the tunnel.

1. On each endpoint, verify the archive's SHA-256 sidecar, extract into a fresh
   staging directory, and enter its single `goboguard/` root. Follow the
   [installation commands](build.md). Inspect the staged binary and preflight
   existing configuration:

   ```sh
   ./bin/goboguard --version
   sudo ./bin/goboguard --check-config /etc/wireguard/wg0.conf
   ```

2. Back up the installed runtime and configuration on each endpoint. For a
   root-owned rollback tree, create a fresh backup directory:

   ```sh
   for path in /usr/local/share/goboguard \
     /usr/local/share/goboguard/rollback; do
     test -d "$path" || sudo install -d -m 0750 "$path"
   done
   BACKUP_DIR=/usr/local/share/goboguard/rollback/BEFORE_UPGRADE
   sudo mkdir -m 0750 -- "$BACKUP_DIR"
   sudo cp -p /usr/local/bin/goboguard "$BACKUP_DIR/"
   sudo cp -p /usr/local/libexec/goboguard-quick "$BACKUP_DIR/"
   sudo cp -p /etc/systemd/system/goboguard@.service "$BACKUP_DIR/"
   sudo cp -p /etc/wireguard/wg0.conf "$BACKUP_DIR/"
   sudo cp -p /etc/wireguard/goboguard.conf "$BACKUP_DIR/"
   ```

   Replace `BEFORE_UPGRADE` with a unique backup name. `mkdir` must succeed;
   stop if that directory exists. Preserve configuration mode `0640`
   (or compatible legacy `0600`). If `SaveConfig` is enabled, coordinate the backup
   with its shutdown write or capture the final configuration after stopping.

3. Stop the tunnel **before** replacing its executable. Ownership checks refer
   to the installed executable path:

   ```sh
   sudo systemctl stop goboguard@wg0
   ```

4. From the new archive's root, install its runtime files:

   ```sh
   sudo install -o root -g root -m 0755 bin/goboguard \
     /usr/local/bin/goboguard
   sudo install -o root -g root -m 0755 bin/goboguard-config \
     /usr/local/bin/goboguard-config
   sudo install -o root -g root -m 0755 libexec/goboguard-quick \
     /usr/local/libexec/goboguard-quick
   sudo install -o root -g root -m 0644 systemd/goboguard@.service \
     /etc/systemd/system/goboguard@.service
   ```

   Preserve existing credentials and tuning. Compare new example settings
   rather than copying examples over live files. Retain `build-info.json` and
   bundled license notices with your deployment records.

5. Preflight again, reload systemd and start the server, then clients:

   ```sh
   sudo /usr/local/bin/goboguard --check-config /etc/wireguard/wg0.conf
   sudo systemctl daemon-reload
   sudo systemctl start goboguard@wg0
   ```

   Repeat the traffic and mode checks in
   [Start and verify a tunnel](#start-and-verify-a-tunnel).

If verification fails, stop the affected tunnels, restore the backed-up binary,
helper, unit and appropriate configuration files to their original paths,
reload systemd and start them again. Preserve the saved owners/modes. Restore
the same compiled exchange on both endpoints and repeat connectivity checks.
Rolling back only one endpoint across classic/hybrid doesn't restore service.

Version 0.2.1 uses Go's standard-library ML-KEM, without OpenSSL. Rebuild, test
and redistribute after applicable Go cryptographic fixes. Historical 0.2.0
hybrid binaries contain static OpenSSL; an OS OpenSSL update doesn't update
those old executables. See [Key exchange](key-exchange.md).

## Troubleshoot a tunnel

Use these symptoms to choose the next check:

| Symptom | Check |
|---|---|
| Preflight fails | Read the named file/setting error; check service ownership, `0640` configuration files, `0750` application directories, explicit role, unique nonzero PSKs and valid MTU. |
| Startup reports interface already exists | Inspect who owns it. Stop its owning service; don't delete another tunnel or its runtime files. |
| Pair/PSK lease conflict | Look for another local instance using either credential pair. Multiple connections for a system pair aren't supported. |
| No inner handshake | Compare compiled exchanges, identities, PSK, roles and matching profile settings; verify endpoint resolution, UDP port and initial clock agreement. |
| Outer traffic appears but applications fail | Outer establishment alone doesn't establish inner transport. Check inner handshakes, `AllowedIPs`, routes and firewall policy. |
| Tunnel works, then stalls | Check fresh application traffic, heartbeat/liveness settings, rekey deadlines, packet loss and path MTU. Preserve logs and capture before changing limits. |
| IP works but DNS fails | Query the intended DNS server directly, then inspect `DNS`/resolvconf integration and DNS routes. |
| Server tunnel address works but internet egress fails | Check server forwarding, return routing or NAT, and forwarding firewall policy. IPv6 egress needs separate configuration. |
| Unit says active but no daemon/listener exists | The oneshot unit doesn't supervise crashes. Inspect journal, interface and runtime marker before recovery. |
| Ownership-marker error | Inspect the recorded PID and executable; don't remove a marker for a live or unrelated process. |
| Transmitted bytes stay zero | Account for the known outer-send statistics defect; verify with application traffic/captures. |

### Replies leave from the wrong local address

On a Linux server with multiple local addresses, replies must preserve the
received destination address and interface as their source metadata. This also
applies to an anchor address behind a provider's Reserved IP translation.

The original v0.3.0 Linux receive-offload path loses this metadata when moving
packets between batch buffers, even for ordinary datagrams that were not
coalesced. The corrected source copies ancillary data with every output
datagram. Install v0.3.1 and restart the affected server instance to apply this
correction. Version 0.3.0 clients using the same compiled exchange remain
compatible; protocol settings need no change. See the
[UDP reply-source bug report](bug-udp-reply-source.md) for reproduction and evidence.

Capture the external interface with numeric addresses to verify the reply source:

```sh
sudo tcpdump -ni eth0 -nn 'udp and port 51821'
```

For a DigitalOcean anchor address, the local reply source should be the anchor;
the client should see the Reserved IP after provider translation. Scope VPN
internet-access NAT to the required client source subnets. Existing connection
tracking entries can retain translations after NAT rules change.

### Runtime ownership and cleanup

Ownership markers and pair/PSK leases live in `/run/goboguard`; the interface's
marker is `/run/goboguard/wg0.pid`. New runtime directories use `0750`, markers
`0640`, and protected UAPI sockets `0600`. Startup can reclaim a stale marker
only when its recorded process no longer exists. A reused unrelated PID needs
operator inspection. After an abnormal crash, helper teardown may refuse a
dead marker, and routes, DNS or firewall state may need manual reconciliation
with your baseline. Automated crash cleanup is not implemented. Don't erase
the runtime directory or issue broad interface/firewall deletion commands.

## Capture outer traffic

Capture on the physical interface, not the tunnel interface, to inspect only
the outer UDP stream. On the development/test capture host, use the mounted
`/build` filesystem and check free space before a long capture:

```sh
findmnt /build
test -w /build
df -h /build
for path in /build/goboguard /build/goboguard/captures; do
  test -d "$path" || install -d -m 0750 "$path"
done
```

Don't create a replacement `/build` directory on the root filesystem when the
mount is unavailable. Choose a fresh capture filename, then run:

```sh
sudo bash -c '
umask 027
exec tcpdump -Z root -nn -B 8192 -s 96 -i CAPTURE_INTERFACE \
  -w /build/goboguard/captures/outer.pcap \
  "host SERVER_ADDRESS and udp port 443"
'
```

Replace `CAPTURE_INTERFACE` with the physical interface, such as `ens192`, and
`SERVER_ADDRESS` with the POP's IP. Adjust port 443 if you configured another
port. Stop with Ctrl-C; retain tcpdump's packet/drop counts. Create a checksum
in the same directory:

```sh
cd /build/goboguard/captures
sudo sha256sum outer.pcap | sudo tee outer.pcap.sha256
sudo sha256sum -c outer.pcap.sha256
```

A 96-byte snapshot retains original lengths and some outer nonce/ciphertext
while limiting payload capture. It usually omits the authentication tag and
cannot support complete AEAD verification. No visible DNS plaintext isn't
proof of the outer encryption: the inner WireGuard layer already encrypts
application traffic. Full cryptographic analysis needs complete datagrams and
carefully protected test-only secrets. Don't add inner captures or expose
credentials as part of routine troubleshooting.

## Recorded hybrid throughput test

On December 7, 2026, the Debian test client and owned Debian 13 amd64 POP ran
Goboguard 0.2.0 with X25519 + OpenSSL ML-KEM-768. The client routed only
`7.7.7.7/32` through the tunnel. The following conditions define this result:

| Measurement | Result |
|---|---|
| Workload | One client-to-server iperf3 3.18 TCP stream |
| Schedule | 120 seconds idle, 300-second test, at least 60 seconds idle tail |
| Receiver | 7,450,001,408 bytes in 300.023024 seconds |
| Application throughput | 198.651458 Mbit/s average at the receiver |
| Capture | Outer UDP 443 only, Ethernet snapshot length 96 |
| Capture duration | 483.107560 seconds |
| Total packets | 12,169,495; zero reported kernel drops |
| Packets before/during/after iperf | 66 / 12,169,397 / 32 |
| PCAP size | 1,362,983,464 bytes |
| Largest outer UDP payload | 1232 bytes |
| Continuity | DNS before/after; hybrid inner rekeys during the window |

The owner supplied this Wireshark graph from that capture:

![Wireshark All Packets graph in one-second intervals: idle until about 120 seconds, a roughly 250 Mbit/s outer-traffic plateau with brief dips until about 420 seconds, then an idle tail.](images/hybrid-throughput.png)

The graph's **All Packets** series describes captured outer traffic, including
both directions, encapsulation and retransmitted traffic. It is a different
measurement from iperf's 198.65 Mbit/s received application data. Snapshot
truncation preserves original packet lengths. The graph shows brief dips;
this run doesn't establish their cause or attribute them to rekeys.

Idle 72-byte server datagrams formed candidate reply bursts of
3, 3, 4, 5, 3, 3 and 5 packets after excluding setup. The setup exclusion matters
because SERVER_READY also has a 72-byte wire size. These observations are
consistent with heartbeat reply bursts; truncated ciphertext doesn't identify
or authenticate the frame types, heartbeat IDs or timestamps.

The original PCAP SHA-256 is:

```text
f48801a36f20367e83b2b1b2333c668e80b7575a3b5a52d007f65a6fa789d6ef
```

Raw iperf output, timing, PCAP/checksum, verification and final-state records
remain on the development host in
`/build/goboguard/captures/20261208T000731Z-hybrid-iperf-outer-snap96/`.
The directory uses UTC; the local test date was December 7. These large test
artifacts and credentials aren't bundled with distributions. The temporary
client, peer and iperf listener were removed after verification; the POP was
left on the hybrid build.

This is one captured stream/direction, without a controlled transparent
WireGuard baseline, reverse-direction measurement or long soak. It doesn't
establish a speed guarantee or complete the performance/security acceptance
gates. For the packet flow behind these checks, see
[How Goboguard works](how-it-works.md).
