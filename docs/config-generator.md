# Generate server and client configurations

Use `goboguard-config` to create paired WireGuard-style profiles for Goboguard
0.2.4. It allocates client tunnel addresses from the server's configured subnet
and adds peers without rewriting unrelated settings or comments.

Install Python 3.11 or newer and wireguard-tools. The distribution includes
`bin/goboguard-config`; [installation instructions](build.md) copy it to
`/usr/local/bin`. From a source checkout, invoke `scripts/goboguard-config`
by its absolute path while working in your profile directory.

## Start with a server

Create a working directory for the credential files, then run the command:

```sh
mkdir -m 0750 profiles
cd profiles
goboguard-config
```

When neither file exists, the command creates **only `server.conf`** with a
fresh private key and these defaults:

| Setting | Default |
|---|---|
| Server tunnel address and subnet | `10.66.0.1/24` |
| Listening UDP port | `443` |
| Inner MTU | `1500` |

Edit the server's `Address` and prefix to choose your subnet, and change
`ListenPort` if needed. Run the command again:

```sh
goboguard-config
```

It prompts for the **server public IP or hostname**, then its public UDP port
(defaulting to the server's configured listening port). For a server behind
NAT, enter the externally reachable address and forwarded port. The resulting
client `Endpoint`, such as `vpn.example.net:443`, tells the client where to
connect. This is separate from the private tunnel address, such as `10.66.0.1`.
IPv6 endpoints are written in bracket notation automatically.

The command creates `client.conf` with a fresh private key and pair PSK, then
adds that client's public key, PSK and assigned address to `server.conf`.
Generated client addresses use `/32` for IPv4 or `/128` for IPv6. The new client
initially routes only the server's tunnel address. Configure additional
`AllowedIPs`, DNS or internet egress using the [configuration guide](configuration.md).

## Generate another client

Move or rename the generated client file, leaving `server.conf` in place:

```sh
mv client.conf laptop.conf
goboguard-config
```

The command creates another literal `client.conf` and appends another server
peer. It selects the lowest usable address not reserved by the server's own
addresses or any existing server peer's `AllowedIPs` prefixes. With defaults,
the first client gets `10.66.0.2` and the next gets `10.66.0.3`.

Allocation reads configuration; it does not probe the network. Reserve any
unmanaged addresses in the server configuration. The allocator skips entire
reserved ranges efficiently, including IPv6 ranges, and reports exhaustion
without changing either file. Multiple server addresses require selection of
one address/prefix when the subnet is ambiguous.
If an existing server lacks an Address or ListenPort, the tool prompts for
the missing setting and fills it before adding the peer. CLI answers can
provide these values as well.

## Add a new server to an existing client

Place the existing profile at the literal `client.conf` filename and leave
`server.conf` absent. Run `goboguard-config`. It prompts for the new server's:

1. Tunnel address and subnet prefix.
2. Listening UDP port, default `443`.
3. Public IP or hostname and public UDP port.

The chosen subnet must contain exactly one existing client address; choose a
different tunnel host address for the server. For example, a client with
`10.66.0.2/32` that already reaches a server at `10.66.0.1` can add a server
at `10.66.0.3/24`.

The tool creates a fresh **server** private key and pair PSK, keeps the client's
private key and addresses, creates the server's client peer, and **appends a
new server peer** to `client.conf`. All existing client peers remain unchanged.
The new peer routes only the new server's tunnel host address. An exact host
route or endpoint already assigned to another peer is refused. A host route
is more specific than a preserved broader route, so that server address uses
the new peer even if an existing peer routes `0.0.0.0/0` or `::/0`.

When both files exist, the command checks their keys, shared PSK and mutual
address routes. A matching pair is left unchanged; a mismatch is reported
without regenerating credentials.

## Use CLI answers in scripts

The same inputs are available as arguments. Filenames remain fixed in CWD:

| Option | Meaning |
|---|---|
| `--endpoint HOST:PORT` | Reachable server IP/hostname and public UDP port. Use `[IPv6]:PORT` for IPv6. |
| `--server-address ADDRESS/PREFIX` | Set a new server's tunnel address/prefix, or select one already configured on an existing server. |
| `--listen-port PORT` | Set a new server's UDP listen port. An existing server's port must match. |
| `--non-interactive` | Fail if required information is missing; never prompt. |

For an existing server, generate a client without prompts:

```sh
goboguard-config --non-interactive --endpoint vpn.example.net:443
```

For an existing client and a missing server:

```sh
goboguard-config --non-interactive \
  --server-address 10.66.0.3/24 --listen-port 443 \
  --endpoint second.example.net:443
```

When both files are absent, `--server-address` and `--listen-port` override the
initial server defaults; the command still creates only the server. A second
run creates the client. Supplied answers are used when needed; missing answers
prompt only on a terminal. Optional defaults still apply in scripts. Redirected
input fails for missing required answers rather than waiting, even
without `--non-interactive`. Exit status is zero for success or a matching
pair, and nonzero for invalid input, cancellation, conflicts or write failure.

## Protect and install the profiles

These are working profiles, so the generator does not check their owner or
permission modes, or impose ownership/mode requirements on your working
directory. Normal operating-system read/write access is still required.
New and updated profiles belong to the invoking user and use mode `0640`;
the tool does not try to preserve a different original owner.
Symlinks, hard-linked credentials and nonregular files are refused. It never
prints private keys or PSKs, executes hooks, changes live peers, or starts a
tunnel. Concurrent generator runs in the same directory are serialized by
refusing an overlapping run.

Avoid editing profiles during generation.
Publication checks for changed source files and rolls back a caught failure.
If restoration fails, a `0640` recovery copy is retained at the path printed
in the error. Inspect and restore it before retrying. Publishing two files is
not atomic across power failure; a partial pair is detected on the next run
and must be reviewed rather than silently replaced.

Transfer the two profiles securely to their respective systems; do not distribute
the server's private configuration to clients. Install each intended profile as
`/etc/wireguard/wg0.conf`, owned by root with mode `0640`. Set `Role = server`
or `Role = client` in that system's `/etc/wireguard/goboguard.conf` (mode `0640`).
The generator does not create or change this shared tuning file.
The daemon and service helper enforce final ownership and permission checks
under `/etc/wireguard`. Both interface and tuning files permit `0640`, while
legacy `0600` files remain accepted; group write/execute and other-user access
are refused. Application-owned configuration/runtime directories use `0750`.

Both endpoints must use the same compiled key exchange. Validate each installed
profile before activation:

```sh
sudo goboguard --check-config /etc/wireguard/wg0.conf
```

Then follow [service operation](operations.md#start-and-verify-a-tunnel).
Generated files are configuration inputs; they do not enable forwarding, NAT,
DNS changes or firewall access automatically.
