# Select and inspect the compiled key exchange

Goboguard has two compilations. The default classic build retains WireGuard's
Noise IKpsk2 X25519 handshake. The hybrid build adds a standard-library
`crypto/mlkem` ML-KEM-768 contribution. Both endpoints must use the same compilation.
Configuration, retries, roaming and outer recovery cannot change this selection.

Use `make KEY_EXCHANGE=classic` or `make KEY_EXCHANGE=hybrid`. Internally, Go
build constraints select the `keyexchange.Hybrid` constant: the
`goboguard_mlkem` tag enables hybrid. Both Linux modes build with `CGO_ENABLED=0`;
neither needs OpenSSL. The module requires Go 1.26 or newer, and tooling pins
Go 1.26.11. Android 0.3.0 uses the same implementation through its build script's
`--key-exchange classic|hybrid` option. The JNI bridge still requires CGO and
the Android NDK. Run the Linux binary with
`--version` to inspect the exchange.

For how the exchange fits into the two encryption layers, see
[How Goboguard works](how-it-works.md). Follow the
[Operations guide](operations.md#upgrade-or-roll-back) when changing the
compiled exchange on a deployed pair.

## Hybrid exchange

The initiator creates fresh X25519 and ML-KEM key pairs. Its first message
carries the ML-KEM public key encrypted within the existing authenticated
Noise flow. The responder encapsulates to that public key with `crypto/mlkem` and
returns the encrypted ML-KEM ciphertext. The initiator decapsulates using its
ephemeral private key. Both peers mix the resulting 32-byte secret into the
Noise chaining key through HKDF-BLAKE2s, retaining the X25519 and configured
PSK contributions. The final confirmation authenticates the combined exchange.
Ordinary inner transport encryption remains unchanged. Version 0.3.0 replaces
the outer admission protocol with v2; both inner modes require the upgrade.

The construction is based on the unofficial Noise HFS draft, with encrypted
KEM fields and explicit hybrid header binding. Hybrid initiation/response
types are 5/6 and sizes are 1348/1196 bytes; classic retains types 1/2 and
148/92 bytes. Both retain trailing cookie MACs and use the existing outer
fragmentation/reassembly. Invalid contributions or final authentication fail
the exchange. ML-KEM implicit rejection is handled by final AEAD confirmation;
a successful decapsulation API call alone does not authenticate a response.

Each pending initiator exchange owns a Go ML-KEM decapsulation key. Replacement, accepted
opposite initiation, success, expiry, peer removal and device shutdown release
the key reference under handshake/key locking. Bad/stale replies preserve a
valid pending exchange. `Close` is idempotent and prevents further use while
serialized with decapsulation. Temporary shared-secret byte slices are cleared
after copying into the handshake interface. The standard API exposes no key
erasure operation: Go manages released key storage, so closing a key doesn't
promise immediate physical erasure of its internal data or other secret copies.

X25519 is not quantum-resistant. The hybrid intends to protect session-key
confidentiality while either key-establishment component remains secure. It
does not make X25519 identity authentication post-quantum. Existing peer PSKs,
identity binding, authenticated transcript and confirmation remain essential.
The complete Goboguard composition has not received independent cryptographic
review, and no production security claim follows from passing tests.

## Dependency updates and evidence

Development and releases use the Go standard library. Rebuild and redistribute
after applicable Go cryptographic fixes; updating a deployment host's Go or
OpenSSL installation doesn't change an existing executable. Follow
[build and deployment instructions](build.md) to select an artifact and verify
its SHA-256 sidecar. No runtime fallback or updater is present.

Wrapper tests check key operations, malformed inputs, implicit rejection and
concurrent close. An independent raw-wire responder checks both transcript
schedules and traffic keys with its own key schedule. These
checks supplement tamper/replay/lifecycle and paired-tunnel tests; they are not
an independent security audit. Basic S9+ connectivity was verified after an Aruba UDP443 policy correction;
v0.3.0 device execution and broader platform acceptance remain separate gates. Unverified
platform, deployment, performance and soak gates remain open.

Version 0.2.1 replaces the OpenSSL provider used in 0.2.0 without changing
hybrid wire types, sizes, transcript, X25519/PSK mixing or traffic encryption.
Mixed-provider userspace tunnel tests pass with either backend as initiator:
they carry bidirectional data at MTU 1500, request an inner rekey and complete
outer rotations in both directions. Historical 0.2.0 artifacts retain their
embedded OpenSSL; keeping one for migration compatibility checks doesn't make
OpenSSL a 0.2.1 build dependency.

Primary references:

- [Go crypto/mlkem API](https://pkg.go.dev/crypto/mlkem).
- [Noise hybrid forward secrecy draft](https://github.com/noiseprotocol/noise_hfs_spec/blob/master/noise_hfs.md).
- [FIPS 203 ML-KEM](https://doi.org/10.6028/NIST.FIPS.203).

## Outer v2 admission in v0.3.0

Both inner exchange variants use the same outer v2 admission hardening. The
HKDF context is `goboguard/outer/v2\0`. A separate `admission-id` expansion
keys the bucket-rotating identifier; the admission HMAC authenticates the
nonce, identifier, bucket and random padding. The complete padded transcript
continues into confirmation and traffic derivation. The server verifies
admissions before spending limits, retains accepted nonces in a bounded cache,
and never sends an unsolicited HELLO retry. Independent operational vectors
are in `outer/testdata/establishment.json`; check them with
`python3 scripts/protocol_vectors.py` (requires system libsodium for this
optional offline check, not for the tunnel).

Outer v1 and v2 do not interoperate or negotiate. Upgrade servers, Linux
clients and Android clients together. Both ends must also retain the same
classic/hybrid compilation choice. See
[Outer establishment](how-it-works.md#outer-establishment) for packet bounds.

To authenticate a captured four-flight transcript offline, use:

```sh
python3 scripts/protocol_vectors.py --transcript /path/to/transcript.json
```

The JSON contains `outer_version` (2), `bucket`, hex-encoded `client_public`,
`server_public`, `psk`, `admission`, `server_hello`, `client_finish` and
`server_ready`. An optional seven-integer `profile` overrides the default
compatibility profile. Protect the input as credentials (0600); the checker
prints no keys. It verifies packet authentication and framing, not whether the
captured admission was fresh or previously accepted by a running server.
