#!/usr/bin/env python3
"""Independently check outer-v2 vectors with Python and system libsodium."""
import argparse
import ctypes
import ctypes.util
import hashlib
import hmac
import json
from pathlib import Path
import struct

if not __debug__:
    raise RuntimeError("protocol checks require Python without -O")

FIXTURE = Path(__file__).resolve().parent.parent / "outer/testdata/establishment.json"


def mac(key, value):
    return hmac.new(key, value, hashlib.sha256).digest()


def digest(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def expand(key, label, context):
    return mac(key, label.encode() + b"\0" + context + b"\1")


def frame(kind, payload, padding=b"", counter=0):
    return struct.pack("!BBHIIHH", 1, kind, 0, 0, counter, len(payload), len(padding)) + payload + padding


def vectors():
    sodium = ctypes.CDLL(ctypes.util.find_library("sodium"))
    sodium.sodium_init()
    encrypt = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt
    encrypt.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    encrypt.restype = ctypes.c_int
    decrypt = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt
    decrypt.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_void_p]
    decrypt.restype = ctypes.c_int

    def seal(key, nonce, plain, aad):
        out, length = ctypes.create_string_buffer(len(plain) + 16), ctypes.c_ulonglong()
        assert encrypt(out, ctypes.byref(length), plain, len(plain), aad, len(aad), None, nonce, key) == 0
        cipher = out.raw[:length.value]
        decoded, size = ctypes.create_string_buffer(len(plain)), ctypes.c_ulonglong()
        assert decrypt(decoded, ctypes.byref(size), None, cipher, len(cipher), aad, len(aad), nonce, key) == 0
        assert decoded.raw[:size.value] == plain
        bad = cipher[:-1] + bytes([cipher[-1] ^ 1])
        assert decrypt(decoded, ctypes.byref(size), None, bad, len(bad), aad, len(aad), nonce, key) != 0
        return nonce + cipher

    client, server, psk = bytes(range(32)), bytes(range(32, 64)), bytes(range(128, 160))
    # Keep the established public identities used by the runtime's test harness.
    old = json.loads(FIXTURE.read_text())
    client, server = bytes.fromhex(old["client_public"]), bytes.fromhex(old["server_public"])
    context = b"goboguard/outer/v2\0" + client + server + struct.pack("!7I", 30, 10, 10, 180, 4294901760, 10, 4096)
    root = mac(digest(context), psk)
    admission_key, base, id_key = (expand(root, label, context) for label in ("admission", "session-base", "admission-id"))
    bucket = struct.pack("!Q", 60000000)
    rid = mac(id_key, b"goboguard/rid/v2\0" + bucket)[:16]
    client_nonce, server_nonce, finish_nonce, ready_nonce = (bytes(range(start, start + 24)) for start in (0, 32, 64, 96))
    padding = bytes(range(160, 180))
    admission = client_nonce + rid + mac(admission_key, client_nonce + rid + bucket + padding) + padding
    transcript = digest(context, admission, server_nonce, bucket)
    prk = mac(transcript, base)
    server_key, client_key = (expand(prk, label, transcript) for label in ("server-confirm", "client-confirm"))
    caps = struct.pack("!HH4I", 1232, 64, 2048, 30, 10, 120)
    hello_plain = frame(2, transcript[:16] + caps)
    hello_aad = context + transcript + b"\2"
    hello = seal(server_key, server_nonce, hello_plain, hello_aad)
    finish_plain = frame(3, transcript[:16] + caps + digest(hello), bytes(20))
    finish_aad = context + transcript + b"\3"
    finish = seal(client_key, finish_nonce, finish_plain, finish_aad)
    traffic_hash = digest(transcript, hello, finish)
    traffic_prk = mac(traffic_hash, base)
    c2s, s2c = (expand(traffic_prk, label, traffic_hash) for label in ("traffic/c2s/0", "traffic/s2c/0"))
    ready_plain = frame(4, transcript[:16], bytes(16), 1)
    ready_aad = context + traffic_hash + b"\1"
    ready = seal(s2c, ready_nonce, ready_plain, ready_aad)
    fields = dict(client_public=client, server_public=server, psk=psk,
                  identifier=hashlib.blake2s(b"goboguard/id/v1\0" + client).digest()[:16],
                  context=context, root_prk=root, admission_key=admission_key,
                  admission_id_key=id_key, rotating_identifier=rid, session_base_key=base,
                  client_nonce=client_nonce, server_nonce=server_nonce,
                  admission_padding=padding, admission=admission,
                  handshake_hash=transcript, handshake_prk=prk, session_id=transcript[:16],
                  server_confirmation_key=server_key, client_confirmation_key=client_key,
                  server_hello=hello, server_hello_plaintext=hello_plain, server_hello_aad=hello_aad,
                  client_finish=finish, client_finish_plaintext=finish_plain, client_finish_aad=finish_aad,
                  transcript_hash=traffic_hash, traffic_prk=traffic_prk,
                  client_to_server_key=c2s, server_to_client_key=s2c,
                  server_ready=ready, server_ready_plaintext=ready_plain, server_ready_aad=ready_aad)
    return {key: value.hex() for key, value in fields.items()} | {"outer_version": 2, "bucket": 60000000}


def check_transcript(data):
    """Authenticate a captured four-flight JSON transcript; never print keys."""
    assert data.get("outer_version") == 2, "outer v2 required"
    bucket = data["bucket"]
    assert type(bucket) is int and 0 <= bucket <= 2**64 - 1, "invalid bucket"
    client, server, psk = (bytes.fromhex(data[name]) for name in ("client_public", "server_public", "psk"))
    assert all(len(key) == 32 and any(key) for key in (client, server, psk)) and client != server, "invalid credentials"
    profile = data.get("profile", [30, 10, 10, 180, 4294901760, 10, 4096])
    assert len(profile) == 7 and all(type(n) is int and 0 <= n <= 2**32-1 for n in profile), "invalid profile"
    context = b"goboguard/outer/v2\0" + client + server + struct.pack("!7I", *profile)
    root = mac(digest(context), psk)
    admission_key, base, id_key = (expand(root, label, context) for label in ("admission", "session-base", "admission-id"))
    admission, hello, finish, ready = (bytes.fromhex(data[name]) for name in ("admission", "server_hello", "client_finish", "server_ready"))
    assert 92 <= len(admission) <= 456 and 92 <= len(hello) <= len(admission), "admission/HELLO bounds"
    assert 124 <= len(finish) <= 508 and 72 <= len(ready) <= len(finish), "FINISH/READY bounds"
    encoded_bucket = struct.pack("!Q", bucket)
    rid = mac(id_key, b"goboguard/rid/v2\0" + encoded_bucket)[:16]
    assert hmac.compare_digest(rid, admission[24:40]), "rotating identifier mismatch"
    assert hmac.compare_digest(mac(admission_key, admission[:40] + encoded_bucket + admission[72:]), admission[40:72]), "admission HMAC mismatch"
    sodium = ctypes.CDLL(ctypes.util.find_library("sodium"))
    sodium.sodium_init()
    decrypt = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt
    decrypt.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_void_p]
    decrypt.restype = ctypes.c_int

    def opened(key, wire, aad, kind, payload_length, counter=0):
        out, size = ctypes.create_string_buffer(len(wire)), ctypes.c_ulonglong()
        assert decrypt(out, ctypes.byref(size), None, wire[24:], len(wire)-24, aad, len(aad), wire[:24], key) == 0, "packet authentication failed"
        plain = out.raw[:size.value]
        assert len(plain) >= 16, "truncated frame"
        version, actual_kind, reserved, generation, actual_counter, n, padding = struct.unpack("!BBHIIHH", plain[:16])
        assert (version, actual_kind, reserved, generation, actual_counter, n) == (1, kind, 0, 0, counter, payload_length), "invalid frame fields"
        assert len(plain) == 16+n+padding and not any(plain[16+n:]), "invalid frame padding"
        return plain[16:16+n]

    transcript = digest(context, admission, hello[:24], encoded_bucket)
    prk = mac(transcript, base)
    server_key, client_key = (expand(prk, label, transcript) for label in ("server-confirm", "client-confirm"))
    first = opened(server_key, hello, context+transcript+b"\2", 2, 36)
    assert hmac.compare_digest(first[:16], transcript[:16]), "HELLO confirmation mismatch"
    second = opened(client_key, finish, context+transcript+b"\3", 3, 68)
    assert hmac.compare_digest(second[:16], transcript[:16]) and hmac.compare_digest(second[36:], digest(hello)), "FINISH transcript mismatch"
    traffic_hash = digest(transcript, hello, finish)
    traffic_prk = mac(traffic_hash, base)
    s2c = expand(traffic_prk, "traffic/s2c/0", traffic_hash)
    final = opened(s2c, ready, context+traffic_hash+b"\1", 4, 16, 1)
    assert hmac.compare_digest(final, transcript[:16]), "READY confirmation mismatch"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the operational fixture; never changes archived vectors")
    parser.add_argument("--transcript", type=Path, help="authenticate a captured outer-v2 four-flight JSON transcript")
    args = parser.parse_args()
    if args.transcript:
        if args.write:
            parser.error("--transcript cannot be combined with --write")
        check_transcript(json.loads(args.transcript.read_text()))
        print("Captured outer-v2 admission and all three encrypted flights authenticated")
        return
    expected = vectors()
    check_transcript(expected)
    if args.write:
        FIXTURE.write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n")
    else:
        assert json.loads(FIXTURE.read_text()) == expected, "outer-v2 vector mismatch"
    print("Outer-v2 HKDF, rotating identifier, admission HMAC, padded AEAD and tamper checks passed")


if __name__ == "__main__":
    main()
