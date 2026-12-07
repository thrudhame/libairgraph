"""Draft-10 sec. 3.1 and 5.3 oracle; no libairgraph code or output is used."""
import hashlib
import hmac
import json

from argon2.low_level import Type, hash_secret_raw
from nacl.bindings import (crypto_sign_ed25519_pk_to_curve25519,
                           crypto_sign_ed25519_sk_to_curve25519, crypto_sign_seed_keypair)
from nacl.signing import SigningKey

from codec import canonical_hash, encode, geometry


def raw_hash(data):
    return hashlib.blake2b(data, digest_size=32, person=b"airgraph:raw:v0\0").digest()


def sha256_mac(key, data):
    return hmac.digest(key, data, "sha256")


def derive(label, data, length):
    # RFC 5869: extract with label as salt, expand with empty info.
    prk = sha256_mac(label.encode("ascii"), data)
    block, output = b"", b""
    for i in range(1, length // 32 + 1):
        block = sha256_mac(prk, block + bytes([i]))
        output += block
    return output


def postage_cases(seed):
    # Synthetic signed bytes sized by SPEC 5.5.4 and the working frame. This
    # proves the postage boundary, not that the opaque piece opens as content.
    signing_key = SigningKey(seed)
    wire_piece = bytes(i % 256 for i in range(geometry()["wire_piece"]))
    blob = raw_hash(wire_piece)
    paid = b"\xa0" + bytes(31) + b"\x00\x03"
    challenge = canonical_hash(["airgraph:pow:v0", blob, paid])
    proof = next(i.to_bytes(8, "big") for i in range(65536)
                 if canonical_hash([challenge, i.to_bytes(8, "big")])[0] == 0)
    wrong_proof = next(i.to_bytes(8, "big") for i in range(256)
                       if canonical_hash([challenge, i.to_bytes(8, "big")])[0] != 0)
    sig = signing_key.sign(wire_piece).signature
    for name, prefix, nonce, signature, valid in (
        ("valid-ancestor", 0x80, proof, sig, True),
        ("wrong-prefix", 0x00, proof, sig, False),
        ("wrong-proof", 0x80, wrong_proof, sig, False),
        ("wrong-signature", 0x80, proof, bytes([sig[0] ^ 1]) + sig[1:], False),
    ):
        frame = encode([0, bytes(signing_key.verify_key), signature, paid, nonce, wire_piece])
        yield dict(name=name, kind="outer_postage", frame_hex=frame.hex(),
                   shelf_key_hex=(bytes([prefix]) + bytes(31)).hex(), shelf_depth=1,
                   blob_id_hex=blob.hex(), valid=valid)


def vectors():
    seed = bytes(range(32))
    salt = bytes(range(16, 32))
    value = ["fixture", bytes.fromhex("ff0018"), 256, [False, None]]
    canonical = encode(value).hex()
    ed_pk, ed_sk = crypto_sign_seed_keypair(seed)
    cases = [dict(name="raw-content-address", kind="raw_hash", input_hex=canonical,
                  expected_hex=raw_hash(bytes.fromhex(canonical)).hex()),
             dict(name="canonical-array", kind="canonical_hash", canonical_hex=canonical,
                  expected_hex=canonical_hash(value).hex()),
             dict(name="canonical-mac", kind="mac", canonical_hex=canonical, key_hex=seed.hex(),
                  expected_hex=sha256_mac(seed, bytes.fromhex(canonical)).hex()),
             dict(name="persona-conversion", kind="persona", seed_hex=seed.hex(), ed25519_hex=ed_pk.hex(),
                  x25519_private_hex=crypto_sign_ed25519_sk_to_curve25519(ed_sk).hex(),
                  x25519_public_hex=crypto_sign_ed25519_pk_to_curve25519(ed_pk).hex()),
             dict(name="m1-vault-v19", kind="vault_stretch", seed_hex=seed.hex(), salt_hex=salt.hex(),
                  expected_hex=hash_secret_raw(seed, salt, 3, 65536, 1, 32, Type.ID, 19).hex())]
    for length, label, preimage in ((32, "airgraph:entry-key:v0", canonical),
                                    (64, "airgraph:pq-persona:v0", encode([seed]).hex())):
        kind = f"derive{length}"
        cases.append(dict(name=kind, kind=kind, label=label, canonical_hex=preimage,
                          expected_hex=derive(label, bytes.fromhex(preimage), length).hex()))
    cases.extend(postage_cases(seed))
    return dict(source="SPEC draft-10 sec. 2.4, 3.1, 5.3 and 5.5.4; M1 plan sec. 3 vault/outer proof choices; RFC 5869, RFC 8949, RFC 9106; Python hashlib/hmac, cbor2, PyNaCl/libsodium, argon2-cffi; conformance/reference/spec-derivations.py",
                cases=cases)


if __name__ == "__main__":
    print(json.dumps(vectors(), indent=2))
