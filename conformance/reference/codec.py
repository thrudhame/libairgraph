"""RFC 8949 / draft-10 plus M1 working layouts; run in the guest with cbor2."""
import hashlib
import ipaddress
import json
import struct

from cbor2 import dumps


def encode(value):
    return dumps(value, canonical=True)


def canonical_hash(value):
    return hashlib.blake2b(encode(value), digest_size=32, person=b"airgraph:hash:v0").digest()


def geometry():
    page = encode([9, bytes(21 * 32), (b"\x14" + bytes(48)) * 208])
    piece = encode([6, [bytes(32), 4095, 4096, 3], page, bytes(64)])
    wire_piece = bytes(24 + len(piece) + 16)
    box = encode([0, bytes(32), bytes(64), bytes(32) + b"\x01\x00", bytes(8), wire_piece])
    return dict(page=len(page), piece=len(piece), wire_piece=len(wire_piece),
                box=len(box), outer_overhead=len(box) - len(wire_piece))


def vectors():
    cases = []

    def add(name, kind, encoded, valid=True, signed=None):
        case = dict(name=name, kind=kind, hex=encoded.hex(), valid=valid)
        if signed is not None:
            case["signed_preimage_hex"] = encode(signed).hex()
        cases.append(case)

    for n in (0, 23, 24, 255, 256, 65535, 65536, 2**32, 2**64 - 1):
        add(f"uint-{n}", "canonical", encode(n))
    for code in ("1800", "9f00ff", "5f40ff", "0001", "61ff"):
        add(f"noncanonical-{code}", "canonical", bytes.fromhex(code), False)

    a, b, c = (bytes([n]) * 32 for n in (1, 2, 3))
    sig = bytes(range(64))
    card = encode([a, b, c])  # SPEC 3.1 untyped card, not another type tag
    assert len(card) == 103
    add("card", "canonical", card)
    for name, preimage in (("device-cert", [2, a, b]),
                           ("piece", [6, [a, 0, 1, 0], b"\x09"])):
        add(name, "object", encode(preimage + [sig]), signed=preimage)
    add("unassigned-tag", "object", encode([29]), False)
    key = b"\xa0" + bytes(31)
    add("prefix-101", "placement", key + struct.pack(">H", 3))
    add("unpadded-prefix", "placement", key + struct.pack(">H", 2), False)
    fp = bytes(range(16))
    register = [3, 3, key, 5, 42]
    data = [2, 3, key, fp, []]
    for verb in ([1, 3, key, [0, fp]], data, register,
                 [4, 3, key, 42], [5, 3, key, fp], [6, a], [7],
                 [8, [6, ipaddress.ip_address("2001:db8::1").packed, 1700], 6, [7]]):
        add(f"verb-{verb[0]}", "verb", encode(verb))
    add("deposit", "verb", encode(data + [42]))
    add("register-claimed-id", "verb", encode(register + [a]), False)
    add("wake-epoch", "verb", encode([5, 3, key, fp, 42]), False)
    payload = bytes(189)  # 256-byte padded hello minus 67-byte header
    frame = struct.pack(">4sB16sQ32sHHH", b"AGW0", 1, bytes(16), 0,
                        bytes(32), 0, 1, len(payload)) + payload
    add("hello", "frame", frame)
    add("hello-trailing", "frame", frame + b"\x00", False)
    payload = struct.pack(">Q", 6) + b"example"
    frame = struct.pack(">4sB16sQ32sHHH", b"AGW0", 6, a[:16], 17,
                        b, 0, 1, len(payload)) + payload + c
    add("reply-part-frame-shape-only", "frame", frame)

    seed = bytes(range(16))
    bloom = canonical_hash([seed, a])
    return dict(source="RFC 8949 sec. 3, 4.2 and App. A; SPEC draft-10 sec. 2.4, 3.1, 5.1, 5.3, 5.5; M1 plan sec. 3 working register; Python cbor2/struct/hashlib; conformance/reference/codec.py",
                cases=cases, geometry=geometry(), recognition=dict(
                    ids=[b.hex(), a.hex(), a.hex()],
                    fingerprint_preimage_hex=encode([a, b]).hex(),
                    fingerprint_hex=canonical_hash([a, b])[:16].hex(),
                    salt_hex=seed.hex(), bloom_preimage_hex=encode([seed, a]).hex(),
                    bloom_digest_hex=bloom.hex(),
                    bloom_positions=[
                        dict(bits=bits, indices=[n % bits for n in struct.unpack(">4I", bloom[:16])])
                        for bits in (4096, 1048576)
                    ]))


if __name__ == "__main__":
    print(json.dumps(vectors(), indent=2))
