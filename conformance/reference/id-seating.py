"""Independent integer/IP-network model of draft-10 sec. 2.1 seating."""
import ipaddress
import json


def hex_id(number):
    return number.to_bytes(32, "big").hex()


def address_class(address):
    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        return "ipv4:" + ipaddress.ip_network(f"{ip}/26", strict=False).network_address.packed.hex()
    if any(ip in ipaddress.IPv6Network(prefix) for prefix in
           ("::ffff:0:0/96", "2002::/16", "64:ff9b::/96")):
        return None
    return "ipv6:" + ipaddress.ip_network(f"{ip}/48", strict=False).network_address.packed[:6].hex()


def seating(target, rows, count):
    groups = {}
    for identity, ip in rows:
        if (cls := address_class(ip)) is not None:
            groups.setdefault(cls, []).append(identity)
    members = [sorted(ids, key=lambda identity: identity ^ target) for ids in groups.values()]
    return sorted(members, key=lambda ids: ids[0] ^ target)[:count]


def vectors():
    cases = []
    for left, right in ((1, 0), (0x012345 << 232, 0xFF0055 << 232), (2**256 - 1, 0xFE)):
        cases.append(dict(kind="xor", name=f"xor-{len(cases)}", left=hex_id(left),
                          right=hex_id(right), expected=hex_id(left ^ right)))
    key = int.from_bytes(bytes(range(0xA0, 0xC0)), "big")
    for depth in (0, 1, 7, 8, 9, 255, 256, 257):
        rest = 256 - depth
        result = hex_id((key >> rest) << rest) if rest >= 0 else None
        cases.append(dict(kind="prefix", name=f"prefix-{depth}", key=hex_id(key),
                          depth=depth, expected=result))
    for ip in ("192.0.2.63", "192.0.2.64", "192.0.2.255", "2001:db8:abc:ffff::1",
               "2001:db8:abd::1", "::ffff:192.0.2.64", "2002:c000:240::1", "64:ff9b::192.0.2.64",
               "64:ff9b:1::1", "::1"):
        cases.append(dict(kind="class", name=ip, ip=ip, expected=address_class(ip)))
    rows4 = [(0x25, "192.0.2.67"), (0x21, "192.0.2.79"),
             (0x2D, "192.0.2.1"), (0x22, "192.0.2.130"), (0x15, "192.0.2.2")]
    rows6 = [(10, "2001:db8:a:ffff::1"), (1, "2001:db8:a::2"), (2, "2001:db8:b::1"),
             (3, "2001:db8:c::1"), (0, "64:ff9b::192.0.2.1")]
    for name, target, rows, count, writer in (("ipv4-cut", 0x20, rows4, 2, 0x25),
                                              ("ipv4-run-short", 0, rows4, 16, 0x2D),
                                              ("ipv6", 0, rows6, 16, 10)):
        peers = [dict(id=hex_id(identity), pointer=f"[{ip}]:1700" if ":" in ip else f"{ip}:1700")
                 for identity, ip in rows]
        result = seating(target, rows, count)
        common = dict(target=hex_id(target), peers=peers, count=count)
        cases.append(dict(kind="seating", name=name, **common,
                          expected=[[hex_id(identity) for identity in ids] for ids in result]))
        cases.append(dict(kind="stripe", name=f"{name}-stripe", **common, writer=hex_id(writer),
                          expected=[hex_id(min(ids, key=lambda identity: identity ^ writer)) for ids in result]))
    return dict(source="SPEC draft-10 sec. 2.1: XOR, class masks and exactly three IPv6 exclusions, continuous seats and RAID 0 writer stripe; Python big-endian integers/ipaddress; conformance/reference/id-seating.py",
                cases=cases)


if __name__ == "__main__":
    print(json.dumps(vectors(), indent=2))
