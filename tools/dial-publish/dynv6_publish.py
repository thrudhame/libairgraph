#!/usr/bin/env python3
"""Publish this seed's bootstrap-dial TXT record on configured dynv6 zones."""

import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys


DNS_HEADER = struct.Struct("!6H")
DNS_TXT_IN = struct.pack("!HH", 16, 1)
DEFAULT_DNS = "1.1.1.1,8.8.8.8"
TIMEOUT = 5


class PublishError(Exception):
    """An operational failure with a message safe to show to the operator."""


def zone_labels(zone):
    name = zone.removesuffix(".")
    labels = name.lower().split(".")
    if not name.isascii() or len(name) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("expected a DNS zone name with ASCII labels")
    return tuple(label.encode("ascii") for label in labels)


def encode_txt_query(zone, query_id):
    """Encode a recursive IN TXT query for the zone apex."""
    name = b"".join(bytes([len(label)]) + label for label in zone_labels(zone))
    return DNS_HEADER.pack(query_id, 0x0100, 1, 0, 0, 0) + name + b"\0" + DNS_TXT_IN


def read_dns_name(packet, offset):
    """Return decoded labels and the offset after the name's wire encoding."""
    labels = []
    next_offset = None
    name_size = 1
    while offset < len(packet):
        size = packet[offset]
        if size == 0:
            return tuple(labels), next_offset or offset + 1
        if (size & 0xC0) == 0xC0 and offset + 1 < len(packet):
            pointer = ((size & 0x3F) << 8) | packet[offset + 1]
            if not DNS_HEADER.size <= pointer < offset:
                break
            if next_offset is None:
                next_offset = offset + 2
            offset = pointer
            continue
        if size > 63 or offset + 1 + size > len(packet):
            break
        name_size += size + 1
        if name_size > 255:
            break
        labels.append(packet[offset + 1 : offset + 1 + size].lower())
        offset += size + 1
    raise ValueError("invalid DNS name")


def read_txt_data(data):
    """Join the character strings belonging to one TXT record."""
    chunks = []
    offset = 0
    while offset < len(data):
        end = offset + 1 + data[offset]
        if end > len(data):
            raise ValueError("truncated DNS TXT string")
        chunks.append(data[offset + 1 : end])
        offset = end
    return b"".join(chunks)


def dns_response_header(packet, query_id):
    if len(packet) < DNS_HEADER.size:
        raise ValueError("short DNS header")
    response_id, flags, questions, answers, _, _ = DNS_HEADER.unpack_from(packet)
    if response_id != query_id or (flags & 0xF800) != 0x8000 or questions != 1:
        raise ValueError("unexpected DNS response")
    return flags, answers


def parse_txt_response(packet, zone, query_id):
    """Read only IN TXT answers owned by the queried apex."""
    flags, answers = dns_response_header(packet, query_id)
    rcode = flags & 0x000F
    if flags & 0x0200 or rcode not in (0, 3):
        raise ValueError("incomplete or unsuccessful DNS response")
    question, offset = read_dns_name(packet, DNS_HEADER.size)
    apex = zone_labels(zone)
    if question != apex or packet[offset : offset + 4] != DNS_TXT_IN:
        raise ValueError("DNS response question does not match")
    if rcode == 3:  # NXDOMAIN
        return []

    offset += 4
    values = []
    for _ in range(answers):
        owner, offset = read_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("short DNS answer header")
        record_type, record_class, _, size = struct.unpack_from("!HHIH", packet, offset)
        start = offset + 10
        offset = start + size
        if offset > len(packet):
            raise ValueError("short DNS answer data")
        if owner == apex and (record_type, record_class) == (16, 1):
            values.append(read_txt_data(packet[start:offset]))
    return values


def query_txt(zone, resolver):
    query_id = secrets.randbits(16)
    query = encode_txt_query(zone, query_id)
    family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect((resolver, 53))
        sock.sendall(query)
        packet = sock.recv(65535)

    flags, _ = dns_response_header(packet, query_id)
    if flags & 0x0200:  # TC: the resolver could not fit the answers in UDP.
        with socket.create_connection((resolver, 53), timeout=TIMEOUT) as sock:
            sock.sendall(struct.pack("!H", len(query)) + query)
            with sock.makefile("rb") as reply:
                size = reply.read(2)
                if len(size) != 2:
                    raise ValueError("short DNS TCP frame")
                length = int.from_bytes(size, "big")
                packet = reply.read(length)
                if len(packet) != length:
                    raise ValueError("short DNS TCP frame")
    return parse_txt_response(packet, zone, query_id)


def dns_has_record(zone, resolvers, desired):
    """Treat a match from any resolver as live; an outage is not a miss."""
    answered = False
    for resolver in resolvers:
        try:
            values = query_txt(zone, resolver)
        except (OSError, ValueError):
            continue
        if desired in values:
            return True
        answered = True
    if not answered:
        raise PublishError(f"{zone}: no usable DNS answer")
    return False


def udp_port_listening(output, port):
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 5 and fields[3].rpartition(":")[2] == str(port):
            return True
    return False


def public_ipv4(output):
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[2] != "inet":
            continue
        address = ipaddress.IPv4Interface(fields[3]).ip
        if address.is_global and not (address.is_multicast or address.is_reserved):
            return str(address)
    raise PublishError("no public local IPv4 address; set --ip or AIRGRAPH_DIAL_IP")


def command_output(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        raise PublishError(f"could not run {' '.join(args)}") from None


def plan_record_actions(records, zone, ip, port):
    """Reconcile this IP's single-endpoint apex TXT records only."""
    desired = f"airgraph1 {ip}:{port}"
    own_endpoint = re.compile(rf"airgraph1 {re.escape(ip)}:[0-9]{{1,5}}")
    owned = {
        record["id"]: record["data"]
        for record in records
        if record["type"] == "TXT"
        and record["name"].lower() in ("", "@", f"{zone}.")
        and own_endpoint.fullmatch(record["data"])
    }
    if any(type(record_id) is not int for record_id in owned):
        raise PublishError("dynv6 returned an invalid record ID")
    if not owned:
        return [("POST", None, {"name": "", "type": "TXT", "data": desired})]
    # Prefer an already current record so cached DNS misses need no writes.
    keep = min(owned, key=lambda record_id: (owned[record_id] != desired, record_id))
    actions = []
    if owned[keep] != desired:
        actions.append(("PATCH", keep, {"data": desired}))
    actions.extend(
        ("DELETE", record_id, None) for record_id in sorted(owned) if record_id != keep
    )
    return actions


def read_token(path):
    try:
        token = Path(path).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise PublishError("could not read the dynv6 token file") from None
    if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        raise PublishError("the dynv6 token file does not contain a bearer token")
    return token


def dynv6_request(token, method, path, data=None):
    # Use a direct HTTPS connection: a redirect must never forward the token.
    connection = http.client.HTTPSConnection("dynv6.com", timeout=TIMEOUT)
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    body = None
    if data is not None:
        body = json.dumps(data)
        headers["Content-Type"] = "application/json"
    try:
        connection.request(method, "/api/v2" + path, body=body, headers=headers)
        with connection.getresponse() as response:
            if not 200 <= response.status < 300:
                raise PublishError(f"dynv6 {method} failed (HTTP {response.status})")
            if method == "GET":
                rows = json.loads(response.read())
                if not isinstance(rows, list):
                    raise PublishError("dynv6 returned an unexpected response")
                return rows
    except (OSError, http.client.HTTPException, ValueError):
        raise PublishError(f"dynv6 {method} request failed") from None
    finally:
        connection.close()


def reconcile_zone(token, zone, zone_id, ip, port):
    path = f"/zones/{zone_id}/records"
    records = dynv6_request(token, "GET", path)
    try:
        actions = plan_record_actions(records, zone, ip, port)
    except (AttributeError, KeyError, TypeError):
        raise PublishError("dynv6 returned unexpected record data") from None
    for method, record_id, data in actions:
        record_path = path if record_id is None else f"{path}/{record_id}"
        dynv6_request(token, method, record_path, data)
    return len(actions)


def publish(args):
    if not udp_port_listening(command_output("ss", "-H", "-lun"), args.port):
        raise PublishError(f"UDP port {args.port} is not listening")
    ip = args.ip or public_ipv4(
        command_output("ip", "-4", "-o", "addr", "show", "scope", "global")
    )
    desired = f"airgraph1 {ip}:{args.port}".encode("ascii")

    missing = []
    failed = False
    for zone in args.zone:
        try:
            if dns_has_record(zone, args.dns, desired):
                print(f"{zone}: already live in DNS")
            else:
                missing.append(zone)
        except PublishError as error:
            print(error, file=sys.stderr)
            failed = True
    if not missing:
        return int(failed)

    token = read_token(args.token_file)
    zones = dynv6_request(token, "GET", "/zones")
    try:
        zone_ids = {zone["name"].lower().removesuffix("."): zone["id"] for zone in zones}
    except (AttributeError, KeyError, TypeError):
        raise PublishError("dynv6 returned unexpected zone data") from None
    for zone in missing:
        try:
            zone_id = zone_ids.get(zone)
            if type(zone_id) is not int:
                raise PublishError("zone not found or has an invalid ID in dynv6")
            changes = reconcile_zone(token, zone, zone_id, ip, args.port)
            print(f"{zone}: {changes} record change(s)")
        except PublishError as error:
            print(f"{zone}: {error}", file=sys.stderr)
            failed = True
    return int(failed)


def parse_args(argv, environ, *, provider="dynv6", description=__doc__):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--zone", action="append", help=f"{provider} zone; repeat for more zones")
    parser.add_argument("--port", type=int, default=environ.get("AIRGRAPH_DIAL_PORT", "1700"))
    parser.add_argument("--ip", default=environ.get("AIRGRAPH_DIAL_IP"))
    parser.add_argument(
        "--token-file",
        default=environ.get("AIRGRAPH_DIAL_TOKEN_FILE", f"/etc/airgraph-dial/{provider}.token"),
    )
    parser.add_argument("--dns", default=DEFAULT_DNS, help="comma-separated public DNS resolver IPs")
    args = parser.parse_args(argv)
    zones = args.zone or environ.get("AIRGRAPH_DIAL_ZONES", "").replace(",", " ").split()
    if not zones:
        parser.error("set --zone or AIRGRAPH_DIAL_ZONES")
    if not 1 <= args.port <= 65535:
        parser.error("--port / AIRGRAPH_DIAL_PORT must be between 1 and 65535")
    try:
        names = (b".".join(zone_labels(zone)).decode("ascii") for zone in zones)
        args.zone = list(dict.fromkeys(names))
    except ValueError as error:
        parser.error(str(error))
    try:
        args.dns = [str(ipaddress.ip_address(item.strip())) for item in args.dns.split(",")]
    except ValueError:
        parser.error("--dns must list resolver IP addresses")
    if args.ip:
        try:
            args.ip = str(ipaddress.IPv4Address(args.ip))
        except ValueError:
            parser.error("--ip / AIRGRAPH_DIAL_IP must be an IPv4 address")
    return args


def main(argv=None):
    args = parse_args(argv, os.environ)
    try:
        return publish(args)
    except PublishError as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
