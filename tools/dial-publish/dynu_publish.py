#!/usr/bin/env python3
"""Publish this seed's bootstrap-dial TXT record on configured Dynu zones."""

import http.client
import json
import os
from pathlib import Path
import re
import sys

from dynv6_publish import (
    TIMEOUT,
    PublishError,
    command_output,
    dns_has_record,
    parse_args,
    public_ipv4,
    udp_port_listening,
)


def plan_record_actions(records, ip, port):
    """Reconcile this IP's single-endpoint apex TXT records only."""
    desired = f"airgraph1 {ip}:{port}"
    own_endpoint = re.compile(rf"airgraph1 {re.escape(ip)}:[0-9]{{1,5}}")
    owned = {
        record["id"]: record
        for record in records
        if record["recordType"] == "TXT"
        and record["nodeName"] == ""
        and not record.get("wildcard", False)
        and own_endpoint.fullmatch(record["textData"])
    }
    if any(type(record_id) is not int or record_id <= 0 for record_id in owned):
        raise PublishError("Dynu returned an invalid record ID")
    data = {"nodeName": "", "recordType": "TXT", "textData": desired, "state": True, "ttl": 300}
    if not owned:
        return [("POST", None, data)]
    # Prefer an already current record so cached DNS misses need no writes.
    current = {
        record_id for record_id, record in owned.items()
        if record["textData"] == desired and record.get("state", True)
    }
    keep = min(current or owned.keys())
    actions = []
    if keep not in current:
        data["ttl"] = owned[keep].get("ttl", data["ttl"])
        actions.append(("POST", keep, data))
    actions.extend(
        ("DELETE", record_id, None) for record_id in sorted(owned) if record_id != keep
    )
    return actions


def read_token(path):
    try:
        token = Path(path).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise PublishError("could not read the Dynu API key file") from None
    if not re.fullmatch(r"[!-~]+", token):
        raise PublishError("the Dynu API key file does not contain an API key")
    return token


def dynu_request(token, method, path, data=None):
    # Use a direct HTTPS connection: a redirect must never forward the key.
    connection = http.client.HTTPSConnection("api.dynu.com", timeout=TIMEOUT)
    headers = {"API-Key": token, "Accept": "application/json"}
    body = None
    if data is not None:
        body = json.dumps(data)
        headers["Content-Type"] = "application/json"
    try:
        connection.request(method, "/v2" + path, body=body, headers=headers)
        with connection.getresponse() as response:
            if not 200 <= response.status < 300:
                raise PublishError(f"Dynu {method} failed (HTTP {response.status})")
            if response.status == 204 and method != "GET":
                return None
            result = json.loads(response.read())
            if not isinstance(result, dict):
                raise PublishError("Dynu returned an unexpected response")
            status = result.get("statusCode", response.status)
            if "exception" in result or type(status) is not int or not 200 <= status < 300:
                raise PublishError(f"Dynu {method} returned an API error")
            return result
    except (OSError, http.client.HTTPException, ValueError):
        raise PublishError(f"Dynu {method} request failed") from None
    finally:
        connection.close()


def response_rows(response, field):
    rows = response.get(field)
    if not isinstance(rows, list):
        raise PublishError(f"Dynu returned an unexpected {field} list")
    return rows


def reconcile_zone(token, zone_id, ip, port):
    path = f"/dns/{zone_id}/record"
    records = response_rows(dynu_request(token, "GET", path), "dnsRecords")
    try:
        actions = plan_record_actions(records, ip, port)
    except (KeyError, TypeError):
        raise PublishError("Dynu returned unexpected record data") from None
    for method, record_id, data in actions:
        record_path = path if record_id is None else f"{path}/{record_id}"
        dynu_request(token, method, record_path, data)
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
    zones = response_rows(dynu_request(token, "GET", "/dns"), "domains")
    try:
        zone_ids = {zone["name"].lower().removesuffix("."): zone["id"] for zone in zones}
    except (AttributeError, KeyError, TypeError):
        raise PublishError("Dynu returned unexpected zone data") from None
    for zone in missing:
        try:
            zone_id = zone_ids.get(zone)
            if type(zone_id) is not int or zone_id <= 0:
                raise PublishError("zone not found or has an invalid ID in Dynu")
            changes = reconcile_zone(token, zone_id, ip, args.port)
            print(f"{zone}: {changes} record change(s)")
        except PublishError as error:
            print(f"{zone}: {error}", file=sys.stderr)
            failed = True
    return int(failed)


def main(argv=None):
    args = parse_args(argv, os.environ, provider="dynu", description=__doc__)
    try:
        return publish(args)
    except PublishError as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
