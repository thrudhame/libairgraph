import argparse
import contextlib
import io
import json
import os
import struct
import subprocess
import unittest
from unittest.mock import Mock, call, patch

import dynv6_publish as publish


ZONE = "seed.example"
IP = "192.0.2.10"
PORT = 1700
VALUE = f"airgraph1 {IP}:{PORT}"
LISTENING = f"UNCONN 0 0 0.0.0.0:{PORT} 0.0.0.0:*\n"
QUERY_ID = 0xBEEF
QUESTION = b"\x04seed\x07example\0\x00\x10\x00\x01"
ANSWER_NAME = b"\xc0\x0c"


def txt_answer(*chunks, owner=ANSWER_NAME):
    data = b"".join(bytes([len(chunk)]) + chunk for chunk in chunks)
    return owner + struct.pack("!HHIH", 16, 1, 60, len(data)) + data


def dns_response(*answers, flags=0x8180, question=QUESTION):
    return struct.pack("!6H", QUERY_ID, flags, 1, len(answers), 0, 0) + question + b"".join(answers)


def record(record_id, data, name="", record_type="TXT"):
    return {"id": record_id, "name": name, "type": record_type, "data": data}


class DnsTests(unittest.TestCase):
    def test_query_encodes_apex_txt_question(self):
        self.assertEqual(
            publish.encode_txt_query("SEED.Example.", QUERY_ID),
            b"\xbe\xef\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + QUESTION,
        )

    def test_txt_chunks_join_only_within_each_apex_record(self):
        child = txt_answer(VALUE.encode(), owner=b"\x05child" + ANSWER_NAME)
        packet = dns_response(child, txt_answer(b"airgraph1 ", f"{IP}:{PORT}".encode()), txt_answer(b"other"))
        self.assertEqual(
            publish.parse_txt_response(packet, ZONE, QUERY_ID),
            [VALUE.encode(), b"other"],
        )

    def test_rejects_mismatched_malformed_and_truncated_responses(self):
        for packet, query_id in (
            (dns_response(), QUERY_ID + 1),
            (dns_response(question=QUESTION.replace(b"seed", b"else")), QUERY_ID),
            (dns_response(flags=0x8380), QUERY_ID),
            (dns_response(txt_answer(b"a", owner=b"\xc0\x1e")), QUERY_ID),
            (dns_response(txt_answer(b"a"))[:-1], QUERY_ID),
            (dns_response(txt_answer(b"a")[:-2] + b"\x02a"), QUERY_ID),
        ):
            with self.subTest(packet=packet, query_id=query_id):
                with self.assertRaises(ValueError):
                    publish.parse_txt_response(packet, ZONE, query_id)

    def test_nxdomain_is_a_miss_but_servfail_is_not(self):
        self.assertEqual(publish.parse_txt_response(dns_response(flags=0x8183), ZONE, QUERY_ID), [])
        with self.assertRaises(ValueError):
            publish.parse_txt_response(dns_response(flags=0x8182), ZONE, QUERY_ID)

    @patch.object(publish.secrets, "randbits", return_value=QUERY_ID)
    @patch.object(publish.socket, "create_connection")
    @patch.object(publish.socket, "socket")
    def test_truncated_udp_reply_retries_over_tcp(self, udp_factory, tcp_factory, _random):
        udp = udp_factory.return_value.__enter__.return_value
        udp.recv.return_value = dns_response(flags=0x8380)
        packet = dns_response(txt_answer(VALUE.encode()))
        tcp = tcp_factory.return_value.__enter__.return_value
        tcp.makefile.return_value.__enter__.return_value = io.BytesIO(struct.pack("!H", len(packet)) + packet)

        self.assertEqual(publish.query_txt(ZONE, IP), [VALUE.encode()])
        query = publish.encode_txt_query(ZONE, QUERY_ID)
        udp.connect.assert_called_once_with((IP, 53))
        udp.sendall.assert_called_once_with(query)
        tcp_factory.assert_called_once_with((IP, 53), timeout=publish.TIMEOUT)
        tcp.sendall.assert_called_once_with(struct.pack("!H", len(query)) + query)

    @patch.object(publish, "query_txt", side_effect=[OSError(), []])
    def test_resolver_failure_and_valid_negative_still_indicate_a_miss(self, query):
        self.assertFalse(publish.dns_has_record(ZONE, ("first", "second"), VALUE.encode()))
        self.assertEqual(query.call_args_list, [call(ZONE, "first"), call(ZONE, "second")])


class LocalConfigurationTests(unittest.TestCase):
    def test_only_the_local_socket_address_counts(self):
        self.assertTrue(publish.udp_port_listening(LISTENING, PORT))
        self.assertTrue(publish.udp_port_listening(f"UNCONN 0 0 [::]:{PORT} [::]:*\n", PORT))
        self.assertFalse(publish.udp_port_listening(f"UNCONN 0 0 *:11700 *:{PORT}\n", PORT))

    def test_public_ipv4_detection_skips_nonpublic_addresses(self):
        address = publish.DEFAULT_DNS.split(",")[0]
        rows = (
            "1: dev0 inet 10.0.0.1/24 scope global dev0\n"
            f"2: dev1 inet {address}/24 scope global dev1\n"
        )
        self.assertEqual(publish.public_ipv4(rows), address)
        with self.assertRaisesRegex(publish.PublishError, "no public local IPv4"):
            publish.public_ipv4(rows.splitlines()[0])

    def test_environment_and_cli_configuration(self):
        environ = {
            "AIRGRAPH_DIAL_ZONES": "SEED.Example.,other.example seed.example",
            "AIRGRAPH_DIAL_PORT": "1701",
            "AIRGRAPH_DIAL_IP": IP,
            "AIRGRAPH_DIAL_TOKEN_FILE": "local.token",
        }
        args = publish.parse_args([], environ)
        self.assertEqual(
            args, argparse.Namespace(zone=[ZONE, "other.example"], port=1701, ip=IP,
                                     token_file="local.token", dns=publish.DEFAULT_DNS.split(",")),
        )
        args = publish.parse_args(
            ["--zone", "override.example", "--zone", ZONE, "--port", str(PORT),
             "--ip", "192.0.2.11", "--token-file", "override.token", "--dns", "192.0.2.53,2001:db8::53"],
            environ,
        )
        self.assertEqual(
            args, argparse.Namespace(zone=["override.example", ZONE], port=PORT, ip="192.0.2.11",
                                     token_file="override.token", dns=["192.0.2.53", "2001:db8::53"]),
        )

    @patch.object(publish.subprocess, "check_output", side_effect=FileNotFoundError)
    def test_missing_iproute2_command_has_a_clean_error(self, run):
        with self.assertRaisesRegex(publish.PublishError, "could not run ss -H -lun"):
            publish.command_output("ss", "-H", "-lun")
        run.assert_called_once_with(("ss", "-H", "-lun"), text=True, stderr=subprocess.DEVNULL)

    @patch.object(publish.Path, "read_text", return_value="placeholder-token\n")
    def test_token_file_whitespace_and_validation(self, read):
        self.assertEqual(publish.read_token("local.token"), "placeholder-token")
        read.assert_called_once_with(encoding="ascii")
        read.return_value = "placeholder-token\nbad-header"
        with self.assertRaisesRegex(publish.PublishError, "^the dynv6 token file"):
            publish.read_token("local.token")


class RecordPlanTests(unittest.TestCase):
    def setUp(self):
        self.other_records = [
            record(1, "airgraph1 192.0.2.100:1700"),
            record(2, f"{VALUE} 192.0.2.11:1700"),
            record(3, VALUE, name="child"),
            record(4, VALUE, record_type="SPF"),
            record(5, "some other TXT text"),
            record(6, VALUE, name=ZONE),  # Relative name, so belongs to a subdomain.
        ]

    def test_create_at_apex_without_touching_other_records(self):
        self.assertEqual(
            publish.plan_record_actions(self.other_records, ZONE, IP, PORT),
            [("POST", None, {"name": "", "type": "TXT", "data": VALUE})],
        )

    def test_update_before_deleting_duplicate_for_this_ip(self):
        records = self.other_records + [
            record(21, f"airgraph1 {IP}:1702"),
            record(20, f"airgraph1 {IP}:1701", name="@"),
        ]
        self.assertEqual(
            publish.plan_record_actions(records, ZONE, IP, PORT),
            [("PATCH", 20, {"data": VALUE}), ("DELETE", 21, None)],
        )

    def test_prefer_current_record_and_delete_only_this_ips_duplicates(self):
        records = self.other_records + [
            record(20, f"airgraph1 {IP}:1701"), record(21, VALUE), record(22, VALUE),
        ]
        self.assertEqual(
            publish.plan_record_actions(records, ZONE, IP, PORT),
            [("DELETE", 20, None), ("DELETE", 22, None)],
        )
        self.assertEqual(publish.plan_record_actions([record(21, VALUE)], ZONE, IP, PORT), [])

    @patch.object(publish, "dynv6_request")
    def test_failed_update_stops_before_duplicate_removal(self, api):
        api.side_effect = [
            [record(20, f"airgraph1 {IP}:1701"), record(21, f"airgraph1 {IP}:1702")],
            publish.PublishError("request failed"),
        ]
        with self.assertRaisesRegex(publish.PublishError, "request failed"):
            publish.reconcile_zone("placeholder-token", ZONE, 10, IP, PORT)
        self.assertEqual(api.call_args_list, [
            call("placeholder-token", "GET", "/zones/10/records"),
            call("placeholder-token", "PATCH", "/zones/10/records/20", {"data": VALUE}),
        ])


class PublisherTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.errors = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        stack.enter_context(patch.dict(os.environ, {}, clear=True))
        self.local = stack.enter_context(
            patch.object(publish, "command_output", return_value=LISTENING)
        )
        self.dns = stack.enter_context(patch.object(publish, "query_txt"))
        self.token = stack.enter_context(
            patch.object(publish, "read_token", return_value="placeholder-token")
        )
        self.api = stack.enter_context(patch.object(publish, "dynv6_request"))
        self.args = ["--zone", ZONE, "--ip", IP]

    def test_missing_zones_reports_usage_without_io(self):
        with self.assertRaises(SystemExit) as error:
            publish.main([])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("usage:", self.errors.getvalue())
        self.assertIn("set --zone or AIRGRAPH_DIAL_ZONES", self.errors.getvalue())
        self.local.assert_not_called()
        self.dns.assert_not_called()
        self.token.assert_not_called()
        self.api.assert_not_called()

    def test_missing_port_aborts_before_ip_detection_or_network(self):
        self.local.return_value = ""
        self.assertEqual(publish.main(["--zone", ZONE]), 1)
        self.assertIn(f"UDP port {PORT} is not listening", self.errors.getvalue())
        self.local.assert_called_once_with("ss", "-H", "-lun")
        self.dns.assert_not_called()
        self.token.assert_not_called()
        self.api.assert_not_called()

    def test_an_exact_match_on_either_resolver_skips_token_and_api(self):
        self.dns.side_effect = [[], [VALUE.encode()]]
        self.assertEqual(publish.main(self.args), 0)
        self.assertIn(f"{ZONE}: already live in DNS", self.output.getvalue())
        self.token.assert_not_called()
        self.api.assert_not_called()

    def test_dns_outage_does_not_trigger_api_calls(self):
        self.dns.side_effect = OSError
        self.assertEqual(publish.main(self.args), 1)
        self.assertIn(f"{ZONE}: no usable DNS answer", self.errors.getvalue())
        self.token.assert_not_called()
        self.api.assert_not_called()

    def test_different_zones_update_only_after_all_dns_checks(self):
        calls = Mock()
        calls.attach_mock(self.dns, "dns")
        calls.attach_mock(self.api, "api")
        self.dns.side_effect = [[VALUE.encode()], [], []]
        self.api.side_effect = [
            [{"name": ZONE, "id": 10}, {"name": "stale.example", "id": 12}],
            [record(20, f"airgraph1 {IP}:1701"), record(21, f"airgraph1 {IP}:1702")],
            None, None,
        ]
        self.assertEqual(publish.main(self.args + ["--zone", "stale.example"]), 0)
        first, second = publish.DEFAULT_DNS.split(",")
        self.assertEqual(calls.mock_calls, [
            call.dns(ZONE, first),
            call.dns("stale.example", first),
            call.dns("stale.example", second),
            call.api("placeholder-token", "GET", "/zones"),
            call.api("placeholder-token", "GET", "/zones/12/records"),
            call.api("placeholder-token", "PATCH", "/zones/12/records/20", {"data": VALUE}),
            call.api("placeholder-token", "DELETE", "/zones/12/records/21", None),
        ])
        self.assertNotIn("placeholder-token", self.output.getvalue() + self.errors.getvalue())


class ApiTests(unittest.TestCase):
    @patch.object(publish.http.client, "HTTPSConnection")
    def test_v2_uses_https_bearer_header_and_json(self, connection_factory):
        connection = connection_factory.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b'[{"id": 1, "name": "seed.example"}]'
        token = "placeholder-token"
        self.assertEqual(publish.dynv6_request(token, "GET", "/zones"), [{"id": 1, "name": ZONE}])
        connection_factory.assert_called_once_with("dynv6.com", timeout=publish.TIMEOUT)
        connection.request.assert_called_once_with(
            "GET", "/api/v2/zones", body=None,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        connection.request.reset_mock()
        data = {"name": "", "type": "TXT", "data": VALUE}
        publish.dynv6_request(token, "POST", "/zones/1/records", data)
        self.assertEqual(connection.request.call_args.args, ("POST", "/api/v2/zones/1/records"))
        self.assertEqual(json.loads(connection.request.call_args.kwargs["body"]), data)
        self.assertEqual(connection.request.call_args.kwargs["headers"]["Content-Type"], "application/json")

    @patch.object(publish.http.client, "HTTPSConnection")
    def test_api_error_bodies_are_never_logged_or_used(self, connection_factory):
        connection = connection_factory.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 403
        response.read.return_value = b"placeholder-token"
        with self.assertRaisesRegex(publish.PublishError, r"^dynv6 GET failed \(HTTP 403\)$"):
            publish.dynv6_request("placeholder-token", "GET", "/zones")
        response.read.assert_not_called()
        connection.close.assert_called_once()
