import contextlib
import io
import json
import os
import unittest
from unittest.mock import Mock, call, patch

import dynu_publish as publish
import dynv6_publish


ZONE = "seed.example"
IP = "192.0.2.10"
PORT = 1700
VALUE = f"airgraph1 {IP}:{PORT}"
TOKEN = "placeholder-key"
LISTENING = f"UNCONN 0 0 0.0.0.0:{PORT} 0.0.0.0:*\n"


def record(record_id, data, name="", record_type="TXT", **fields):
    return {"id": record_id, "nodeName": name, "recordType": record_type, "textData": data, **fields}


def payload(ttl=300):
    return {"nodeName": "", "recordType": "TXT", "textData": VALUE, "state": True, "ttl": ttl}


class RecordPlanTests(unittest.TestCase):
    def setUp(self):
        self.other_records = [
            record(1, "airgraph1 192.0.2.100:1700"),
            record(2, f"{VALUE} 192.0.2.11:1700"),
            record(3, VALUE, name="child"),
            record(4, VALUE, record_type="SPF"),
            record(5, "some other TXT text"),
            record(6, VALUE, wildcard=True),
        ]

    def test_create_at_apex_without_touching_other_records(self):
        self.assertEqual(
            publish.plan_record_actions(self.other_records, IP, PORT),
            [("POST", None, payload())],
        )

    def test_update_before_deleting_duplicate_for_this_ip(self):
        records = self.other_records + [
            record(21, f"airgraph1 {IP}:1702"),
            record(20, f"airgraph1 {IP}:1701", ttl=600),
        ]
        self.assertEqual(
            publish.plan_record_actions(records, IP, PORT),
            [("POST", 20, payload(ttl=600)), ("DELETE", 21, None)],
        )

    def test_prefer_current_enabled_record_and_delete_only_this_ips_duplicates(self):
        records = self.other_records + [
            record(20, f"airgraph1 {IP}:1701"), record(21, VALUE, state=False),
            record(22, VALUE, state=True), record(23, VALUE, state=True),
        ]
        self.assertEqual(
            publish.plan_record_actions(records, IP, PORT),
            [("DELETE", 20, None), ("DELETE", 21, None), ("DELETE", 23, None)],
        )
        self.assertEqual(publish.plan_record_actions([record(22, VALUE)], IP, PORT), [])

    def test_disabled_matching_record_is_enabled(self):
        self.assertEqual(
            publish.plan_record_actions([record(20, VALUE, state=False)], IP, PORT),
            [("POST", 20, payload())],
        )

    def test_invalid_owned_record_ids_are_rejected(self):
        for record_id in ("20", True, 0):
            with self.subTest(record_id=record_id):
                with self.assertRaisesRegex(publish.PublishError, "invalid record ID"):
                    publish.plan_record_actions([record(record_id, VALUE)], IP, PORT)

    @patch.object(publish, "dynu_request")
    def test_failed_update_stops_before_duplicate_removal(self, api):
        api.side_effect = [
            {"dnsRecords": [record(20, f"airgraph1 {IP}:1701"), record(21, f"airgraph1 {IP}:1702")]},
            publish.PublishError("request failed"),
        ]
        with self.assertRaisesRegex(publish.PublishError, "request failed"):
            publish.reconcile_zone(TOKEN, 10, IP, PORT)
        self.assertEqual(api.call_args_list, [
            call(TOKEN, "GET", "/dns/10/record"),
            call(TOKEN, "POST", "/dns/10/record/20", payload()),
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
        self.dns = stack.enter_context(patch.object(dynv6_publish, "query_txt"))
        self.token = stack.enter_context(patch.object(publish, "read_token", return_value=TOKEN))
        self.api = stack.enter_context(patch.object(publish, "dynu_request"))
        self.args = ["--zone", ZONE, "--ip", IP]

    def test_missing_port_aborts_before_ip_detection_or_network(self):
        self.local.return_value = ""
        self.assertEqual(publish.main(["--zone", ZONE]), 1)
        self.assertIn(f"UDP port {PORT} is not listening", self.errors.getvalue())
        self.local.assert_called_once_with("ss", "-H", "-lun")
        self.dns.assert_not_called()
        self.token.assert_not_called()
        self.api.assert_not_called()

    def test_exact_record_on_either_resolver_skips_token_and_api(self):
        self.dns.side_effect = [[b"airgraph1 192.0.2.100:1700"], [VALUE.encode()]]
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
            {"domains": [{"name": ZONE, "id": 10}, {"name": "STALE.Example.", "id": 12}]},
            {"dnsRecords": [
                record(1, "airgraph1 192.0.2.100:1700"),
                record(20, f"airgraph1 {IP}:1701"),
                record(21, f"airgraph1 {IP}:1702"),
            ]},
            None, None,
        ]
        self.assertEqual(publish.main(self.args + ["--zone", "stale.example"]), 0)
        first, second = dynv6_publish.DEFAULT_DNS.split(",")
        self.assertEqual(calls.mock_calls, [
            call.dns(ZONE, first),
            call.dns("stale.example", first),
            call.dns("stale.example", second),
            call.api(TOKEN, "GET", "/dns"),
            call.api(TOKEN, "GET", "/dns/12/record"),
            call.api(TOKEN, "POST", "/dns/12/record/20", payload()),
            call.api(TOKEN, "DELETE", "/dns/12/record/21", None),
        ])
        self.token.assert_called_once_with("/etc/airgraph-dial/dynu.token")
        self.assertNotIn(TOKEN, self.output.getvalue() + self.errors.getvalue())

    def test_environment_and_resolver_override_on_create(self):
        self.dns.return_value = []
        self.api.side_effect = [
            {"domains": [{"name": ZONE, "id": 10}]},
            {"dnsRecords": [record(1, "airgraph1 192.0.2.100:1700")]},
            None,
        ]
        with patch.dict(os.environ, {
            "AIRGRAPH_DIAL_ZONES": "SEED.Example.",
            "AIRGRAPH_DIAL_PORT": str(PORT),
            "AIRGRAPH_DIAL_IP": IP,
            "AIRGRAPH_DIAL_TOKEN_FILE": "local.token",
        }):
            self.assertEqual(publish.main(["--dns", "192.0.2.53"]), 0)
        self.dns.assert_called_once_with(ZONE, "192.0.2.53")
        self.token.assert_called_once_with("local.token")
        self.assertEqual(self.api.call_args_list, [
            call(TOKEN, "GET", "/dns"),
            call(TOKEN, "GET", "/dns/10/record"),
            call(TOKEN, "POST", "/dns/10/record", payload()),
        ])

    def test_invalid_record_list_does_not_trigger_writes(self):
        self.dns.return_value = []
        self.api.side_effect = [{"domains": [{"name": ZONE, "id": 10}]}, {"dnsRecords": None}]
        self.assertEqual(publish.main(self.args), 1)
        self.assertIn("Dynu returned an unexpected dnsRecords list", self.errors.getvalue())
        self.assertEqual(self.api.call_args_list, [
            call(TOKEN, "GET", "/dns"),
            call(TOKEN, "GET", "/dns/10/record"),
        ])


class ApiTests(unittest.TestCase):
    @patch.object(publish.Path, "read_text", return_value=f"{TOKEN}\n")
    def test_token_file_whitespace_and_validation(self, read):
        self.assertEqual(publish.read_token("local.token"), TOKEN)
        read.assert_called_once_with(encoding="ascii")
        read.return_value = f"{TOKEN}\nbad-header"
        with self.assertRaisesRegex(publish.PublishError, "^the Dynu API key file"):
            publish.read_token("local.token")

    @patch.object(publish.http.client, "HTTPSConnection")
    def test_v2_uses_https_api_key_header_and_json(self, connection_factory):
        connection = connection_factory.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 200
        domains = {"statusCode": 200, "domains": [{"id": 1, "name": ZONE}]}
        response.read.return_value = json.dumps(domains).encode()
        self.assertEqual(publish.dynu_request(TOKEN, "GET", "/dns"), domains)
        connection_factory.assert_called_once_with("api.dynu.com", timeout=publish.TIMEOUT)
        connection.request.assert_called_once_with(
            "GET", "/v2/dns", body=None,
            headers={"API-Key": TOKEN, "Accept": "application/json"},
        )

        response.read.return_value = b'{"statusCode": 200}'
        publish.dynu_request(TOKEN, "POST", "/dns/1/record", payload())
        self.assertEqual(connection.request.call_args.args, ("POST", "/v2/dns/1/record"))
        self.assertEqual(json.loads(connection.request.call_args.kwargs["body"]), payload())
        self.assertEqual(connection.request.call_args.kwargs["headers"]["Content-Type"], "application/json")

    @patch.object(publish.http.client, "HTTPSConnection")
    def test_http_error_bodies_are_never_logged_or_used(self, connection_factory):
        connection = connection_factory.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 403
        response.read.return_value = TOKEN.encode()
        with self.assertRaisesRegex(publish.PublishError, r"^Dynu GET failed \(HTTP 403\)$"):
            publish.dynu_request(TOKEN, "GET", "/dns")
        response.read.assert_not_called()
        connection.close.assert_called_once()

    @patch.object(publish.http.client, "HTTPSConnection")
    def test_http_success_with_an_api_failure_is_rejected(self, connection_factory):
        response = connection_factory.return_value.getresponse.return_value.__enter__.return_value
        response.status = 200
        for body in ({"statusCode": 501}, {"exception": {"statusCode": 501, "message": TOKEN}}):
            with self.subTest(body=body):
                response.read.return_value = json.dumps(body).encode()
                with self.assertRaisesRegex(publish.PublishError, "^Dynu POST returned an API error$"):
                    publish.dynu_request(TOKEN, "POST", "/dns/1/record/20", payload())

    @patch.object(publish.http.client, "HTTPSConnection")
    def test_delete_accepts_no_content(self, connection_factory):
        connection = connection_factory.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 204
        self.assertIsNone(publish.dynu_request(TOKEN, "DELETE", "/dns/1/record/20"))
        connection.request.assert_called_once_with(
            "DELETE", "/v2/dns/1/record/20", body=None,
            headers={"API-Key": TOKEN, "Accept": "application/json"},
        )
        response.read.assert_not_called()
