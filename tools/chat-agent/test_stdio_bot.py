from http.client import BadStatusLine
import io
import json
import unittest
from unittest.mock import patch
from urllib.error import URLError

from stdio_bot import completion, format_target_token, parse_incoming, pump


class ChatLines(unittest.TestCase):
    def test_plain_single_word_and_id(self):
        self.assertEqual(parse_incoming("[12:00] ark: hello\n"), ("ark", "hello"))
        self.assertEqual(parse_incoming("[06:30] 1234abcd: hello\n"), ("1234abcd", "hello"))
        self.assertEqual(format_target_token("ark"), "ark")

    def test_delimiter_and_quoted_target_are_distinct(self):
        self.assertEqual(parse_incoming('[12:00] "Friend: A": hello'), ("Friend: A", "hello"))
        self.assertEqual(parse_incoming("[12:00] Friend: A: hello"), ("Friend", "A: hello"))
        self.assertEqual(parse_incoming('[12:00] "Friend A": hello'), ("Friend A", "hello"))

    def test_quotes_and_backslashes_round_trip(self):
        name = 'Friend "A" \\'
        token = r'"Friend \"A\" \\"'
        self.assertEqual(format_target_token(name), token)
        self.assertEqual(parse_incoming(f"[12:00] {token}: hello\r\n"), (name, "hello"))
        self.assertEqual(parse_incoming(r"[12:00] Friend: hello\r\nthere"), ("Friend", r"hello\r\nthere"))

    def test_status_errors_and_malformed_targets_are_ignored(self):
        for line in (
            "ready",
            "error: no conversation",
            "[warning] something",
            "history [12:00] in: old",
            "[12:00] Friend A: hello",
            '[12:00] "Friend A":hello',
            r'[12:00] "Friend \q": hello',
            '[12:00] "Friend A: hello',
        ):
            with self.subTest(line=line):
                self.assertIsNone(parse_incoming(line))

    def test_pump_only_replies_to_incoming_and_flushes_one_line(self):
        class Sink(io.StringIO):
            flushes = 0

            def flush(self):
                self.flushes += 1

        sink = Sink()
        incoming = io.StringIO('ready\n[12:00] "Friend: A": hello\n')
        arguments = []

        def respond(text):
            arguments.append(text)
            return "reply\n/quit"

        pump(incoming, sink, respond)
        self.assertEqual(arguments, ["hello"])
        self.assertEqual(sink.getvalue(), '/send "Friend: A" reply /quit\n')
        self.assertEqual(sink.flushes, 1)


class Completion(unittest.TestCase):
    def test_http_request_uses_only_the_message_and_configured_model(self):
        response = io.BytesIO(json.dumps({
            "choices": [{"message": {"content": "hello back"}}],
        }).encode())
        endpoint = "http://127.0.0.1:8000/v1/chat/completions"
        with patch("stdio_bot.urlopen", return_value=response) as open_url:
            self.assertEqual(completion(endpoint, "fixture-model", "hello"), "hello back")
        request = open_url.call_args.args[0]
        self.assertEqual(request.full_url, endpoint)
        self.assertEqual(json.loads(request.data), {
            "model": "fixture-model",
            "messages": [{"role": "user", "content": "hello"}],
        })

    def test_echo_without_an_endpoint_or_after_http_error(self):
        self.assertEqual(completion(None, None, "hello"), "echo: hello")
        with patch("stdio_bot.urlopen", side_effect=URLError("offline")):
            self.assertEqual(completion("http://127.0.0.1:8000", "model", "hello"), "echo: hello")

    def test_echo_after_a_malformed_http_response(self):
        with patch("stdio_bot.urlopen", side_effect=BadStatusLine("broken response")):
            self.assertEqual(completion("http://127.0.0.1:8000", "model", "hello"), "echo: hello")


if __name__ == "__main__":
    unittest.main()
