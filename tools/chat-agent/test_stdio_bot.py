from http.client import BadStatusLine
import io
import json
import unittest
from unittest.mock import call, patch
from urllib.error import HTTPError, URLError

from stdio_bot import completion, format_target_token, parse_args, parse_incoming, pump


def turn(role, content):
    return {"role": role, "content": content}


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

        def respond(messages):
            arguments.extend(messages)
            return "reply\n/quit"

        pump(incoming, sink, respond)
        self.assertEqual(arguments, [turn("user", "hello")])
        self.assertEqual(sink.getvalue(), '/send "Friend: A" reply /quit\n')
        self.assertEqual(sink.flushes, 1)

    def test_sessions_keep_the_system_prompt_and_only_their_own_turns(self):
        incoming = io.StringIO(
            "ready\n[12:00] alice: hi\n[12:00] bob: hola\n[12:01] alice: again\n"
        )
        calls = []

        def respond(messages):
            calls.append(list(messages))
            return f"reply {len(calls)}"

        pump(incoming, io.StringIO(), respond, system="Keep it short.")
        system = turn("system", "Keep it short.")
        self.assertEqual(calls, [
            [system, turn("user", "hi")],
            [system, turn("user", "hola")],
            [system, turn("user", "hi"), turn("assistant", "reply 1"), turn("user", "again")],
        ])

    def test_seed_messages_wait_for_ready_once_and_become_assistant_turns(self):
        sink = io.StringIO()

        def incoming():
            yield "starting\n"
            self.assertEqual(sink.getvalue(), "")
            yield "ready\r\n"
            self.assertEqual(sink.getvalue(), '/send "Friend A" opening line\n/send bob hi\n')
            yield "ready\n"
            yield '[12:00] "Friend A": hello\n'

        def respond(messages):
            self.assertEqual(messages, [
                turn("system", "Speak plainly."),
                turn("assistant", "opening line"),
                turn("user", "hello"),
            ])
            return "good to see you"

        with patch("stdio_bot.time.sleep") as sleep:
            pump(incoming(), sink, respond, system="Speak plainly.",
                 seeds=[("Friend A", "opening\nline"), ("bob", "hi")], seed_delay=6)
        sleep.assert_called_once_with(6)
        self.assertEqual(sink.getvalue().splitlines(), [
            '/send "Friend A" opening line', "/send bob hi", '/send "Friend A" good to see you',
        ])


class Completion(unittest.TestCase):
    def test_http_request_includes_the_full_session_and_completion_options(self):
        response = io.BytesIO(json.dumps({
            "choices": [{"message": {"content": "hello back"}}],
        }).encode())
        endpoint = "http://127.0.0.1:8000/v1/chat/completions"
        messages = [turn("system", "Respond briefly."), turn("assistant", "hi"), turn("user", "hello")]
        with patch("stdio_bot.urlopen", return_value=response) as open_url:
            self.assertEqual(completion(endpoint, "fixture-model", messages, 42), "hello back")
        request = open_url.call_args.args[0]
        self.assertEqual(request.full_url, endpoint)
        self.assertEqual(json.loads(request.data), {
            "model": "fixture-model",
            "messages": messages,
            "max_tokens": 42,
            "chat_template_kwargs": {"enable_thinking": False},
        })

    def test_echo_without_an_endpoint_or_after_http_error(self):
        messages = [turn("user", "hello")]
        self.assertEqual(completion(None, None, messages), "echo: hello")
        with patch("stdio_bot.urlopen", side_effect=URLError("offline")), \
                patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(completion("http://127.0.0.1:8000", "model", messages), "echo: hello")

    def test_echo_after_a_malformed_http_response(self):
        with patch("stdio_bot.urlopen", side_effect=BadStatusLine("broken response")), \
                patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(completion("http://127.0.0.1:8000", "model", [turn("user", "hello")]),
                             "echo: hello")

    def test_context_error_is_reported_without_losing_turns(self):
        endpoint = "http://127.0.0.1:8000"
        error = HTTPError(endpoint, 400, "Bad Request", {}, io.BytesIO(b"context length exceeded"))
        messages = [turn("assistant", "Opening"), turn("user", "hello")]
        with patch("stdio_bot.urlopen", side_effect=error), \
                patch("sys.stderr", new_callable=io.StringIO) as stderr:
            self.assertEqual(completion(endpoint, "model", messages), "echo: hello")
        self.assertIn("HTTP 400", stderr.getvalue())
        self.assertIn("context length exceeded", stderr.getvalue())
        self.assertEqual(messages, [turn("assistant", "Opening"), turn("user", "hello")])

    def test_thinking_blocks_are_removed(self):
        response = io.BytesIO(json.dumps({
            "choices": [{"message": {"content": "<think>private\nreasoning</think>\nhello"}}],
        }).encode())
        with patch("stdio_bot.urlopen", return_value=response):
            self.assertEqual(completion("http://127.0.0.1:8000", "model", [turn("user", "hi")]),
                             "hello")

    def test_random_replies_parse_repeated_and_pipe_separated_choices_and_never_call_http(self):
        with patch("sys.argv", [
            "stdio_bot.py", "--data", "fixture", "--endpoint", "http://127.0.0.1:8000",
            "--random-replies", "Yes.|No.", "--random-replies", "I'm not sure.",
        ]):
            args = parse_args()
        choices = ["Yes.", "No.", "I'm not sure."]
        self.assertEqual(args.random_replies, choices)
        self.assertEqual(args.max_tokens, 128)
        with patch("stdio_bot.random.choice", side_effect=choices) as choose, \
                patch("stdio_bot.urlopen") as open_url:
            replies = [completion(args.endpoint, None, [turn("user", "hi")],
                                  choices=args.random_replies) for _ in choices]
        self.assertEqual(replies, choices)
        self.assertEqual(choose.call_args_list, [call(choices)] * len(choices))
        open_url.assert_not_called()


if __name__ == "__main__":
    unittest.main()
