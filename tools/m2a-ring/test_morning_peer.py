import json
import unittest

from morning_peer import parse_probe, probe_reply, publication, remote_message, timestamped_rows


class PeerTests(unittest.TestCase):
    def test_only_nonself_messages_in_the_verified_pair_are_queued(self):
        own, peer, entry = "11" * 32, "22" * 32, "33" * 32
        row = dict(conv_id="aa" * 32, author_cert=peer, entry_id=entry, text="@mac is plain text")
        self.assertEqual(remote_message(row, "aa" * 32, own), (entry, row["text"]))
        self.assertIsNone(remote_message(row, "bb" * 32, own))
        self.assertIsNone(remote_message(dict(row, author_cert=own), "aa" * 32, own))

    def test_reply_is_one_scoped_command(self):
        text = 'A quote: "test"\nquit'
        result = publication("12" * 32, 3, text)
        command, conv, key, payload = result.split(" ", 3)
        self.assertEqual((command, conv, key), ("publish-once", "12" * 32, "3"))
        self.assertEqual(json.loads(payload), text)
        self.assertNotIn("\n", result)

    def test_probe_format_and_validation(self):
        self.assertEqual(probe_reply(parse_probe("probe 8 1796760000000"), 40, 50),
                         "probe-reply 8 1796760000000 40 50")
        for value in ("probe 0 1", "probe -1 2", "probe 1 2 3", "probe 1 2\n",
                      "probe 4294967296 1", "probe 1 18446744073709551616"):
            self.assertIsNone(parse_probe(value), value)

    def test_timestamp_does_not_replace_trace_sequence(self):
        lines = list(timestamped_rows(['{"event":"data_verified","seq":4}\n', 'error\n']))
        trace = json.loads(lines[0])
        self.assertEqual((trace["event"], trace["seq"]), ("data_verified", 4))
        self.assertIs(type(trace["observed_ms"]), int)
        self.assertEqual(lines[1], 'error\n')


if __name__ == "__main__":
    unittest.main()
