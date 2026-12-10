import json
import sqlite3
import unittest

from morning_peer import (bot_routes, casual_prompt, model_route, opening_message, parse_probe,
                          prepare_jobs, probe_reply, publication, remote_message, save_openings,
                          timestamped_rows)
from soak_resources import cpu_seconds, sample_row, windows_metrics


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

    def test_routes_preserve_you_and_keep_probe_out_of_chatter(self):
        rows = [{'conv_id': name, 'local_author': 'same'} for name in ('you','probe-only','mac','windows')]
        contacts = {r['conv_id']: r['conv_id'] for r in rows}
        routes = bot_routes(rows, contacts, 'ark')
        self.assertEqual(model_route(routes['you'][0], 'Hello'), 'interactive')
        self.assertEqual(model_route(routes['probe-only'][0], 'Hello'), 'ignore')
        self.assertEqual(model_route(routes['probe-only'][0], 'probe 1 123'), 'probe')
        self.assertEqual(model_route(routes['mac'][0], 'Hello'), 'soak')
        self.assertIn('mac: Hello', casual_prompt('ark', 'mac', 'Hello'))
        with self.assertRaises(ValueError):
            bot_routes(rows[:-1], contacts, 'ark')

    def test_exactly_one_durable_opening_and_existing_job_kept(self):
        with sqlite3.connect(':memory:') as db:
            prepare_jobs(db)
            db.execute("INSERT INTO jobs(entry,text,sent) VALUES ('previous','hello',1)")
            routes = {'a': ('ark','x'), 'b': ('windows','x'), 'c': ('you','x'), 'd': ('probe-only','x')}
            self.assertIsNone(opening_message('mac','ark'))
            save_openings(db, 'mac', routes)
            save_openings(db, 'mac', routes)
            self.assertEqual(db.execute('SELECT entry,conversation,sent FROM jobs ORDER BY id').fetchall(),
                             [('previous',None,1), ('opening:b','b',0)])

    def test_resource_row_combines_process_and_live_status(self):
        self.assertEqual(cpu_seconds('1-01:02:03.5'), 90123.5)
        self.assertEqual(windows_metrics('1024,6,3,687.5'), (1024, '', 6, 3, 0.6875))
        row = sample_row(11, (100, 4, '', 3, 1.25),
                         {'session_slots':[{'occupied': 4}, {'occupied': 3}],
                          'outbound_transfers': 8, 'foreground': 2,
                          'store': dict(store_bytes=1000, image_bytes=80, body_bytes=760,
                                        reference_bytes=150, journal_bytes=10, body_files=4,
                                        reference_files=5, held_for_others=3)}, 4, 567, 2, 1)
        self.assertEqual(row, (567, 11, 100, 4, '', 3, 1.25, 7, 8, 2, 4,
                               1000, 80, 760, 150, 10, 4, 5, 3, 2, 1))


if __name__ == "__main__":
    unittest.main()
