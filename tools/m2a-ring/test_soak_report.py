from pathlib import Path
import tempfile
import unittest

from soak_report import (crossed_measuring_line, delivery_stats, events, fill_crossings, fill_growth, group_deliveries,
                         quantiles, slope_per_hour, store_samples)


class ReporterTests(unittest.TestCase):
    def test_match_is_by_identity_and_direction_with_skew_and_duplicates(self):
        def row(event, node, peer, stamp, conversation='pair'):
            return dict(event=event,node=node,peer=peer,time_ms=stamp,conversation=conversation,entry_id='one')
        rows = [row('sent','ark','mac',102), row('received','mac','ark',201),
                row('received','mac','ark',202), row('received','mac','ark',222,'wrong'),
                row('sent','ark','probe-only',200)]
        pairs = group_deliveries(rows, {'ark': 2, 'mac': 1, 'windows': 0}, 100, 300)
        self.assertEqual(delivery_stats(pairs['ark','mac']), ({'ark': 1}, [0.1], 1))
        self.assertFalse(pairs['ark','windows'])
        self.assertEqual(quantiles([0.1, 0.2]), '0.100 / 0.150 / 0.200 / 0.200')

    def test_resource_slope_and_partial_live_log(self):
        self.assertEqual(slope_per_hour([(0, 10),(3_600_000, 16)]), 6)
        self.assertIsNone(slope_per_hour([(0,2)]))
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory) / 'events'
            data.write_text('{"ok":true}\n{"partial":')
            self.assertEqual(list(events(data)), [{'ok': True}])

    def test_fill_crossings_keep_first_sample_and_message_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory) / 'resources.tsv'
            data.write_text('time_ms\tstore_bytes\tmessages_sent\tmessages_received\theld_for_others\n'
                            '105\t0\t0\t0\t0\n'
                            '3600105\t4194304\t8\t10\t7\n'
                            '7200105\t8388608\t16\t19\t17\n'
                            '9999999\t111\n')
            samples = list(store_samples(data, 5, 100, 9_999_999))
        self.assertEqual(fill_crossings(samples), [(25, samples[1]), (50, samples[1]),
                                                   (75, samples[2]), (100, samples[2])])
        self.assertEqual(fill_growth(samples), (524288, 4194304))
        self.assertIsNone(fill_crossings(samples[:2])[-1][1])

    def test_watch_reports_only_after_a_node_has_crossed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for node in ('ark', 'mac', 'windows'):
                (root / f'clock-{node}.json').write_text('{"best":{"local_minus_ref_ms":5}}\n')
                (root / f'{node}-resources.tsv').write_text(
                    'time_ms\tstore_bytes\tmessages_sent\tmessages_received\theld_for_others\n'
                    f'105\t{8388608 if node == "windows" else 1}\t9\t8\t7\n')
            self.assertFalse(crossed_measuring_line(root, 0, 99))
            self.assertTrue(crossed_measuring_line(root, 0, 100))
