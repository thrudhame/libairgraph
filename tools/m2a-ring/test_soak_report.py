from pathlib import Path
import tempfile
import unittest

from soak_report import delivery_stats, events, group_deliveries, quantiles, slope_per_hour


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
