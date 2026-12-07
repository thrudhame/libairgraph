import copy
import importlib.util
from pathlib import Path
import unittest


def load_checker():
    path = Path(__file__).resolve().parents[1] / "check-acceptance.py"
    spec = importlib.util.spec_from_file_location("airgraph_acceptance", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


c = load_checker()
TOKEN = "12" * 32
MEMBER = "ab" * 32
P = "192.0.2.1:1700"
R = "192.0.2.2:1700"


def row(event, seq, **args):
    return dict(event=event, seq=seq, process=args.pop("process", "local"), **args)


class AcceptanceTest(unittest.TestCase):
    def test_requires_exact_consumer_text_once(self):
        plain = row("message", 2, text="right")
        self.assertEqual(c.one_message([plain], "right"), plain)
        for bad in ([], [plain, {**plain, "seq": 3}], [{**plain, "text": "wrong"}],
                    [{**plain, "event": "show"}]):
            with self.assertRaises(c.InvalidReceipt):
                c.one_message(bad, "right")

    def test_paranoid_demands_requests_not_replies(self):
        seat = dict(pull=6, generation=8, shelf="cd" * 32, depth=4)
        started = row("started", 1, profile="paranoid", trace=True, ask_while_discovering=False, withhold=False)
        settled = row("directory_settled", 2, members=[MEMBER], **seat)
        issued = row("index_issued", 3, peer=MEMBER, **seat)
        get = row("get_issued", 4, **seat)
        c.check_profile("paranoid", [started, settled, issued, get])
        for bad in ([started, settled, get], [started, issued, get],
                    [started, settled, {**issued, "seq": 5}, get]):
            with self.assertRaises(c.InvalidReceipt):
                c.check_profile("paranoid", bad)
        with self.assertRaises(c.InvalidReceipt):
            c.check_profile("relaxed", [started])

    def test_exchange_requires_actual_remote_answer_and_local_order(self):
        emit = row("get_issued", 2, token=TOKEN, peer=MEMBER, shelf="ee" * 32, generation=0)
        send = row("udp_sent", 3, token=TOKEN, pointer=P, reply=False)
        receive = row("udp_received", 4, token=TOKEN, pointer=P, generation=0)
        observed = row("data_verified", 5, token=TOKEN, pointer=P, peer=MEMBER, shelf=emit["shelf"], generation=0)
        local = [row("started", 1, bind=R), emit, send, receive, observed]
        remote = [row("udp_received", 1, token=TOKEN, pointer=R, process="remote"),
                  row("udp_sent", 2, token=TOKEN, pointer=R, reply=True, process="remote")]
        self.assertEqual(c.exchange(local, remote, observed, "get_issued"), TOKEN)
        for broken in ([remote[0]], [{**remote[0], "seq": 3}, remote[1]],
                       [remote[0], {**remote[1], "process": "other"}]):
            with self.assertRaises(c.InvalidReceipt):
                c.exchange(local, broken, observed, "get_issued")

    def test_process_sequence_rejects_dropped_reordered_and_duplicated_rows(self):
        rows = [row("started", 1), row("status", 2), row("stopped", 3)]
        self.assertEqual(c.runs(rows, 1), [rows])
        for broken in (rows[::2], [rows[0], rows[2], rows[1]], [rows[0], rows[1], rows[1], rows[2]]):
            with self.assertRaises(c.InvalidReceipt):
                c.runs(broken, 1)

    def test_restart_requires_exact_digest_and_readback(self):
        entry = dict(entry_id="01"*32, blob_id="02"*32, epoch=1, position=3)
        writer = [row("durable_state", 1, author=["10"*32, "11"*32], conversation="12"*32),
                  row("durable_ring", 2, ring_id="13"*32, edition=7, pointer=P),
                  row("durable_exact", 3, digest="90"*32, **entry)]
        reader_state = row("durable_state", 1, author=[], conversation="12"*32)
        offline = row("status", 3, online=False, airplane=True, bound=None, ring_id="70"*32)
        show = row("show", 5, items=[entry])
        readers = ([reader_state, row("offline", 2, airplane=True), offline],
                   [reader_state, offline, row("airplane_set", 4, on=False), show], [reader_state, show])
        self.assertEqual(c.check_restart(writer, writer, readers, entry), "90"*32)
        changed = copy.deepcopy(writer)
        changed[-1]["digest"] = "92"*32
        with self.assertRaises(c.InvalidReceipt):
            c.check_restart(writer, changed, readers, entry)
        with self.assertRaises(c.InvalidReceipt):
            c.check_restart(writer, writer, (*readers[:2], [reader_state, {**show, "items": [entry, entry]}]), entry)
